//! The settings of the requestor's TCP stack and their environment variables.
//!
//! Every setting has one variable, read when a VPN network is created; a
//! running network keeps what it started with. The defaults are the measured
//! ones. A value that cannot be used is reported in the log with a warning
//! and the default is taken instead. The line a network logs when it starts
//! lists all of them as `NAME=value`, as they would be set.
//!
//! | Variable | Default | Meaning |
//! |---|---|---|
//! | `REQUESTOR_RECEIVE_TCP_STACK_SIZE` | `204800` | Receive buffer of each connection, in bytes. |
//! | `REQUESTOR_SHARED_SEND_TCP_STACK_SIZE` | `409600` | Send budget of all connections to one provider together, in bytes; `0` for 128 KiB per connection with no limit together. |
//! | `REQUESTOR_ALGO_TCP` | `none` | Congestion control: `none`, `reno` or `cubic`. |
//! | `REQUESTOR_NAGLE_TCP` | `off` | Nagle's algorithm: `on` or `off`. |
//! | `REQUESTOR_ACK_DELAY_TCP_MS` | `40` | How long an ACK waits for data to go out with it, in milliseconds; `0` for none. |
//! | `REQUESTOR_TIMEOUT_TCP_SEC` | `120` | A connection that hears nothing from the VM for this long is aborted, in seconds; `0` for never. |
//! | `REQUESTOR_KEEP_ALIVE_TCP_SEC` | `30` | An idle connection checks the VM this often, in seconds; `0` for never. |
//!
//! Sizes are bytes, or a number with `K` or `M` (`400K`, `1M`: powers of
//! 1024).

use std::fmt;
use std::time::Duration;

use smoltcp::socket::tcp::CongestionControl;

use crate::budget;

pub const RX_BUFFER_ENV: &str = "REQUESTOR_RECEIVE_TCP_STACK_SIZE";
pub const SEND_BUDGET_ENV: &str = "REQUESTOR_SHARED_SEND_TCP_STACK_SIZE";
pub const ALGO_ENV: &str = "REQUESTOR_ALGO_TCP";
pub const NAGLE_ENV: &str = "REQUESTOR_NAGLE_TCP";
pub const ACK_DELAY_ENV: &str = "REQUESTOR_ACK_DELAY_TCP_MS";
pub const TIMEOUT_ENV: &str = "REQUESTOR_TIMEOUT_TCP_SEC";
pub const KEEP_ALIVE_ENV: &str = "REQUESTOR_KEEP_ALIVE_TCP_SEC";

pub const DEFAULT_RX_BUFFER: usize = 200 * 1024;
pub const DEFAULT_ACK_DELAY: Duration = Duration::from_millis(40);
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);
pub const DEFAULT_KEEP_ALIVE: Duration = Duration::from_secs(30);

/// The largest buffer smoltcp takes (its window scale). Every connection
/// allocates its buffers in full.
pub const MAX_BUFFER: usize = 1 << 30;
/// The longest an ACK may be delayed: the VM's retransmission timer starts
/// at about a second.
pub const MAX_ACK_DELAY_MS: u64 = 1000;
/// The longest timeout and keep-alive interval: a day.
pub const MAX_SECONDS: u64 = 86400;

/// The congestion control of the requestor's connections.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Algo {
    /// None: a connection sends what the VM's window and the send budget
    /// allow.
    #[default]
    None,
    Reno,
    Cubic,
}

impl Algo {
    pub fn name(&self) -> &'static str {
        match self {
            Algo::None => "none",
            Algo::Reno => "reno",
            Algo::Cubic => "cubic",
        }
    }
}

impl From<Algo> for CongestionControl {
    fn from(algo: Algo) -> Self {
        match algo {
            Algo::None => CongestionControl::None,
            Algo::Reno => CongestionControl::Reno,
            Algo::Cubic => CongestionControl::Cubic,
        }
    }
}

/// How the requestor's TCP connections are made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpSettings {
    /// The receive buffer of each connection, in bytes. While the websocket
    /// of a connection is behind, what the VM sends waits here: once it is
    /// full, the TCP window is closed.
    pub rx_buffer: usize,
    /// The send budget per provider in bytes ([`crate::budget`]); 0 turns it
    /// off.
    pub send_budget: usize,
    pub algo: Algo,
    pub nagle: bool,
    /// How long an ACK may wait for data to go out with it.
    pub ack_delay: Option<Duration>,
    /// A connection that has heard nothing from the VM for this long is
    /// aborted (with data to send, or between keep-alives).
    pub timeout: Option<Duration>,
    /// An idle connection checks that the VM is still there this often.
    pub keep_alive: Option<Duration>,
}

impl Default for TcpSettings {
    fn default() -> Self {
        TcpSettings {
            rx_buffer: DEFAULT_RX_BUFFER,
            send_budget: budget::DEFAULT_BUDGET,
            algo: Algo::None,
            nagle: false,
            ack_delay: Some(DEFAULT_ACK_DELAY),
            timeout: Some(DEFAULT_TIMEOUT),
            keep_alive: Some(DEFAULT_KEEP_ALIVE),
        }
    }
}

impl TcpSettings {
    /// The defaults, each replaced by its environment variable if that is
    /// set to a value that can be used.
    pub fn from_env() -> Self {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Self {
        let d = Self::default();
        TcpSettings {
            rx_buffer: read(&get, RX_BUFFER_ENV, d.rx_buffer, |v| {
                size(v).filter(|n| (1..=MAX_BUFFER).contains(n))
            }),
            send_budget: read(&get, SEND_BUDGET_ENV, d.send_budget, |v| {
                size(v).filter(|n| *n <= MAX_BUFFER)
            }),
            algo: read(&get, ALGO_ENV, d.algo, algo),
            nagle: read(&get, NAGLE_ENV, d.nagle, switch),
            ack_delay: read(&get, ACK_DELAY_ENV, d.ack_delay, |v| {
                interval(v, MAX_ACK_DELAY_MS, Duration::from_millis)
            }),
            timeout: read(&get, TIMEOUT_ENV, d.timeout, |v| {
                interval(v, MAX_SECONDS, Duration::from_secs)
            }),
            keep_alive: read(&get, KEEP_ALIVE_ENV, d.keep_alive, |v| {
                interval(v, MAX_SECONDS, Duration::from_secs)
            }),
        }
    }

    /// The send buffer of a connection: with a send budget as large as the
    /// budget, so that one connection alone can use it all.
    pub fn send_buffer(&self) -> usize {
        match self.send_budget {
            0 => budget::OFF_SEND_BUFFER,
            budget => budget,
        }
    }
}

/// The settings as `NAME=value`, in the form the variables take.
impl fmt::Display for TcpSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ms = |d: Option<Duration>| d.map_or(0, |d| d.as_millis());
        let secs = |d: Option<Duration>| d.map_or(0, |d| d.as_secs());
        write!(
            f,
            "{RX_BUFFER_ENV}={} {SEND_BUDGET_ENV}={} {ALGO_ENV}={} {NAGLE_ENV}={} \
             {ACK_DELAY_ENV}={} {TIMEOUT_ENV}={} {KEEP_ALIVE_ENV}={}",
            self.rx_buffer,
            self.send_budget,
            self.algo.name(),
            if self.nagle { "on" } else { "off" },
            ms(self.ack_delay),
            secs(self.timeout),
            secs(self.keep_alive),
        )
    }
}

/// The value of `name` if it is set and `parse` takes it, else `default`
/// (with a warning if it is set).
fn read<T: Copy>(
    get: impl Fn(&str) -> Option<String>,
    name: &str,
    default: T,
    parse: impl Fn(&str) -> Option<T>,
) -> T {
    let Some(value) = get(name) else {
        return default;
    };
    match parse(value.trim()) {
        Some(parsed) => parsed,
        None => {
            log::warn!(
                "{name}={value} cannot be used ({}), using the default",
                accepted(name)
            );
            default
        }
    }
}

/// What a variable accepts, for the warning.
fn accepted(name: &str) -> String {
    match name {
        RX_BUFFER_ENV => format!("bytes from 1 to {MAX_BUFFER}, or with K or M"),
        SEND_BUDGET_ENV => format!("bytes from 0 to {MAX_BUFFER}, or with K or M"),
        ALGO_ENV => "none, reno or cubic".into(),
        NAGLE_ENV => "on or off".into(),
        ACK_DELAY_ENV => format!("milliseconds from 0 to {MAX_ACK_DELAY_MS}"),
        _ => format!("seconds from 0 to {MAX_SECONDS}"),
    }
}

/// Bytes: a number, or a number with `K` or `M` (also `KiB`, `MiB`, `KB`,
/// `MB`; all powers of 1024).
fn size(value: &str) -> Option<usize> {
    let lower = value.to_ascii_lowercase();
    let digits = lower.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let unit: usize = match &lower[digits.len()..] {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1024,
        "m" | "mb" | "mib" => 1024 * 1024,
        _ => return None,
    };
    digits.trim_end().parse::<usize>().ok()?.checked_mul(unit)
}

fn algo(value: &str) -> Option<Algo> {
    match value.to_ascii_lowercase().as_str() {
        "none" | "off" => Some(Algo::None),
        "reno" => Some(Algo::Reno),
        "cubic" => Some(Algo::Cubic),
        _ => None,
    }
}

fn switch(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "on" | "true" | "yes" | "1" => Some(true),
        "off" | "false" | "no" | "0" => Some(false),
        _ => None,
    }
}

/// A whole number of `unit`s up to `max`; 0 is "none".
fn interval(value: &str, max: u64, unit: fn(u64) -> Duration) -> Option<Option<Duration>> {
    match value.parse::<u64>().ok()? {
        0 => Some(None),
        n if n <= max => Some(Some(unit(n))),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(vars: &[(&str, &str)]) -> TcpSettings {
        TcpSettings::from_lookup(|name| {
            vars.iter()
                .find(|(n, _)| *n == name)
                .map(|(_, v)| v.to_string())
        })
    }

    /// The measured settings, and the names users are told.
    #[test]
    fn defaults() {
        let d = with(&[]);
        assert_eq!(d, TcpSettings::default());
        assert_eq!(d.rx_buffer, 204800);
        assert_eq!(d.send_budget, 409600);
        assert_eq!(d.send_buffer(), 409600);
        assert_eq!(d.algo, Algo::None);
        assert!(!d.nagle);
        assert_eq!(d.ack_delay, Some(Duration::from_millis(40)));
        assert_eq!(d.timeout, Some(Duration::from_secs(120)));
        assert_eq!(d.keep_alive, Some(Duration::from_secs(30)));
        assert_eq!(
            d.to_string(),
            "REQUESTOR_RECEIVE_TCP_STACK_SIZE=204800 \
             REQUESTOR_SHARED_SEND_TCP_STACK_SIZE=409600 \
             REQUESTOR_ALGO_TCP=none REQUESTOR_NAGLE_TCP=off \
             REQUESTOR_ACK_DELAY_TCP_MS=40 REQUESTOR_TIMEOUT_TCP_SEC=120 \
             REQUESTOR_KEEP_ALIVE_TCP_SEC=30"
        );
    }

    #[test]
    fn every_variable_is_read() {
        let s = with(&[
            (RX_BUFFER_ENV, "1M"),
            (SEND_BUDGET_ENV, " 800k\n"),
            (ALGO_ENV, "Cubic"),
            (NAGLE_ENV, "on"),
            (ACK_DELAY_ENV, "10"),
            (TIMEOUT_ENV, "600"),
            (KEEP_ALIVE_ENV, "0"),
        ]);
        assert_eq!(
            s,
            TcpSettings {
                rx_buffer: 1024 * 1024,
                send_budget: 800 * 1024,
                algo: Algo::Cubic,
                nagle: true,
                ack_delay: Some(Duration::from_millis(10)),
                timeout: Some(Duration::from_secs(600)),
                keep_alive: None,
            }
        );
        // What the log shows can be set again as it is.
        let shown = s.to_string();
        let again: Vec<(&str, &str)> = shown
            .split(' ')
            .map(|pair| pair.split_once('=').unwrap())
            .collect();
        assert_eq!(with(&again), s);
    }

    #[test]
    fn sizes() {
        assert_eq!(size("65536"), Some(65536));
        assert_eq!(size("200K"), Some(204800));
        assert_eq!(size("200 KiB"), Some(204800));
        assert_eq!(size("2mb"), Some(2 * 1024 * 1024));
        assert_eq!(size("0"), Some(0));
        assert_eq!(size(""), None);
        assert_eq!(size("K"), None);
        assert_eq!(size("1G"), None);
        assert_eq!(size("-1"), None);
        assert_eq!(size("1.5M"), None);
        assert_eq!(size(&format!("{}M", usize::MAX)), None);
    }

    /// A value that cannot be used leaves the default, and only for its own
    /// setting.
    #[test]
    fn unusable_values() {
        let d = TcpSettings::default();
        for (name, value) in [
            (RX_BUFFER_ENV, "0"),
            (RX_BUFFER_ENV, "2048M"),
            (RX_BUFFER_ENV, "big"),
            (SEND_BUDGET_ENV, "2048M"),
            (SEND_BUDGET_ENV, ""),
            (ALGO_ENV, "bbr"),
            (NAGLE_ENV, "maybe"),
            (ACK_DELAY_ENV, "1001"),
            (ACK_DELAY_ENV, "40ms"),
            (TIMEOUT_ENV, "86401"),
            (KEEP_ALIVE_ENV, "-5"),
        ] {
            assert_eq!(with(&[(name, value)]), d, "{name}={value}");
        }
        let s = with(&[(ALGO_ENV, "bbr"), (NAGLE_ENV, "on")]);
        assert_eq!(s.algo, Algo::None);
        assert!(s.nagle);
    }

    /// Budget 0: no shared budget, send buffers of 128 KiB.
    #[test]
    fn budget_off() {
        let s = with(&[(SEND_BUDGET_ENV, "0")]);
        assert_eq!(s.send_budget, 0);
        assert_eq!(s.send_buffer(), 128 * 1024);
    }

    #[test]
    fn switches_and_intervals() {
        assert_eq!(switch("ON"), Some(true));
        assert_eq!(switch("0"), Some(false));
        assert_eq!(algo("NONE"), Some(Algo::None));
        assert_eq!(algo("reno"), Some(Algo::Reno));
        assert_eq!(with(&[(ACK_DELAY_ENV, "0")]).ack_delay, None);
        assert_eq!(with(&[(TIMEOUT_ENV, "0")]).timeout, None);
        assert_eq!(
            with(&[(ACK_DELAY_ENV, "1000")]).ack_delay,
            Some(Duration::from_secs(1))
        );
    }
}
