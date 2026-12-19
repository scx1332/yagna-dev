//! What the provider's ExeUnits ask before they start an endpoint of their
//! own (`GetDataChannelConfig`): whether to, and which relays it uses.
//!
//! The ExeUnit's endpoint is a golem-p2p endpoint apart from this net; its
//! relays are golem-p2p relays, not the ya-relay server of this net
//! (`YA_NET_RELAY_HOST`). Without a relay the endpoint uses direct paths
//! only: a requestor reaches it when it can reach one of its addresses,
//! and otherwise sends its calls through this net, as before.
//!
//! The settings are read once, when the net starts; an invalid one turns
//! ExeUnit endpoints off (with a warning) and never stops yagna.

use std::path::PathBuf;

use structopt::StructOpt;
use strum::{EnumString, IntoStaticStr};

use ya_core_model::net;
use ya_core_model::net::local::{DataChannelConfig, GetDataChannelConfig};
use ya_data_channel::client::relay_configs;
use ya_data_channel::exeunit::CALLS_VERSION;
use ya_service_bus::typed;

#[derive(StructOpt, Clone, Debug)]
#[structopt(rename_all = "kebab-case")]
pub struct Settings {
    /// ExeUnits get endpoints of their own, and requestors that know them
    /// send `Exec` and the batch result calls straight there (`on` or
    /// `off`). `off` for the whole node: the ExeUnits run as before.
    #[structopt(long, env = "YA_EXEUNIT_ENDPOINT", default_value = "on")]
    pub exeunit_endpoint: Switch,
    /// golem-p2p relays of those endpoints (https URLs, comma separated).
    /// A URL may be followed by `quic=PORT` or `quic=off`: the UDP port of
    /// the relay's QUIC address discovery, or none. None by default: direct
    /// paths only.
    #[structopt(long, env = "YA_EXEUNIT_ENDPOINT_RELAYS", use_delimiter = true)]
    pub exeunit_endpoint_relays: Vec<String>,
    /// PEM file with extra trusted certificates for those relays, for a
    /// relay with a self-signed or private-CA certificate.
    #[structopt(long, env = "YA_EXEUNIT_ENDPOINT_RELAY_CA")]
    pub exeunit_endpoint_relay_ca: Option<PathBuf>,
    /// `auto`, or `relay-only`: requestors do not learn the addresses of
    /// the provider's machine. `relay-only` needs a relay.
    #[structopt(long, env = "YA_EXEUNIT_ENDPOINT_TRANSPORT", default_value = "auto")]
    pub exeunit_endpoint_transport: Transport,
}

/// An `off`/`on` switch.
#[derive(EnumString, IntoStaticStr, Copy, Clone, Debug, Default, Eq, PartialEq)]
#[strum(serialize_all = "kebab-case")]
pub enum Switch {
    Off,
    #[default]
    On,
}

/// `YA_EXEUNIT_ENDPOINT_TRANSPORT`, as `DataChannelConfig` names it.
#[derive(EnumString, IntoStaticStr, Copy, Clone, Debug, Default, Eq, PartialEq)]
#[strum(serialize_all = "kebab-case")]
pub enum Transport {
    #[default]
    Auto,
    RelayOnly,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            exeunit_endpoint: Switch::On,
            exeunit_endpoint_relays: Vec::new(),
            exeunit_endpoint_relay_ca: None,
            exeunit_endpoint_transport: Transport::Auto,
        }
    }
}

impl Settings {
    pub fn from_env() -> Result<Settings, structopt::clap::Error> {
        // No command line: environment variables or defaults.
        Settings::from_iter_safe([""])
    }
}

fn off() -> DataChannelConfig {
    DataChannelConfig {
        relay_urls: Vec::new(),
        relay_ca_pem: None,
        transport: "auto".into(),
        versions: Vec::new(),
        exeunit_endpoint: false,
    }
}

/// The answer to `GetDataChannelConfig`, or why ExeUnit endpoints are off.
pub fn config_answer(settings: &Settings) -> Result<DataChannelConfig, String> {
    if settings.exeunit_endpoint == Switch::Off {
        return Err("switched off (YA_EXEUNIT_ENDPOINT)".into());
    }
    let relays = relay_configs(&settings.exeunit_endpoint_relays)
        .map_err(|e| format!("YA_EXEUNIT_ENDPOINT_RELAYS: {e}"))?;
    if relays.is_empty() && settings.exeunit_endpoint_transport == Transport::RelayOnly {
        return Err("relay-only without a relay (YA_EXEUNIT_ENDPOINT_RELAYS)".into());
    }
    // The ExeUnit may not share our filesystem: the CA goes as text.
    let relay_ca_pem = match &settings.exeunit_endpoint_relay_ca {
        Some(path) => Some(std::fs::read_to_string(path).map_err(|e| {
            format!(
                "YA_EXEUNIT_ENDPOINT_RELAY_CA: reading {}: {e}",
                path.display()
            )
        })?),
        None => None,
    };
    Ok(DataChannelConfig {
        relay_urls: settings.exeunit_endpoint_relays.clone(),
        relay_ca_pem,
        transport: <&str>::from(settings.exeunit_endpoint_transport).into(),
        versions: vec![CALLS_VERSION],
        exeunit_endpoint: true,
    })
}

/// Answers `GetDataChannelConfig` with `settings`.
pub fn bind(settings: &Settings) {
    let answer = match config_answer(settings) {
        Ok(answer) if answer.relay_urls.is_empty() => {
            log::info!("ExeUnit endpoints on, without a relay: direct paths only");
            answer
        }
        Ok(answer) => {
            log::info!(
                "ExeUnit endpoints on, relays {:?} ({})",
                answer.relay_urls,
                answer.transport
            );
            answer
        }
        Err(reason) => {
            if settings.exeunit_endpoint == Switch::Off {
                log::info!("ExeUnit endpoints off: {reason}");
            } else {
                log::warn!("ExeUnit endpoints off: {reason}");
            }
            off()
        }
    };
    let _ = typed::bind(net::local::BUS_ID, move |_: GetDataChannelConfig| {
        futures::future::ok(answer.clone())
    });
}

/// Answers `GetDataChannelConfig` with the settings of the environment.
pub fn bind_gsb() {
    match Settings::from_env() {
        Ok(settings) => bind(&settings),
        Err(e) => {
            log::warn!("ExeUnit endpoints off: {e}");
            bind(&Settings {
                exeunit_endpoint: Switch::Off,
                ..Default::default()
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ya_service_bus::RpcEndpoint;

    fn relays(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    /// On by default, without a relay: the endpoint runs on direct paths
    /// only.
    #[test]
    fn defaults() {
        let settings = Settings::from_iter_safe([""]).unwrap();
        // Unless the environment of the test sets them.
        if std::env::vars().all(|(k, _)| !k.starts_with("YA_EXEUNIT_ENDPOINT")) {
            assert_eq!(settings.exeunit_endpoint, Switch::On);
            assert!(settings.exeunit_endpoint_relays.is_empty());
            assert_eq!(settings.exeunit_endpoint_relay_ca, None);
            assert_eq!(settings.exeunit_endpoint_transport, Transport::Auto);
        }
        let answer = config_answer(&Settings::default()).unwrap();
        assert!(answer.exeunit_endpoint);
        assert!(answer.relay_urls.is_empty());
        assert_eq!(answer.relay_ca_pem, None);
        assert_eq!(answer.transport, "auto");
        assert_eq!(answer.versions, vec![CALLS_VERSION]);
    }

    #[test]
    fn settings() {
        let settings = Settings::from_iter_safe([
            "",
            "--exeunit-endpoint",
            "off",
            "--exeunit-endpoint-relays",
            "https://relay.example:8443/,quic=7843",
            "--exeunit-endpoint-transport",
            "relay-only",
        ])
        .unwrap();
        assert_eq!(settings.exeunit_endpoint, Switch::Off);
        assert_eq!(
            settings.exeunit_endpoint_relays,
            relays(&["https://relay.example:8443/", "quic=7843"])
        );
        assert_eq!(settings.exeunit_endpoint_transport, Transport::RelayOnly);
        assert!(Settings::from_iter_safe(["", "--exeunit-endpoint", "maybe"]).is_err());
    }

    #[test]
    fn answers() {
        let with_relay = Settings {
            exeunit_endpoint_relays: relays(&["https://relay.example:8443/", "quic=off"]),
            exeunit_endpoint_transport: Transport::RelayOnly,
            ..Default::default()
        };
        let answer = config_answer(&with_relay).unwrap();
        assert!(answer.exeunit_endpoint);
        assert_eq!(answer.relay_urls, with_relay.exeunit_endpoint_relays);
        assert_eq!(answer.transport, "relay-only");

        // Off: switched off, a broken relay item, relay-only without a
        // relay, a CA that cannot be read.
        let switched_off = Settings {
            exeunit_endpoint: Switch::Off,
            ..with_relay.clone()
        };
        let broken = Settings {
            exeunit_endpoint_relays: relays(&["quic=1"]),
            ..Default::default()
        };
        let no_relay = Settings {
            exeunit_endpoint_transport: Transport::RelayOnly,
            ..Default::default()
        };
        let no_ca = Settings {
            exeunit_endpoint_relay_ca: Some("/nonexistent/relay-ca.pem".into()),
            ..Default::default()
        };
        for settings in [switched_off, broken, no_relay, no_ca] {
            assert!(config_answer(&settings).is_err(), "{:?}", settings);
        }
    }

    /// The ExeUnit's call, over the bus; switched off, it says so.
    #[actix_rt::test]
    async fn bound_answer() {
        bind(&Settings::default());
        let answer = typed::service(net::local::BUS_ID)
            .send(GetDataChannelConfig {})
            .await
            .unwrap()
            .unwrap();
        assert!(answer.exeunit_endpoint);
        assert!(answer.relay_urls.is_empty());

        bind(&Settings {
            exeunit_endpoint: Switch::Off,
            ..Default::default()
        });
        let answer = typed::service(net::local::BUS_ID)
            .send(GetDataChannelConfig {})
            .await
            .unwrap()
            .unwrap();
        assert!(!answer.exeunit_endpoint);
        assert!(answer.versions.is_empty());
    }
}
