use std::time::Duration;
use structopt::StructOpt;
use strum::VariantNames;
use strum::{EnumString, EnumVariantNames, IntoStaticStr};
use url::Url;

// TODO: Remove compilation flag.
#[derive(
    StructOpt,
    EnumString,
    EnumVariantNames,
    IntoStaticStr,
    Copy,
    Clone,
    Eq,
    PartialEq,
    Debug,
    Default,
)]
#[strum(serialize_all = "kebab-case")]
pub enum NetType {
    /// TODO: Remove compilation flag.
    ///  This conditional compilation is hack to make Goth integration tests work.
    ///  Current solution in Goth is to build separate binary with compilation flag.
    ///  This is only temporary for transition period, to make this PR as small as possible.
    #[cfg_attr(feature = "central-net", default)]
    Central,
    #[cfg_attr(not(any(feature = "central-net", feature = "p2p-net")), default)]
    Hybrid,
    /// golem-p2p (iroh) backend, see `docs/golem-p2p-integration.md`.
    /// Nodes on it form a network of their own, separate from `hybrid`.
    /// The default net when compiled in (unless `central-net` is set).
    #[cfg(feature = "p2p-net")]
    #[cfg_attr(not(feature = "central-net"), default)]
    P2p,
}

impl NetType {
    /// Whether a broadcast reaches only a part of the network (the node's
    /// neighbourhood) rather than every node, so that services that want a
    /// message to spread must re-broadcast what they receive. True for
    /// `hybrid` and `p2p`; the `central` net delivers a broadcast to all nodes.
    pub fn has_neighbourhood_broadcast(&self) -> bool {
        match self {
            NetType::Central => false,
            NetType::Hybrid => true,
            #[cfg(feature = "p2p-net")]
            NetType::P2p => true,
        }
    }
}

#[derive(StructOpt, Clone)]
#[structopt(rename_all = "kebab-case")]
pub struct Config {
    #[structopt(env = "YA_NET_TYPE", possible_values = NetType::VARIANTS, default_value = NetType::default().into())]
    pub net_type: NetType,
    #[structopt(env = "YA_NET_RELAY_HOST")]
    pub host: Option<String>,
    /// `p2p` net: relay servers (https URLs, comma separated). A URL may be
    /// followed by `quic=PORT` or `quic=off`, as in golem-p2p's `--relay`:
    /// the UDP port of the relay's QUIC address discovery, or none. Without
    /// it, iroh's default port 7842. Default: the relay of the dev testnet.
    #[cfg(feature = "p2p-net")]
    #[structopt(
        long,
        env = "YA_NET_RELAY_URLS",
        use_delimiter = true,
        default_value = DEV_TESTNET_RELAY_URLS
    )]
    pub relay_urls: Vec<RelayUrlItem>,
    /// `p2p` net: node record directories (URLs, comma separated). Default:
    /// the directory of the dev testnet.
    #[cfg(feature = "p2p-net")]
    #[structopt(
        long,
        env = "YA_NET_DIRECTORY_URLS",
        use_delimiter = true,
        default_value = DEV_TESTNET_DIRECTORY_URLS
    )]
    pub directory_urls: Vec<Url>,
    /// `p2p` net: PEM file with extra trusted certificates for relays, for
    /// relays with a self-signed or private-CA certificate.
    #[cfg(feature = "p2p-net")]
    #[structopt(long, env = "YA_NET_RELAY_CA")]
    pub relay_ca: Option<std::path::PathBuf>,
    /// `p2p` net: local UDP address to bind. Default: all interfaces, IPv4
    /// and IPv6, a random port.
    #[cfg(feature = "p2p-net")]
    #[structopt(long, env = "YA_NET_P2P_BIND_ADDR")]
    pub p2p_bind_addr: Option<std::net::SocketAddr>,
    /// `p2p` net: direct data channel between ExeUnits and requestors for
    /// gftp downloads (`off`, `on` or `relay-only`). Off by default: the
    /// provider gives its ExeUnits no data channel configuration and the
    /// requestor refuses their offers.
    #[cfg(feature = "p2p-net")]
    #[structopt(long, env = "YA_DATA_CHANNEL", default_value = "off")]
    pub data_channel: DataChannelMode,
    /// `p2p` net: ExeUnits get endpoints of their own, and requestors send
    /// `Exec` and the batch result calls straight to them (`off` or `on`).
    /// Off by default: the provider refuses their registrations and the
    /// requestor ignores the endpoints in `Create` answers.
    #[cfg(feature = "p2p-net")]
    #[structopt(long, env = "YA_EXEUNIT_ENDPOINT", default_value = "off")]
    pub exeunit_endpoint: Switch,
    /// `p2p` net: VPN packets (`/udp` pushes) as QUIC datagrams (`off`,
    /// `recv` or `on`). `off` keeps them on the ordered push stream; `recv`
    /// takes datagrams from peers but sends none; `on` also sends them.
    #[cfg(feature = "p2p-net")]
    #[structopt(long, env = "YA_NET_VPN_DATAGRAMS", default_value = "off")]
    pub vpn_datagrams: VpnDatagramMode,
    /// `p2p` net, for tests: the largest frame sent as a datagram, in bytes,
    /// below what the path allows.
    #[cfg(feature = "p2p-net")]
    #[structopt(long, env = "YA_NET_VPN_DATAGRAM_LIMIT")]
    pub vpn_datagram_limit: Option<usize>,
    #[structopt(env = "YA_NET_BIND_URL", default_value = "udp://0.0.0.0:11500")]
    pub bind_url: Url,
    #[structopt(env = "YA_NET_BROADCAST_SIZE", default_value = "5")]
    pub broadcast_size: u32,
    #[structopt(env = "YA_NET_PUB_BROADCAST_SIZE", default_value = "30")]
    pub pub_broadcast_size: u32,
    #[structopt(env = "YA_NET_SESSION_EXPIRATION", parse(try_from_str = humantime::parse_duration), default_value = "15s")]
    pub session_expiration: Duration,
    #[structopt(env = "YA_NET_SESSION_REQUEST_TIMEOUT", parse(try_from_str = humantime::parse_duration), default_value = "3s")]
    pub session_request_timeout: Duration,
}

/// Relay of the dev testnet, the default of `YA_NET_RELAY_URLS` while the
/// p2p net is in development. To be replaced before a public release.
#[cfg(feature = "p2p-net")]
pub const DEV_TESTNET_RELAY_URLS: &str = "https://relay.golemdev.arkiv-global.net:8443";

/// Directory of the dev testnet, the default of `YA_NET_DIRECTORY_URLS`
/// while the p2p net is in development.
#[cfg(feature = "p2p-net")]
pub const DEV_TESTNET_DIRECTORY_URLS: &str = "http://directory.golemdev.arkiv-global.net:8090/";

/// `YA_DATA_CHANNEL`.
#[cfg(feature = "p2p-net")]
#[derive(EnumString, IntoStaticStr, Copy, Clone, Debug, Default, Eq, PartialEq)]
#[strum(serialize_all = "kebab-case")]
pub enum DataChannelMode {
    #[default]
    Off,
    On,
    /// On, and ExeUnit endpoints use relays only, so requestors do not
    /// learn the addresses of provider machines.
    RelayOnly,
}

/// An `off`/`on` switch.
#[cfg(feature = "p2p-net")]
#[derive(EnumString, IntoStaticStr, Copy, Clone, Debug, Default, Eq, PartialEq)]
#[strum(serialize_all = "kebab-case")]
pub enum Switch {
    #[default]
    Off,
    On,
}

#[cfg(feature = "p2p-net")]
impl Switch {
    pub fn is_on(self) -> bool {
        self == Switch::On
    }
}

/// `YA_NET_VPN_DATAGRAMS`.
#[cfg(feature = "p2p-net")]
#[derive(EnumString, IntoStaticStr, Copy, Clone, Debug, Default, Eq, PartialEq)]
#[strum(serialize_all = "kebab-case")]
pub enum VpnDatagramMode {
    /// Pushes stay on the stream; binds from peers are skipped, as before.
    #[default]
    Off,
    /// Binds from peers are answered; none is sent.
    Recv,
    On,
}

#[cfg(feature = "p2p-net")]
impl VpnDatagramMode {
    pub fn sends(self) -> bool {
        self == VpnDatagramMode::On
    }

    pub fn receives(self) -> bool {
        self != VpnDatagramMode::Off
    }
}

/// One comma-separated item of `YA_NET_RELAY_URLS`: a relay URL, or the
/// QUIC address discovery port of the relay URL before it (`quic=PORT`;
/// `quic=off` is `None`).
#[cfg(feature = "p2p-net")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayUrlItem {
    Url(Url),
    QuicPort(Option<u16>),
}

#[cfg(feature = "p2p-net")]
impl std::str::FromStr for RelayUrlItem {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.split_once('=') {
            Some(("quic", v)) if v.eq_ignore_ascii_case("off") => Ok(RelayUrlItem::QuicPort(None)),
            Some(("quic", v)) => match v.parse::<u16>() {
                Ok(port) if port > 0 => Ok(RelayUrlItem::QuicPort(Some(port))),
                _ => Err(format!("invalid QUIC port {v:?} (expected 1-65535 or off)")),
            },
            _ => s
                .parse::<Url>()
                .map(RelayUrlItem::Url)
                .map_err(|e| format!("{s:?}: {e}")),
        }
    }
}

impl Config {
    pub fn from_env() -> Result<Config, structopt::clap::Error> {
        // Empty command line arguments, because we want to use ENV fallback
        // or default values if ENV variables are not set.
        Config::from_iter_safe(&[""])
    }
}

#[cfg(all(test, feature = "p2p-net"))]
mod relay_url_tests {
    use super::{Config, RelayUrlItem};
    use structopt::StructOpt;

    #[test]
    fn relay_urls_with_quic_ports() {
        let config = Config::from_iter_safe([
            "",
            "--relay-urls",
            "https://a.example:56002,quic=56003,https://b.example,https://c.example,quic=off",
        ])
        .unwrap();
        assert_eq!(
            config.relay_urls,
            vec![
                RelayUrlItem::Url("https://a.example:56002".parse().unwrap()),
                RelayUrlItem::QuicPort(Some(56003)),
                RelayUrlItem::Url("https://b.example".parse().unwrap()),
                RelayUrlItem::Url("https://c.example".parse().unwrap()),
                RelayUrlItem::QuicPort(None),
            ]
        );
    }

    #[test]
    fn dev_testnet_defaults_parse() {
        use super::{DEV_TESTNET_DIRECTORY_URLS, DEV_TESTNET_RELAY_URLS};
        for item in DEV_TESTNET_RELAY_URLS.split(',') {
            item.parse::<RelayUrlItem>().unwrap();
        }
        for item in DEV_TESTNET_DIRECTORY_URLS.split(',') {
            item.parse::<url::Url>().unwrap();
        }
        // The command line still replaces the defaults.
        let config = Config::from_iter_safe([
            "",
            "--relay-urls",
            "https://a.example",
            "--directory-urls",
            "http://d.example/",
        ])
        .unwrap();
        assert_eq!(
            config.relay_urls,
            vec![RelayUrlItem::Url("https://a.example".parse().unwrap())]
        );
        assert_eq!(config.directory_urls.len(), 1);
        assert_eq!(config.directory_urls[0].as_str(), "http://d.example/");
    }

    #[test]
    fn data_channel_is_off_by_default() {
        use super::DataChannelMode;
        let config = Config::from_iter_safe([""]).unwrap();
        assert_eq!(config.data_channel, DataChannelMode::Off);
        for (arg, mode) in [
            ("off", DataChannelMode::Off),
            ("on", DataChannelMode::On),
            ("relay-only", DataChannelMode::RelayOnly),
        ] {
            let config = Config::from_iter_safe(["", "--data-channel", arg]).unwrap();
            assert_eq!(config.data_channel, mode);
        }
        assert!(Config::from_iter_safe(["", "--data-channel", "yes"]).is_err());
    }

    #[test]
    fn exeunit_endpoint_is_off_by_default() {
        use super::Switch;
        let config = Config::from_iter_safe([""]).unwrap();
        assert!(!config.exeunit_endpoint.is_on());
        for (arg, switch) in [("off", Switch::Off), ("on", Switch::On)] {
            let config = Config::from_iter_safe(["", "--exeunit-endpoint", arg]).unwrap();
            assert_eq!(config.exeunit_endpoint, switch);
        }
        assert!(Config::from_iter_safe(["", "--exeunit-endpoint", "yes"]).is_err());
    }

    #[test]
    fn vpn_datagrams_are_off_by_default() {
        use super::VpnDatagramMode;
        let config = Config::from_iter_safe([""]).unwrap();
        assert_eq!(config.vpn_datagrams, VpnDatagramMode::Off);
        assert_eq!(config.vpn_datagram_limit, None);
        for (arg, mode, sends, receives) in [
            ("off", VpnDatagramMode::Off, false, false),
            ("recv", VpnDatagramMode::Recv, false, true),
            ("on", VpnDatagramMode::On, true, true),
        ] {
            let config = Config::from_iter_safe(["", "--vpn-datagrams", arg]).unwrap();
            assert_eq!(config.vpn_datagrams, mode);
            assert_eq!((mode.sends(), mode.receives()), (sends, receives));
        }
        assert!(Config::from_iter_safe(["", "--vpn-datagrams", "yes"]).is_err());
        let config = Config::from_iter_safe(["", "--vpn-datagram-limit", "1100"]).unwrap();
        assert_eq!(config.vpn_datagram_limit, Some(1100));
    }

    #[test]
    fn invalid_relay_url_items() {
        for item in ["quic=0", "quic=70000", "quic=", "relay.example", "quic"] {
            assert!(item.parse::<RelayUrlItem>().is_err(), "{}", item);
        }
    }
}

#[cfg(all(test, not(feature = "central-net")))]
mod default_net_tests {
    use super::NetType;

    #[cfg(all(feature = "p2p-net", not(feature = "central-net")))]
    #[test]
    fn p2p_is_the_default_net_when_compiled_in() {
        assert_eq!(NetType::default(), NetType::P2p);
        let name: &'static str = NetType::default().into();
        assert_eq!(name, "p2p");
    }

    #[cfg(not(any(feature = "p2p-net", feature = "central-net")))]
    #[test]
    fn hybrid_is_the_default_net_without_p2p() {
        assert_eq!(NetType::default(), NetType::Hybrid);
    }
}
