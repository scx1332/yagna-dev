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
    /// `p2p` net: relay servers (https URLs, comma separated).
    #[cfg(feature = "p2p-net")]
    #[structopt(long, env = "YA_NET_RELAY_URLS", use_delimiter = true)]
    pub relay_urls: Vec<Url>,
    /// `p2p` net: node record directories (URLs, comma separated).
    #[cfg(feature = "p2p-net")]
    #[structopt(long, env = "YA_NET_DIRECTORY_URLS", use_delimiter = true)]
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

impl Config {
    pub fn from_env() -> Result<Config, structopt::clap::Error> {
        // Empty command line arguments, because we want to use ENV fallback
        // or default values if ENV variables are not set.
        Config::from_iter_safe(&[""])
    }
}

#[cfg(test)]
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
