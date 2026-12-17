#![allow(clippy::unit_arg)]
mod budget;
mod message;
mod network;
mod requestor;
mod service;
mod settings;
mod stack;

pub use self::service::VpnService;

pub type Result<T> = std::result::Result<T, ya_utils_networking::vpn::Error>;
