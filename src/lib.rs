//! Record an agent run on the wire, replay it offline, fork it at any step.
pub mod http;
pub mod key;
pub mod proxy;
pub mod tape;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
