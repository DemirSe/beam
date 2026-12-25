//! TOML configuration schema and validation.
//!
//! Configuration is loaded once at startup. Unknown fields are rejected, and
//! every value is validated before a [`Config`] is returned.

mod types;
pub(crate) mod validate;

pub use types::{
    Config, Flow, HostPort, LimitsConfig, LogConfig, LogLevel, RealityConfig, ServerConfig,
    UserConfig, V2Config, V2UserConfig,
};
pub use validate::{ConfigError, ValidationError, format_path, is_plausible_dns_name};
