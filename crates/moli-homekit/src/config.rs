//! HomeKit bridge configuration (from `moli.toml` `[driver.options]` later, or
//! defaults for now).

use serde::Deserialize;

fn default_name() -> String {
    "Moli".to_owned()
}

fn default_pin() -> String {
    "031-45-154".to_owned()
}

/// The HomeKit bridge settings.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The bridge name shown while pairing in Apple Home.
    #[serde(default = "default_name")]
    pub name: String,
    /// The 8-digit HomeKit setup code, as `XXX-XX-XXX`.
    #[serde(default = "default_pin")]
    pub pin: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            name: default_name(),
            pin: default_pin(),
        }
    }
}
