//! Driver configuration (from `moli.toml` `[driver.options]`).
//!
//! The Ecovacs account password is NOT here: it goes in the moli-os encrypted
//! vault (`moli-os secrets set deebot password`) and is read at runtime. Only
//! the account id (email) and region live in the config.

use serde::Deserialize;

fn default_country() -> String {
    "FR".to_owned()
}

fn default_poll() -> u64 {
    30
}

/// The `deebot` driver instance.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Ecovacs account id (the email used in the Ecovacs Home app).
    pub account: String,
    /// ISO country code of the account (default `FR`).
    #[serde(default = "default_country")]
    pub country: String,
    /// Ecovacs continent code (`eu`, `na`, `ww`…). Defaults from the country
    /// when absent (`FR` → `eu`).
    #[serde(default)]
    pub continent: Option<String>,
    /// Use the Yeedi-branded endpoints instead of Ecovacs (default false).
    #[serde(default)]
    pub use_yeedi: bool,
    /// How often to poll each vacuum's state, in seconds.
    #[serde(default = "default_poll")]
    pub poll_seconds: u64,
}

impl Config {
    /// The continent to use: the explicit one, else derived from the country.
    #[must_use]
    pub fn continent(&self) -> String {
        if let Some(c) = &self.continent {
            return c.to_lowercase();
        }
        continent_for(&self.country)
    }
}

/// Map an ISO country to its Ecovacs continent. Europe is the common case for
/// this install; everything unknown falls back to the global `ww` cluster.
fn continent_for(country: &str) -> String {
    match country.to_uppercase().as_str() {
        "US" | "CA" | "MX" => "na",
        "CN" => "cn",
        // Western Europe (incl. FR) → eu.
        "FR" | "DE" | "ES" | "IT" | "GB" | "UK" | "NL" | "BE" | "CH" | "AT" | "PT" | "IE"
        | "LU" | "DK" | "SE" | "NO" | "FI" | "PL" => "eu",
        _ => "ww",
    }
    .to_owned()
}
