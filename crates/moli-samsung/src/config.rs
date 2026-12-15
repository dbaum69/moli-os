//! Driver configuration (from `moli.toml` `[driver.options]`).
//!
//! No secret here: the local Samsung OCF API authenticates with a self-signed
//! client certificate bound to a public UUID, forged by the driver itself (see
//! [`crate::cert`]). An appliance is addressed by its IP (or MAC, later) on the
//! home network.

use serde::Deserialize;

/// How often each appliance's resources are polled, in seconds.
fn default_poll() -> u64 {
    15
}

/// Which appliance model a configured device is: picks its point set and the
/// resources polled.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApplianceKind {
    /// Refrigerator (TP1X_REF_21K): temperatures, doors, rapid modes, energy.
    #[default]
    Fridge,
    /// Washing machine (DA_WM_TP1_21): cycle state, progress, power. Read-only.
    Washer,
}

/// One Samsung appliance on the home network.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Appliance {
    /// The appliance's address on the home network.
    pub host: String,
    /// Which appliance model this is (defaults to a refrigerator).
    #[serde(default)]
    pub kind: ApplianceKind,
    /// Plaintext OCF discovery port (`/oic/res`). The secure DTLS port is then
    /// read from the discovery answer.
    #[serde(default = "default_disco_port")]
    pub disco_port: u16,
    /// Stable OCF device id (`di`), if known. Used to key the device so a new
    /// IP never makes a duplicate; discovered from the appliance otherwise.
    #[serde(default)]
    pub device_id: Option<String>,
    /// A short native id for the Moli device (e.g. `frigo`, `lave-linge`).
    pub native_id: String,
    /// Room label, optional.
    #[serde(default)]
    pub room: Option<String>,
    /// Point keys this appliance may be written to, once reviewed. Empty =
    /// strictly read-only.
    #[serde(default)]
    pub writable: Vec<String>,
}

fn default_disco_port() -> u16 {
    crate::ocf::DISCO_PORT
}

/// The `samsung` driver instance.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The appliances this instance manages.
    pub appliances: Vec<Appliance>,
    #[serde(default = "default_poll")]
    pub poll_seconds: u64,
}
