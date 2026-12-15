//! Mapping of Samsung OCF resources to Moli points.
//!
//! Scope M1: the refrigerator (`oic.d.refrigerator`, TP1X_REF_21K). Resource
//! shapes observed on a real unit (see `reference/fridge-state.json`). The
//! washer lands in M6.

use ciborium::value::Value as Cbor;
use moli_core::{Access, Kind, PointSpec, Semantic, Unit, Value};
use webrtc_dtls::conn::DTLSConn;

use crate::coap::{self, Seq};

// Point keys.
pub const FREEZER_TEMP: &str = "freezer_temperature";
pub const FREEZER_TARGET: &str = "freezer_target_temperature";
pub const COOLER_TEMP: &str = "cooler_temperature";
pub const COOLER_TARGET: &str = "cooler_target_temperature";
pub const FREEZER_DOOR: &str = "freezer_door";
pub const COOLER_DOOR: &str = "cooler_door";
pub const RAPID_FREEZE: &str = "rapid_freeze";
pub const RAPID_FRIDGE: &str = "rapid_fridge";
pub const POWER: &str = "power";
pub const ENERGY: &str = "energy";
pub const CHILD_LOCK: &str = "child_lock";

// Washer point keys (POWER and CHILD_LOCK are shared with the fridge).
pub const WASHER_POWER: &str = "power_state";
pub const WASHER_RUNNING: &str = "running";
pub const WASHER_STATE: &str = "machine_state";
pub const WASHER_JOB: &str = "job_state";
pub const WASHER_REMAINING: &str = "remaining_time";
pub const WASHER_PROGRESS: &str = "progress";
pub const WASHER_REMOTE: &str = "remote_control";

fn access(write: bool) -> Access {
    Access { read: true, write }
}

fn numeric_ro(key: &str, label: &str, unit: Unit, semantic: Semantic) -> PointSpec {
    PointSpec {
        key: key.into(),
        label: label.into(),
        kind: Kind::Numeric {
            min: None,
            max: None,
            step: None,
        },
        access: access(false),
        unit: Some(unit),
        semantic,
    }
}

fn setpoint(key: &str, label: &str, min: f64, max: f64, write: bool) -> PointSpec {
    PointSpec {
        key: key.into(),
        label: label.into(),
        kind: Kind::Numeric {
            min: Some(min),
            max: Some(max),
            step: Some(1.0),
        },
        access: access(write),
        unit: Some(Unit::Celsius),
        semantic: Semantic::Temperature,
    }
}

fn binary(key: &str, label: &str, semantic: Semantic, write: bool) -> PointSpec {
    PointSpec {
        key: key.into(),
        label: label.into(),
        kind: Kind::Binary,
        access: access(write),
        unit: None,
        semantic,
    }
}

fn text_ro(key: &str, label: &str, semantic: Semantic) -> PointSpec {
    PointSpec {
        key: key.into(),
        label: label.into(),
        kind: Kind::Text,
        access: access(false),
        unit: None,
        semantic,
    }
}

/// The refrigerator's points. A `desired`/`rapid` point is only declared
/// writable when its key is in the instance's reviewed `writable` list.
pub fn fridge_points(writable: &[String]) -> Vec<PointSpec> {
    let can = |k: &str| writable.iter().any(|w| w == k);
    vec![
        numeric_ro(
            FREEZER_TEMP,
            "Congélateur — température",
            Unit::Celsius,
            Semantic::Temperature,
        ),
        setpoint(
            FREEZER_TARGET,
            "Congélateur — consigne",
            -23.0,
            -15.0,
            can(FREEZER_TARGET),
        ),
        numeric_ro(
            COOLER_TEMP,
            "Réfrigérateur — température",
            Unit::Celsius,
            Semantic::Temperature,
        ),
        setpoint(
            COOLER_TARGET,
            "Réfrigérateur — consigne",
            1.0,
            7.0,
            can(COOLER_TARGET),
        ),
        binary(FREEZER_DOOR, "Porte congélateur", Semantic::Contact, false),
        binary(COOLER_DOOR, "Porte réfrigérateur", Semantic::Contact, false),
        binary(
            RAPID_FREEZE,
            "Congélation rapide",
            Semantic::OnOff,
            can(RAPID_FREEZE),
        ),
        binary(
            RAPID_FRIDGE,
            "Refroidissement rapide",
            Semantic::OnOff,
            can(RAPID_FRIDGE),
        ),
        numeric_ro(POWER, "Puissance instantanée", Unit::Watt, Semantic::Power),
        numeric_ro(ENERGY, "Énergie cumulée", Unit::WattHour, Semantic::Energy),
        binary(CHILD_LOCK, "Sécurité enfant", Semantic::Lock, false),
    ]
}

/// The washing machine's points — read-only (cycle state, progress, power).
/// Starting or stopping a cycle is deliberately out of scope.
pub fn washer_points() -> Vec<PointSpec> {
    vec![
        binary(WASHER_POWER, "Alimentation", Semantic::OnOff, false),
        binary(WASHER_RUNNING, "En marche", Semantic::OnOff, false),
        text_ro(WASHER_STATE, "État machine", Semantic::Config),
        text_ro(WASHER_JOB, "Étape", Semantic::Config),
        text_ro(WASHER_REMAINING, "Temps restant", Semantic::Config),
        numeric_ro(
            WASHER_PROGRESS,
            "Progression",
            Unit::Percent,
            Semantic::Config,
        ),
        numeric_ro(POWER, "Puissance instantanée", Unit::Watt, Semantic::Power),
        binary(CHILD_LOCK, "Sécurité enfant", Semantic::Lock, false),
        binary(
            WASHER_REMOTE,
            "Commande à distance",
            Semantic::Config,
            false,
        ),
    ]
}

// --- Reading the refrigerator's resources over CoAP/DTLS ---------------------

/// Look up a text-keyed field in a CBOR map.
fn field<'a>(value: &'a Cbor, key: &str) -> Option<&'a Cbor> {
    let Cbor::Map(entries) = value else {
        return None;
    };
    entries
        .iter()
        .find(|(k, _)| matches!(k, Cbor::Text(t) if t == key))
        .map(|(_, v)| v)
}

/// A number, whether the appliance wrote it as a CBOR float/int or as a string
/// (Samsung mixes both, e.g. temperatures are floats but powers are strings).
fn as_f64(value: &Cbor) -> Option<f64> {
    match value {
        Cbor::Float(f) => Some(*f),
        Cbor::Integer(i) => {
            let n: i128 = (*i).into();
            i32::try_from(n).ok().map(f64::from)
        }
        Cbor::Text(t) => t.trim().parse().ok(),
        _ => None,
    }
}

fn as_str(value: &Cbor) -> Option<&str> {
    if let Cbor::Text(t) = value {
        Some(t)
    } else {
        None
    }
}

fn as_bool(value: &Cbor) -> Option<bool> {
    if let Cbor::Bool(b) = value {
        Some(*b)
    } else {
        None
    }
}

/// Read every refrigerator point over an established DTLS session. A failed GET
/// (dead session) propagates so the caller reconnects; a missing field in an
/// answered resource is simply skipped.
pub async fn read_fridge(
    conn: &DTLSConn,
    seq: &mut Seq,
) -> anyhow::Result<Vec<(&'static str, Value)>> {
    let mut out = Vec::new();

    for (href, key) in [
        ("/temperature/current/freezer/0", FREEZER_TEMP),
        ("/temperature/desired/freezer/0", FREEZER_TARGET),
        ("/temperature/current/cooler/0", COOLER_TEMP),
        ("/temperature/desired/cooler/0", COOLER_TARGET),
    ] {
        let m = coap::get(conn, seq, href).await?;
        if let Some(t) = field(&m, "temperature").and_then(as_f64) {
            out.push((key, Value::Float(t)));
        }
    }

    for (href, key) in [
        ("/door/freezer/0", FREEZER_DOOR),
        ("/door/cooler/0", COOLER_DOOR),
    ] {
        let m = coap::get(conn, seq, href).await?;
        if let Some(s) = field(&m, "openState").and_then(as_str) {
            // Contact: closed = in contact = true (matches HomeKit's door sense).
            out.push((key, Value::Bool(s.eq_ignore_ascii_case("Close"))));
        }
    }

    let refrigeration = coap::get(conn, seq, "/refrigeration/vs/0").await?;
    for (samsung_key, point) in [
        ("x.com.samsung.da.rapidFreezing", RAPID_FREEZE),
        ("x.com.samsung.da.rapidFridge", RAPID_FRIDGE),
    ] {
        if let Some(s) = field(&refrigeration, samsung_key).and_then(as_str) {
            out.push((point, Value::Bool(s.eq_ignore_ascii_case("On"))));
        }
    }

    let energy = coap::get(conn, seq, "/energy/consumption/vs/0").await?;
    if let Some(p) = field(&energy, "x.com.samsung.da.instantaneousPower").and_then(as_f64) {
        out.push((POWER, Value::Float(p)));
    }
    if let Some(e) = field(&energy, "x.com.samsung.da.cumulativePower").and_then(as_f64) {
        out.push((ENERGY, Value::Float(e)));
    }

    let lock = coap::get(conn, seq, "/status/lock/vs/0").await?;
    if let Some(s) = field(&lock, "x.com.samsung.da.childlock").and_then(as_str) {
        out.push((CHILD_LOCK, Value::Bool(s.eq_ignore_ascii_case("Locked"))));
    }

    Ok(out)
}

/// Read the washing machine's points over an established DTLS session.
/// Read-only; a failed GET propagates so the caller reconnects.
pub async fn read_washer(
    conn: &DTLSConn,
    seq: &mut Seq,
) -> anyhow::Result<Vec<(&'static str, Value)>> {
    let mut out = Vec::new();

    let power = coap::get(conn, seq, "/power/0").await?;
    if let Some(on) = field(&power, "value").and_then(as_bool) {
        out.push((WASHER_POWER, Value::Bool(on)));
    }

    let op = coap::get(conn, seq, "/operational/state/0").await?;
    if let Some(state) = field(&op, "currentMachineState").and_then(as_str) {
        out.push((
            WASHER_RUNNING,
            Value::Bool(state.eq_ignore_ascii_case("active")),
        ));
        out.push((WASHER_STATE, Value::Text(state.into())));
    }
    if let Some(job) = field(&op, "currentJobState").and_then(as_str) {
        out.push((WASHER_JOB, Value::Text(job.into())));
    }
    if let Some(remaining) = field(&op, "remainingTime").and_then(as_str) {
        out.push((WASHER_REMAINING, Value::Text(remaining.into())));
    }
    if let Some(progress) = field(&op, "progressPercentage").and_then(as_f64) {
        out.push((WASHER_PROGRESS, Value::Float(progress)));
    }

    let energy = coap::get(conn, seq, "/energy/consumption/vs/0").await?;
    if let Some(p) = field(&energy, "x.com.samsung.da.instantaneousPower").and_then(as_f64) {
        out.push((POWER, Value::Float(p)));
    }

    let lock = coap::get(conn, seq, "/kidslock/0").await?;
    if let Some(locked) = field(&lock, "value").and_then(as_bool) {
        out.push((CHILD_LOCK, Value::Bool(locked)));
    }

    let remote = coap::get(conn, seq, "/remotectrl/0").await?;
    if let Some(enabled) = field(&remote, "value").and_then(as_bool) {
        out.push((WASHER_REMOTE, Value::Bool(enabled)));
    }

    Ok(out)
}

/// Map a writable fridge point and its (validated) value to the OCF resource
/// href and the CBOR body that changes it. `None` means the point is not
/// writable on this appliance.
pub fn fridge_write(key: &str, value: &Value) -> Option<(&'static str, Cbor)> {
    match key {
        // Setpoints are written per zone with `temperature` as a CBOR integer.
        // (The resource *reads* the setpoint back as a float, but a float write
        // is rejected with 5.00; whole degrees as an integer are accepted.)
        FREEZER_TARGET => Some(("/temperature/desired/freezer/0", temperature_body(value)?)),
        COOLER_TARGET => Some(("/temperature/desired/cooler/0", temperature_body(value)?)),
        RAPID_FREEZE => Some((
            "/refrigeration/vs/0",
            on_off_body("x.com.samsung.da.rapidFreezing", value)?,
        )),
        RAPID_FRIDGE => Some((
            "/refrigeration/vs/0",
            on_off_body("x.com.samsung.da.rapidFridge", value)?,
        )),
        _ => None,
    }
}

/// `{ "temperature": <whole degrees> }` as a CBOR integer.
fn temperature_body(value: &Value) -> Option<Cbor> {
    let n = value.as_f64()?;
    // Round to a whole degree without an f64→int cast (clippy pedantic).
    let rounded: i64 = format!("{n:.0}").parse().ok()?;
    Some(Cbor::Map(vec![(
        Cbor::Text("temperature".to_owned()),
        Cbor::Integer(rounded.into()),
    )]))
}

/// `{ "<samsung_key>": "On" | "Off" }` for a boolean rapid mode.
fn on_off_body(samsung_key: &str, value: &Value) -> Option<Cbor> {
    let Value::Bool(on) = value else {
        return None;
    };
    let state = if *on { "On" } else { "Off" };
    Some(Cbor::Map(vec![(
        Cbor::Text(samsung_key.to_owned()),
        Cbor::Text(state.to_owned()),
    )]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{dtls, ocf};
    use std::time::Duration;

    /// Live read of the whole fridge model. Skipped unless `SAMSUNG_LIVE_HOST`
    /// is set; needs host networking and the appliance free.
    #[tokio::test]
    async fn live_read_fridge() {
        let Ok(host) = std::env::var("SAMSUNG_LIVE_HOST") else {
            return;
        };
        let found = ocf::discover(&host, ocf::DISCO_PORT, Duration::from_secs(4))
            .await
            .expect("discovery");
        let port = *found.secure_ports.first().expect("secure port");
        let conn = dtls::connect(&host, port, Duration::from_secs(12))
            .await
            .expect("dtls");
        let mut seq = Seq::default();
        let states = read_fridge(&conn, &mut seq).await.expect("read");
        for (k, v) in &states {
            eprintln!("  {k} = {v:?}");
        }
        assert!(!states.is_empty(), "no states read");
    }

    /// Live read of the washer model. Skipped unless `SAMSUNG_WASHER_HOST` is
    /// set; needs host networking and the appliance free.
    #[tokio::test]
    async fn live_read_washer() {
        let Ok(host) = std::env::var("SAMSUNG_WASHER_HOST") else {
            return;
        };
        let found = ocf::discover(&host, ocf::DISCO_PORT, Duration::from_secs(4))
            .await
            .expect("discovery");
        let port = *found.secure_ports.first().expect("secure port");
        let conn = dtls::connect(&host, port, Duration::from_secs(12))
            .await
            .expect("dtls");
        let mut seq = Seq::default();
        let states = read_washer(&conn, &mut seq).await.expect("read");
        for (k, v) in &states {
            eprintln!("  {k} = {v:?}");
        }
        assert!(!states.is_empty(), "no states read");
    }
}
