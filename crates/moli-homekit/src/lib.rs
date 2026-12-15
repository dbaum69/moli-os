//! Moli OS HomeKit (HAP) bridge — exposes hub devices to Apple Home.
//!
//! **M2**: real hub devices are mapped to HomeKit accessories, one accessory
//! per mappable point. Reads pull live hub state (`on_read_async`), writes are
//! routed back to the hub (`on_update_async`), and hub state changes are pushed
//! to controllers (`hub.subscribe()` → characteristic `set_value`).
//!
//! Mapped now: OnOff (writable) → Switch; Temperature, Humidity, Contact,
//! Occupancy, WaterLeak → the matching sensor. M3 will add brightness/colour
//! (Lightbulb), Lock and WindowCovering.
//!
//! Built on a vendored, dependency-patched fork of the `hap` accessory crate
//! (the only Rust HAP accessory/server library; see `crates/hap`).

mod config;

pub use config::Config;

use std::collections::HashMap;
use std::path::Path;

use anyhow::Context as _;
use futures::future::BoxFuture;
use hap::{
    Config as HapConfig, HapType, MacAddress, Pin,
    characteristic::HapCharacteristic,
    accessory::{
        AccessoryCategory, AccessoryInformation, bridge::BridgeAccessory,
        contact_sensor::ContactSensorAccessory,
        humidity_sensor::HumiditySensorAccessory, leak_sensor::LeakSensorAccessory,
        light_sensor::LightSensorAccessory,
        lightbulb::LightbulbAccessory,
        occupancy_sensor::OccupancySensorAccessory,
        smoke_sensor::SmokeSensorAccessory,
        stateless_programmable_switch::StatelessProgrammableSwitchAccessory,
        switch::SwitchAccessory,
        temperature_sensor::TemperatureSensorAccessory,
    },
    server::{IpServer, Server},
    storage::{FileStorage, Storage},
};
use moli_core::{Device, DeviceId, Event, Origin, PointId, Semantic, Value};
use moli_runtime::Hub;
use tokio::sync::broadcast::error::RecvError;
use tokio_util::sync::CancellationToken;

type BoxErr = Box<dyn std::error::Error + Send + Sync>;

/// Last value pushed hub→HomeKit per point. `set_value` fires the write
/// (`on_update`) callback, so a push would otherwise echo straight back to the
/// hub (feedback loop). The write callbacks skip a value equal to the last
/// pushed one. Keyed by `PointId` string.
type Guard = std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, serde_json::Value>>>;

/// `hap`'s own `AccPtr`, named structurally (its `pointer` module
/// is private): a shared, async-locked boxed accessory.
type AccPtr =
    std::sync::Arc<futures::lock::Mutex<Box<dyn hap::accessory::HapAccessory>>>;

/// Shared live `(hue 0..360, saturation 0..100)` for one colour Lightbulb.
/// HomeKit writes Hue and Saturation as two separate characteristics; the hub
/// has a single writable `color` text point (hex). Both write callbacks and the
/// push loop keep this in step so either write composes with the current value
/// of the other before it is folded into one `#rrggbb` write.
type Hsv = std::sync::Arc<std::sync::Mutex<(f32, f32)>>;

/// How a hub point is shown in HomeKit.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Map {
    Switch,
    Temperature,
    Humidity,
    Contact,
    Occupancy,
    Leak,
    Smoke,
    Light,
    /// A stateless button/remote: a hub `press` event fires a single-press.
    Button,
    // Lightbulb characteristics (several share one accessory).
    LightOn,
    LightBright,
    LightCt,
    LightHue,
    LightSat,
}

impl Map {
    /// The HAP service type carrying the mapped characteristic.
    fn service(self) -> HapType {
        match self {
            Map::Switch => HapType::Switch,
            Map::Temperature => HapType::TemperatureSensor,
            Map::Humidity => HapType::HumiditySensor,
            Map::Contact => HapType::ContactSensor,
            Map::Occupancy => HapType::OccupancySensor,
            Map::Leak => HapType::LeakSensor,
            Map::Smoke => HapType::SmokeSensor,
            Map::Light => HapType::LightSensor,
            Map::Button => HapType::StatelessProgrammableSwitch,
            Map::LightOn | Map::LightBright | Map::LightCt | Map::LightHue | Map::LightSat => {
                HapType::Lightbulb
            }
        }
    }

    /// The HAP characteristic that reflects the point's value.
    fn characteristic(self) -> HapType {
        match self {
            Map::Switch => HapType::PowerState,
            Map::Temperature => HapType::CurrentTemperature,
            Map::Humidity => HapType::CurrentRelativeHumidity,
            Map::Contact => HapType::ContactSensorState,
            Map::Occupancy => HapType::OccupancyDetected,
            Map::Leak => HapType::LeakDetected,
            Map::Smoke => HapType::SmokeDetected,
            Map::Light => HapType::CurrentLightLevel,
            Map::Button => HapType::ProgrammableSwitchEvent,
            Map::LightOn => HapType::PowerState,
            Map::LightBright => HapType::Brightness,
            Map::LightCt => HapType::ColorTemperature,
            Map::LightHue => HapType::Hue,
            Map::LightSat => HapType::Saturation,
        }
    }

    /// Converts a hub [`Value`] into the JSON the characteristic expects.
    fn to_json(self, v: &Value) -> Option<serde_json::Value> {
        match self {
            Map::Switch | Map::LightOn => as_bool(v).map(serde_json::Value::from),
            Map::Temperature | Map::Humidity => {
                v.as_f64().map(|n| serde_json::Value::from(n as f32))
            }
            // Brightness (0..100 %) and ColorTemperature (mireds) are HAP ints.
            Map::LightBright | Map::LightCt => {
                v.as_f64().map(|n| serde_json::Value::from(n as i32))
            }
            // Hue (0..360°) and Saturation (0..100 %) are HAP floats, taken
            // straight from the hub's read-only `color.hue` / `color.saturation`.
            Map::LightHue | Map::LightSat => {
                v.as_f64().map(|n| serde_json::Value::from(n as f32))
            }
            // HAP ContactSensorState: 0 = contact detected (closed), 1 = open.
            Map::Contact => as_bool(v).map(|b| serde_json::Value::from(u8::from(!b))),
            // HAP OccupancyDetected / LeakDetected / SmokeDetected: 1 = detected.
            Map::Occupancy | Map::Leak | Map::Smoke => {
                as_bool(v).map(|b| serde_json::Value::from(u8::from(b)))
            }
            // CurrentLightLevel in lux (HAP float).
            Map::Light => v.as_f64().map(|n| serde_json::Value::from(n as f32)),
            // A button: any hub press event fires a single-press (0).
            Map::Button => Some(serde_json::Value::from(0_u8)),
        }
    }
}

fn as_bool(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        _ => None,
    }
}

/// Chooses a mapping for a point from its semantic and whether it is writable.
fn map_point(semantic: Semantic, writable: bool) -> Option<Map> {
    match semantic {
        Semantic::OnOff if writable => Some(Map::Switch),
        Semantic::Temperature => Some(Map::Temperature),
        Semantic::Humidity => Some(Map::Humidity),
        Semantic::Contact => Some(Map::Contact),
        Semantic::Occupancy => Some(Map::Occupancy),
        Semantic::WaterLeak => Some(Map::Leak),
        Semantic::Smoke => Some(Map::Smoke),
        Semantic::Illuminance => Some(Map::Light),
        Semantic::Press => Some(Map::Button),
        _ => None,
    }
}

/// A live link between a hub point and the HomeKit characteristic mirroring it,
/// used to push hub changes to controllers.
struct Link {
    point: PointId,
    map: Map,
    accessory: AccPtr,
    /// Set only on `LightHue` / `LightSat` links: the shared HSV state to keep
    /// current as the hub pushes colour changes, so HomeKit writes compose.
    hsv: Option<Hsv>,
}

/// Everything one bridged hub device owns in HomeKit: its accessories (handles
/// kept so they can be removed when the device leaves) and the point→char links
/// that mirror hub state to it.
struct DeviceEntry {
    accessories: Vec<AccPtr>,
    links: Vec<Link>,
}

/// Run the HomeKit bridge until `cancel` fires.
pub async fn run(
    config: Config,
    hub: Hub,
    data_dir: &Path,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    let dir = data_dir.join("homekit");
    tokio::fs::create_dir_all(&dir).await.ok();
    let mut storage = FileStorage::new(&dir).await.context("coffre HomeKit")?;

    let hap_config = match storage.load_config().await {
        Ok(existing) => existing,
        Err(_) => {
            let fresh = HapConfig {
                pin: parse_pin(&config.pin)?,
                name: config.name.clone(),
                device_id: random_mac(),
                category: AccessoryCategory::Bridge,
                ..Default::default()
            };
            storage.save_config(&fresh).await.context("écriture config HomeKit")?;
            fresh
        }
    };

    let server = IpServer::new(hap_config, storage).await.context("serveur HAP")?;

    // HomeKit requires a Bridge accessory at aid 1; bridged devices start at aid 2.
    let bridge_info = AccessoryInformation {
        name: config.name.clone(),
        manufacturer: "Moli".to_owned(),
        model: "moli-os".to_owned(),
        serial_number: "moli-bridge-1".to_owned(),
        firmware_revision: Some("1.0".to_owned()),
        ..Default::default()
    };
    let bridge = BridgeAccessory::new(1, bridge_info).context("accessoire Bridge")?;
    server.add_accessory(bridge).await?;

    let guard: Guard = Guard::default();
    // Bridged devices, keyed by hub `DeviceId`. The map is the single source of
    // truth for both pushing hub→HomeKit (its links) and removing a device's
    // accessories when it leaves. Accessories start at aid 2 (1 is the bridge).
    let mut bridged: HashMap<DeviceId, DeviceEntry> = HashMap::new();
    let mut aid: u64 = 2;

    // Subscribe before taking the snapshot so no device event is missed in the
    // gap. Drivers (notably z2m) register devices asynchronously after boot;
    // rather than waiting for the count to settle, we seed from the current
    // snapshot and then add/remove accessories live as the hub emits events.
    let mut rx = hub.subscribe();
    let seed: Vec<std::sync::Arc<Device>> =
        hub.snapshot().devices.into_iter().map(|v| v.device.clone()).collect();
    for device in seed {
        add_device(&server, &device, &hub, &guard, &mut aid, &mut bridged).await;
    }

    tracing::info!(
        name = %config.name,
        devices = bridged.len(),
        "pont HomeKit : prêt (dynamique)"
    );

    tokio::select! {
        result = server.run_handle() => {
            result.map_err(|e| anyhow::anyhow!("serveur HAP : {e}"))?;
        }
        () = async {
            loop {
                let event = match rx.recv().await {
                    Ok(e) => e,
                    Err(RecvError::Lagged(_)) => continue,
                    // The hub's event stream closed (only at shutdown). Do NOT
                    // return: that would collapse the `select!`, drop the server
                    // mid-run and tear down mDNS. Keep this arm pending so the
                    // server keeps serving until `cancel` fires.
                    Err(RecvError::Closed) => std::future::pending::<Event>().await,
                };
                match event {
                    Event::State { point, value, .. } => {
                        push_state(&bridged, &guard, &point, &value).await;
                    }
                    Event::DeviceUpserted { device } | Event::DeviceRestored { device, .. } => {
                        add_device(&server, &device, &hub, &guard, &mut aid, &mut bridged).await;
                    }
                    Event::DeviceRemoved { device } => {
                        if let Some(entry) = bridged.remove(&device) {
                            for acc in &entry.accessories {
                                if let Err(e) = server.remove_accessory(acc).await {
                                    tracing::debug!(%device, error = %e, "retrait accessoire HomeKit échoué");
                                }
                            }
                            tracing::info!(%device, "accessoires HomeKit retirés");
                        }
                    }
                    _ => {}
                }
            }
        } => {}
        () = cancel.cancelled() => tracing::info!("pont HomeKit : arrêt"),
    }
    Ok(())
}

/// Builds and registers the HomeKit accessories for one hub device, recording
/// them in `bridged` so hub state reaches them (via [`push_state`]) and they
/// can be removed when the device leaves. A device already bridged, a Matter or
/// `personnes` virtual, or one with no mappable points is skipped.
async fn add_device(
    server: &IpServer,
    device: &Device,
    hub: &Hub,
    guard: &Guard,
    aid: &mut u64,
    bridged: &mut HashMap<DeviceId, DeviceEntry>,
) {
    // Skip devices that would be duplicates in Apple Home: Matter devices
    // commission directly to HomeKit on their own, `personnes` is a
    // Moli-internal presence virtual, and `hue` is bridged natively by the Hue
    // bridge the user added to Apple Home.
    if matches!(device.id.instance().as_str(), "matter" | "personnes" | "hue") {
        return;
    }
    // Aqara devices live on `z2m` (so can't be excluded by instance) but are
    // moving to the user's Aqara G2H Pro hub, which bridges them to Apple Home
    // natively. Exclude them by manufacturer to avoid duplicates.
    if device
        .manufacturer
        .as_ref()
        .is_some_and(|m| matches!(m.to_string().to_ascii_lowercase().as_str(), "aqara" | "lumi"))
    {
        return;
    }
    if bridged.contains_key(&device.id) {
        return;
    }
    match build_device(server, device, hub, guard, aid).await {
        Ok(entry) if !entry.accessories.is_empty() => {
            tracing::info!(device = %device.id, accessories = entry.accessories.len(), "accessoires HomeKit ajoutés");
            bridged.insert(device.id.clone(), entry);
        }
        Ok(_) => {}
        Err(e) => tracing::warn!(device = %device.id, error = %e, "construction accessoire HomeKit échouée"),
    }
}

/// Pushes one hub state change to every HomeKit characteristic mirroring it.
async fn push_state(
    bridged: &HashMap<DeviceId, DeviceEntry>,
    guard: &Guard,
    point: &PointId,
    value: &Value,
) {
    for entry in bridged.values() {
        for link in entry.links.iter().filter(|l| &l.point == point) {
            let Some(json) = link.map.to_json(value) else {
                continue;
            };
            // Keep the shared HSV state current so a later HomeKit colour write
            // composes with the value the hub last reported for the sibling.
            if let (Some(hsv), Some(n)) = (&link.hsv, value.as_f64()) {
                if let Ok(mut st) = hsv.lock() {
                    #[allow(clippy::cast_possible_truncation)]
                    match link.map {
                        Map::LightHue => st.0 = n as f32,
                        Map::LightSat => st.1 = n as f32,
                        _ => {}
                    }
                }
            }
            // Record what we're about to push so the write callback that
            // set_value triggers recognises it as an echo and skips it.
            if let Ok(mut m) = guard.lock() {
                m.insert(point.as_str().to_owned(), json.clone());
            }
            let mut acc = link.accessory.lock().await;
            if let Some(service) = acc.get_mut_service(link.map.service()) {
                if let Some(ch) = service.get_mut_characteristic(link.map.characteristic()) {
                    if let Err(e) = ch.set_value(json).await {
                        tracing::debug!(%point, error = %e, "push HomeKit échoué");
                    }
                }
            }
        }
    }
}

/// Builds (without registering in `bridged`) the accessories and links for one
/// device, adding each accessory to the server as it goes.
async fn build_device(
    server: &IpServer,
    device: &Device,
    hub: &Hub,
    guard: &Guard,
    aid: &mut u64,
) -> anyhow::Result<DeviceEntry> {
    let mut accessories: Vec<AccPtr> = Vec::new();
    let mut links: Vec<Link> = Vec::new();
    {
        let manufacturer = device
            .manufacturer
            .as_ref()
            .map_or_else(|| "Moli".to_owned(), |m| m.to_string());
        let model = device
            .model
            .as_ref()
            .map_or_else(|| "device".to_owned(), |m| m.to_string());
        let base = truncate_bytes(&device.native_name, 64);

        // --- Light device: fold On + Brightness + ColorTemperature into one
        // Lightbulb accessory (instead of a bare switch). RGB colour is not
        // mapped yet (the hub's writable colour point is a text format).
        let on_pt = device
            .points
            .iter()
            .find(|p| p.semantic == Semantic::OnOff && p.access.write);
        let bri_pt = device
            .points
            .iter()
            .find(|p| p.semantic == Semantic::Brightness && p.access.write);
        let ct_pt = device
            .points
            .iter()
            .find(|p| p.semantic == Semantic::ColorTemp && p.access.write);

        if let (Some(on_pt), true) = (on_pt, bri_pt.is_some() || ct_pt.is_some()) {
            let on_point = PointId::new(&device.id, &on_pt.key);
            let info = AccessoryInformation {
                name: base.clone(),
                manufacturer: manufacturer.clone(),
                model: model.clone(),
                serial_number: on_point.as_str().to_owned(),
                firmware_revision: Some("1.0".to_owned()),
                ..Default::default()
            };
            let mut acc = LightbulbAccessory::new(*aid, info).context("accessoire Lightbulb")?;
            acc.lightbulb
                .power_state
                .0.on_read_async(Some(read_bool(hub.clone(), on_point.clone())));
            acc.lightbulb
                .power_state
                .0.on_update_async(Some(write_bool(hub.clone(), on_point.clone(), guard.clone())));

            let bri_point = bri_pt.map(|p| PointId::new(&device.id, &p.key));
            match (&bri_point, acc.lightbulb.brightness.as_mut()) {
                (Some(bp), Some(c)) => {
                    c.0.on_read_async(Some(read_i32(hub.clone(), bp.clone())));
                    c.0.on_update_async(Some(write_i32(hub.clone(), bp.clone(), guard.clone())));
                }
                _ => acc.lightbulb.brightness = None,
            }

            let ct_point = ct_pt.map(|p| PointId::new(&device.id, &p.key));
            match (&ct_point, acc.lightbulb.color_temperature.as_mut()) {
                (Some(cp), Some(c)) => {
                    c.0.on_read_async(Some(read_i32(hub.clone(), cp.clone())));
                    c.0.on_update_async(Some(write_i32(hub.clone(), cp.clone(), guard.clone())));
                }
                _ => acc.lightbulb.color_temperature = None,
            }

            // --- RGB colour: HomeKit Hue + Saturation. The hub exposes a single
            // writable `color` text point (hex) plus read-only `color.hue`
            // (0..360°) and `color.saturation` (0..100 %). Read is direct; a
            // write folds the current hue+sat into one `#rrggbb` write.
            let color_pt = device
                .points
                .iter()
                .find(|p| p.key.as_ref() == "color" && p.access.write);
            let hue_pt = device.points.iter().find(|p| p.key.as_ref() == "color.hue");
            let sat_pt = device.points.iter().find(|p| p.key.as_ref() == "color.saturation");
            let color_links = match (color_pt, hue_pt, sat_pt) {
                (Some(cp), Some(hp), Some(sp)) => {
                    let color_point = PointId::new(&device.id, &cp.key);
                    let hue_point = PointId::new(&device.id, &hp.key);
                    let sat_point = PointId::new(&device.id, &sp.key);
                    let hsv: Hsv = std::sync::Arc::new(std::sync::Mutex::new((
                        current_f32(hub, &hue_point).unwrap_or(0.0),
                        current_f32(hub, &sat_point).unwrap_or(0.0),
                    )));
                    if let Some(c) = acc.lightbulb.hue.as_mut() {
                        c.0.on_read_async(Some(read_f32(hub.clone(), hue_point.clone())));
                        c.0.on_update_async(Some(write_color(
                            hub.clone(),
                            color_point.clone(),
                            hue_point.clone(),
                            guard.clone(),
                            hsv.clone(),
                            true,
                        )));
                    }
                    if let Some(c) = acc.lightbulb.saturation.as_mut() {
                        c.0.on_read_async(Some(read_f32(hub.clone(), sat_point.clone())));
                        c.0.on_update_async(Some(write_color(
                            hub.clone(),
                            color_point.clone(),
                            sat_point.clone(),
                            guard.clone(),
                            hsv.clone(),
                            false,
                        )));
                    }
                    Some((hue_point, sat_point, hsv))
                }
                _ => {
                    acc.lightbulb.hue = None;
                    acc.lightbulb.saturation = None;
                    None
                }
            };

            let accessory = server.add_accessory(acc).await?;
            *aid += 1;
            accessories.push(accessory.clone());

            {
                let mut guard = accessory.lock().await;
                if let Some(service) = guard.get_mut_service(HapType::Lightbulb) {
                    if let Some(ch) = service.get_mut_characteristic(HapType::Name) {
                        ch.set_value(serde_json::Value::String(base.clone())).await.ok();
                    }
                }
            }

            links.push(Link {
                point: on_point,
                map: Map::LightOn,
                accessory: accessory.clone(),
                hsv: None,
            });
            if let Some(bp) = bri_point {
                links.push(Link {
                    point: bp,
                    map: Map::LightBright,
                    accessory: accessory.clone(),
                    hsv: None,
                });
            }
            if let Some(cp) = ct_point {
                links.push(Link {
                    point: cp,
                    map: Map::LightCt,
                    accessory: accessory.clone(),
                    hsv: None,
                });
            }
            if let Some((hue_point, sat_point, hsv)) = color_links {
                links.push(Link {
                    point: hue_point,
                    map: Map::LightHue,
                    accessory: accessory.clone(),
                    hsv: Some(hsv.clone()),
                });
                links.push(Link {
                    point: sat_point,
                    map: Map::LightSat,
                    accessory,
                    hsv: Some(hsv),
                });
            }
            return Ok(DeviceEntry { accessories, links });
        }

        // --- Other devices: one accessory per mappable point. ---
        // A remote/button device also reports temperature, battery, etc.; those
        // would show up as useless extra tiles. When a device has a `press`
        // point, expose only its button(s).
        let has_press = device.points.iter().any(|p| p.semantic == Semantic::Press);
        let mappable: Vec<(PointId, Map, String)> = device
            .points
            .iter()
            .filter(|p| !has_press || p.semantic == Semantic::Press)
            .filter_map(|p| {
                map_point(p.semantic, p.access.write)
                    .map(|m| (PointId::new(&device.id, &p.key), m, p.label.to_string()))
            })
            .collect();

        for (point, map, label) in &mappable {
            let name = if mappable.len() > 1 {
                truncate_bytes(&format!("{base} - {label}"), 64)
            } else {
                base.clone()
            };
            let info = AccessoryInformation {
                name: name.clone(),
                manufacturer: manufacturer.clone(),
                model: model.clone(),
                serial_number: point.as_str().to_owned(),
                firmware_revision: Some("1.0".to_owned()),
                ..Default::default()
            };

            let accessory = add_accessory(server, *aid, *map, info, hub, point, guard).await?;
            *aid += 1;
            accessories.push(accessory.clone());

            // HomeKit rejects an empty Name characteristic ("out of compliance").
            // The sensor/switch service auto-adds one defaulting to ""; set it.
            {
                let mut guard = accessory.lock().await;
                if let Some(service) = guard.get_mut_service(map.service()) {
                    if let Some(ch) = service.get_mut_characteristic(HapType::Name) {
                        ch.set_value(serde_json::Value::String(name.clone())).await.ok();
                    }
                }
            }
            links.push(Link {
                point: point.clone(),
                map: *map,
                accessory,
                hsv: None,
            });
        }
    }

    Ok(DeviceEntry { accessories, links })
}

/// Builds the right accessory for `map`, wires its read (and, for a Switch,
/// write) callbacks to the hub, and adds it to the server.
async fn add_accessory(
    server: &IpServer,
    aid: u64,
    map: Map,
    info: AccessoryInformation,
    hub: &Hub,
    point: &PointId,
    guard: &Guard,
) -> anyhow::Result<AccPtr> {
    match map {
        Map::Switch => {
            let mut acc = SwitchAccessory::new(aid, info).context("accessoire Switch")?;
            let c = &mut acc.switch.power_state;
            c.0.on_read_async(Some(read_bool(hub.clone(), point.clone())));
            c.0.on_update_async(Some(write_bool(hub.clone(), point.clone(), guard.clone())));
            Ok(server.add_accessory(acc).await?)
        }
        Map::Temperature => {
            let mut acc =
                TemperatureSensorAccessory::new(aid, info).context("accessoire Temp")?;
            // HAP default CurrentTemperature range is 0..100; freezers report
            // negative values. Widen the minimum so such values stay in range
            // (HomeKit rejects the whole bridge if any value is out of range).
            acc.temperature_sensor
                .current_temperature
                .set_min_value(Some(serde_json::json!(-270.0_f32)))
                .ok();
            acc.temperature_sensor
                .current_temperature
                .0.on_read_async(Some(read_f32(hub.clone(), point.clone())));
            Ok(server.add_accessory(acc).await?)
        }
        Map::Humidity => {
            let mut acc = HumiditySensorAccessory::new(aid, info).context("accessoire Humid")?;
            acc.humidity_sensor
                .current_relative_humidity
                .0.on_read_async(Some(read_f32(hub.clone(), point.clone())));
            Ok(server.add_accessory(acc).await?)
        }
        Map::Contact => {
            let mut acc = ContactSensorAccessory::new(aid, info).context("accessoire Contact")?;
            acc.contact_sensor
                .contact_sensor_state
                .0.on_read_async(Some(read_u8(hub.clone(), point.clone(), map)));
            Ok(server.add_accessory(acc).await?)
        }
        Map::Occupancy => {
            let mut acc = OccupancySensorAccessory::new(aid, info).context("accessoire Occ")?;
            acc.occupancy_sensor
                .occupancy_detected
                .0.on_read_async(Some(read_u8(hub.clone(), point.clone(), map)));
            Ok(server.add_accessory(acc).await?)
        }
        Map::Leak => {
            let mut acc = LeakSensorAccessory::new(aid, info).context("accessoire Leak")?;
            acc.leak_sensor
                .leak_detected
                .0.on_read_async(Some(read_u8(hub.clone(), point.clone(), map)));
            Ok(server.add_accessory(acc).await?)
        }
        Map::Smoke => {
            let mut acc = SmokeSensorAccessory::new(aid, info).context("accessoire Smoke")?;
            acc.smoke_sensor
                .smoke_detected
                .0.on_read_async(Some(read_u8(hub.clone(), point.clone(), map)));
            Ok(server.add_accessory(acc).await?)
        }
        Map::Light => {
            let mut acc = LightSensorAccessory::new(aid, info).context("accessoire Light")?;
            // HAP default CurrentLightLevel min is 0.0001 lux; a 0-lux reading
            // would be out of range (rejects the whole bridge). Allow 0.
            acc.light_sensor
                .current_light_level
                .set_min_value(Some(serde_json::json!(0.0_f32)))
                .ok();
            acc.light_sensor
                .current_light_level
                .0.on_read_async(Some(read_f32(hub.clone(), point.clone())));
            Ok(server.add_accessory(acc).await?)
        }
        Map::Button => {
            // Stateless: no read/write; push_loop fires ProgrammableSwitchEvent
            // on a hub press event. Valid values 0 (single) / 1 (double) / 2 (long).
            let acc = StatelessProgrammableSwitchAccessory::new(aid, info)
                .context("accessoire Button")?;
            Ok(server.add_accessory(acc).await?)
        }
        // Lightbulb characteristics are built inline (grouped per device).
        Map::LightOn | Map::LightBright | Map::LightCt | Map::LightHue | Map::LightSat => {
            unreachable!("lightbulb accessories are built in the device loop")
        }
    }
}

fn read_bool(
    hub: Hub,
    point: PointId,
) -> impl FnMut() -> BoxFuture<'static, Result<Option<bool>, BoxErr>> + Send + Sync + 'static {
    move || {
        let hub = hub.clone();
        let point = point.clone();
        Box::pin(async move { Ok(hub.current_state(&point).and_then(|s| as_bool(&s.value))) })
    }
}

fn read_f32(
    hub: Hub,
    point: PointId,
) -> impl FnMut() -> BoxFuture<'static, Result<Option<f32>, BoxErr>> + Send + Sync + 'static {
    move || {
        let hub = hub.clone();
        let point = point.clone();
        Box::pin(async move {
            Ok(hub
                .current_state(&point)
                .and_then(|s| s.value.as_f64())
                .map(|n| n as f32))
        })
    }
}

fn read_u8(
    hub: Hub,
    point: PointId,
    map: Map,
) -> impl FnMut() -> BoxFuture<'static, Result<Option<u8>, BoxErr>> + Send + Sync + 'static {
    move || {
        let hub = hub.clone();
        let point = point.clone();
        Box::pin(async move {
            Ok(hub
                .current_state(&point)
                .and_then(|s| map.to_json(&s.value))
                .and_then(|j| j.as_u64())
                .map(|n| n as u8))
        })
    }
}

fn read_i32(
    hub: Hub,
    point: PointId,
) -> impl FnMut() -> BoxFuture<'static, Result<Option<i32>, BoxErr>> + Send + Sync + 'static {
    move || {
        let hub = hub.clone();
        let point = point.clone();
        Box::pin(async move {
            Ok(hub
                .current_state(&point)
                .and_then(|s| s.value.as_f64())
                .map(|n| n as i32))
        })
    }
}

/// Current value of a point as `f32`, if set and numeric.
fn current_f32(hub: &Hub, point: &PointId) -> Option<f32> {
    #[allow(clippy::cast_possible_truncation)]
    hub.current_state(point).and_then(|s| s.value.as_f64()).map(|n| n as f32)
}

/// HSV → `#rrggbb`, at full value (brightness is a separate hub point, so the
/// colour point carries hue+saturation only). `h` in 0..360°, `s` in 0..100 %.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss, clippy::many_single_char_names)]
fn hsv_to_hex(h: f32, s: f32) -> String {
    let h = h.rem_euclid(360.0);
    let s = (s / 100.0).clamp(0.0, 1.0);
    let v = 1.0_f32;
    let c = v * s;
    let x = c * (1.0 - ((h / 60.0) % 2.0 - 1.0).abs());
    let m = v - c;
    let (r, g, b) = match h {
        _ if h < 60.0 => (c, x, 0.0),
        _ if h < 120.0 => (x, c, 0.0),
        _ if h < 180.0 => (0.0, c, x),
        _ if h < 240.0 => (0.0, x, c),
        _ if h < 300.0 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    let to = |f: f32| ((f + m) * 255.0).round().clamp(0.0, 255.0) as u8;
    format!("#{:02x}{:02x}{:02x}", to(r), to(g), to(b))
}

/// Write callback for a Hue or Saturation characteristic. Updates the shared
/// HSV state with the new component, folds hue+saturation into one `#rrggbb`,
/// and writes the hub's `color` point. Skips values echoing our own push.
fn write_color(
    hub: Hub,
    color_point: PointId,
    read_point: PointId,
    guard: Guard,
    hsv: Hsv,
    is_hue: bool,
) -> impl FnMut(f32, f32) -> BoxFuture<'static, Result<(), BoxErr>> + Send + Sync + 'static {
    move |_old, new| {
        let hub = hub.clone();
        let color_point = color_point.clone();
        let read_point = read_point.clone();
        let guard = guard.clone();
        let hsv = hsv.clone();
        Box::pin(async move {
            if is_echo(&guard, &read_point, &serde_json::Value::from(new)) {
                return Ok(());
            }
            let hex = {
                let mut st = hsv.lock().map_err(|_| {
                    Box::new(std::io::Error::other("hsv lock empoisonné")) as BoxErr
                })?;
                if is_hue {
                    st.0 = new;
                } else {
                    st.1 = new;
                }
                hsv_to_hex(st.0, st.1)
            };
            hub.command_from(
                &color_point,
                Value::Text(hex.into()),
                Origin::Api,
                Some("HomeKit".to_owned()),
                None,
            )
            .await
            .map_err(|e| Box::new(std::io::Error::other(e.to_string())) as BoxErr)?;
            Ok(())
        })
    }
}

/// True if `want` equals the value last pushed hub→HomeKit for `point`
/// (i.e. this `on_update` is our own push echoing back, not a real write).
fn is_echo(guard: &Guard, point: &PointId, want: &serde_json::Value) -> bool {
    guard
        .lock()
        .map(|m| m.get(point.as_str()) == Some(want))
        .unwrap_or(false)
}

fn write_i32(
    hub: Hub,
    point: PointId,
    guard: Guard,
) -> impl FnMut(i32, i32) -> BoxFuture<'static, Result<(), BoxErr>> + Send + Sync + 'static {
    move |_old, new| {
        let hub = hub.clone();
        let point = point.clone();
        let guard = guard.clone();
        Box::pin(async move {
            if is_echo(&guard, &point, &serde_json::Value::from(new)) {
                return Ok(());
            }
            hub.command_from(
                &point,
                Value::Int(i64::from(new)),
                Origin::Api,
                Some("HomeKit".to_owned()),
                None,
            )
            .await
            .map_err(|e| Box::new(std::io::Error::other(e.to_string())) as BoxErr)?;
            Ok(())
        })
    }
}

fn write_bool(
    hub: Hub,
    point: PointId,
    guard: Guard,
) -> impl FnMut(bool, bool) -> BoxFuture<'static, Result<(), BoxErr>> + Send + Sync + 'static {
    move |_old, new| {
        let hub = hub.clone();
        let point = point.clone();
        let guard = guard.clone();
        Box::pin(async move {
            if is_echo(&guard, &point, &serde_json::Value::from(new)) {
                return Ok(());
            }
            hub.command_from(&point, Value::Bool(new), Origin::Api, Some("HomeKit".to_owned()), None)
                .await
                .map_err(|e| Box::new(std::io::Error::other(e.to_string())) as BoxErr)?;
            Ok(())
        })
    }
}

/// Truncate a string to at most `max` bytes, on a UTF-8 char boundary.
fn truncate_bytes(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut out = String::new();
    for ch in s.chars() {
        if out.len() + ch.len_utf8() > max {
            break;
        }
        out.push(ch);
    }
    out
}

/// Parse an `XXX-XX-XXX` setup code into a HAP [`Pin`].
fn parse_pin(s: &str) -> anyhow::Result<Pin> {
    let digits: Vec<u8> = s
        .chars()
        .filter(char::is_ascii_digit)
        .map(|c| c as u8 - b'0')
        .collect();
    let arr: [u8; 8] = digits
        .try_into()
        .map_err(|_| anyhow::anyhow!("le PIN doit avoir 8 chiffres (ex. 031-45-154)"))?;
    Pin::new(arr).map_err(|e| anyhow::anyhow!("PIN invalide : {e}"))
}

/// A locally-administered, random MAC for the HAP device id, persisted by
/// [`FileStorage`] so it stays stable once created.
fn random_mac() -> MacAddress {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let b = nanos.to_le_bytes();
    MacAddress::new([0x02, b[0], b[1], b[2], b[3], b[4]])
}
