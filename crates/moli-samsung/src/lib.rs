//! Samsung appliances over the local OCF API (CoAP over DTLS 1.2), no cloud.
//!
//! Discovery is a plaintext CoAP `GET /oic/res` (UDP 5683) that yields the
//! appliance's secure DTLS port; resources are read as CBOR over a DTLS session
//! authenticated by a self-signed client certificate bound to a public UUID
//! (see [`cert`]). Protocol observed on a real refrigerator (TP1X_REF_21K) and
//! washer (DA_WM_TP1_21); no code taken.
//!
//! Build status: **M4** — discovery, DTLS handshake and CoAP reads of the
//! refrigerator's resources are wired: the fridge comes online and its typed
//! states (temperatures, doors, rapid modes, energy, child lock) are published
//! on each poll. Writes (M5) are still refused; the washer model is M6.

mod cert;
mod coap;
mod config;
mod dtls;
mod model;
mod ocf;

pub use config::Config;

use std::sync::Arc;
use std::time::Duration;

use moli_core::{Device, DeviceId};
use moli_runtime::{BoxFuture, CommandRequest, Driver, DriverCtx};
use webrtc_dtls::conn::DTLSConn;

use crate::coap::Seq;
use crate::config::{Appliance, ApplianceKind};

/// How long to wait for an appliance's plaintext discovery answer.
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(4);

/// How long to wait for the DTLS handshake to complete.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(12);

#[derive(Debug)]
pub struct Samsung {
    config: Config,
}

impl Samsung {
    #[must_use]
    pub fn new(config: Config) -> Self {
        Self { config }
    }
}

impl Driver for Samsung {
    fn kind(&self) -> &'static str {
        "samsung"
    }

    fn run<'a>(&'a self, ctx: &'a mut DriverCtx) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(run(self, ctx))
    }
}

/// Build the Moli device for one configured appliance, picking its point set
/// from the appliance kind.
fn describe(ctx: &DriverCtx, appliance: &Appliance) -> Device {
    let points = match appliance.kind {
        ApplianceKind::Fridge => model::fridge_points(&appliance.writable),
        ApplianceKind::Washer => model::washer_points(),
    };
    Device {
        id: ctx.device_id(&appliance.native_id),
        instance: ctx.instance().clone(),
        native_name: appliance.native_id.clone().into(),
        manufacturer: Some("Samsung Electronics".into()),
        model: None,
        description: None,
        native_room: appliance.room.as_deref().map(Into::into),
        members: Vec::new(),
        points,
    }
}

/// Per-appliance live state: its Moli id and its current DTLS session (if any).
struct Link<'a> {
    appliance: &'a Appliance,
    id: DeviceId,
    session: Option<Arc<DTLSConn>>,
    seq: Seq,
}

async fn run(driver: &Samsung, ctx: &mut DriverCtx) -> anyhow::Result<()> {
    let mut links: Vec<Link> = Vec::new();
    for appliance in &driver.config.appliances {
        let device = describe(ctx, appliance);
        let id = device.id.clone();
        ctx.upsert_device(device);
        ctx.set_availability(&id, false);
        links.push(Link {
            appliance,
            id,
            session: None,
            seq: Seq::default(),
        });
    }
    ctx.ready();

    let every = Duration::from_secs(driver.config.poll_seconds.clamp(5, 3600));
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            command = ctx.next_command() => {
                let Some(command) = command else { return Ok(()) };
                handle_command(&mut links, command).await;
            }
            _ = tick.tick() => {
                for link in &mut links {
                    poll(ctx, link).await;
                }
            }
        }
    }
}

/// Poll one appliance: open a DTLS session if needed, then read its resources.
async fn poll(ctx: &DriverCtx, link: &mut Link<'_>) {
    if link.session.is_none() {
        match open(link.appliance).await {
            Ok(session) => {
                link.session = Some(session);
                link.seq = Seq::default();
            }
            Err(error) => {
                tracing::warn!(
                    instance = %ctx.instance(),
                    host = %link.appliance.host,
                    error = %error,
                    "connexion Samsung échouée"
                );
                ctx.set_availability(&link.id, false);
                return;
            }
        }
    }

    let Some(session) = link.session.clone() else {
        return;
    };
    let reading = match link.appliance.kind {
        ApplianceKind::Fridge => model::read_fridge(&session, &mut link.seq).await,
        ApplianceKind::Washer => model::read_washer(&session, &mut link.seq).await,
    };
    match reading {
        Ok(states) => {
            for (key, value) in states {
                ctx.set_state(&link.id, key, value);
            }
            ctx.set_availability(&link.id, true);
        }
        Err(error) => {
            tracing::warn!(
                instance = %ctx.instance(),
                host = %link.appliance.host,
                error = %error,
                "lecture Samsung échouée"
            );
            link.session = None;
            ctx.set_availability(&link.id, false);
        }
    }
}

/// Discover an appliance's secure port and open a DTLS session to it.
async fn open(appliance: &Appliance) -> anyhow::Result<Arc<DTLSConn>> {
    let found = ocf::discover(&appliance.host, appliance.disco_port, DISCOVERY_TIMEOUT).await?;
    let port = found
        .secure_ports
        .first()
        .copied()
        .ok_or_else(|| anyhow::anyhow!("aucun port sécurisé annoncé par {}", appliance.host))?;
    dtls::connect(&appliance.host, port, HANDSHAKE_TIMEOUT).await
}

/// Carry out a write command: route it to its appliance and POST the OCF
/// update over the live DTLS session. The next poll reflects the new state.
async fn handle_command(links: &mut [Link<'_>], command: CommandRequest) {
    if command.abandoned() {
        command.reply(Err("ordre expiré".to_owned()));
        return;
    }
    let Some(link) = links.iter_mut().find(|l| l.id == command.device.id) else {
        command.reply(Err("appareil inconnu".to_owned()));
        return;
    };
    if link.appliance.kind == ApplianceKind::Washer {
        command.reply(Err("lave-linge en lecture seule".to_owned()));
        return;
    }
    let Some((href, body)) = model::fridge_write(command.key.as_ref(), &command.value) else {
        command.reply(Err("point non pilotable".to_owned()));
        return;
    };
    let Some(session) = link.session.clone() else {
        command.reply(Err("appareil hors ligne".to_owned()));
        return;
    };
    match coap::post(&session, &mut link.seq, href, &body).await {
        Ok(()) => command.reply(Ok(())),
        Err(error) => command.reply(Err(error.to_string())),
    }
}
