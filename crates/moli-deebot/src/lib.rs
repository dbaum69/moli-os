//! Ecovacs Deebot vacuum over the Ecovacs cloud API, native to moli-os.
//!
//! Build status: **M1** — the cloud login and device enumeration ([`api`]) are
//! in place and validated against a real account. State (MQTT/XMPP) and the
//! device model land in M2–M5; until then the driver only authenticates and
//! publishes nothing.

mod api;
mod config;

pub use api::Ecovacs;
pub use config::Config;

use moli_runtime::{BoxFuture, CommandRequest, Driver, DriverCtx};

#[derive(Debug)]
pub struct Deebot {
    config: Config,
}

impl Deebot {
    #[must_use]
    pub fn new(config: Config) -> Self {
        Self { config }
    }
}

impl Driver for Deebot {
    fn kind(&self) -> &'static str {
        "deebot"
    }

    fn run<'a>(&'a self, ctx: &'a mut DriverCtx) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(run(self, ctx))
    }
}

async fn run(driver: &Deebot, ctx: &mut DriverCtx) -> anyhow::Result<()> {
    tracing::info!(
        instance = %ctx.instance(),
        account = %driver.config.account,
        country = %driver.config.country,
        continent = %driver.config.continent(),
        "driver deebot (M1 : auth seulement, pas encore d'appareils)"
    );
    ctx.ready();
    // M2+ wires the cloud session, device model and state. Refuse commands for
    // now.
    while let Some(command) = ctx.next_command().await {
        refuse(command);
    }
    Ok(())
}

fn refuse(command: CommandRequest) {
    command.reply(Err("driver deebot : transport pas encore implémenté (M2+)".to_owned()));
}
