//! DTLS 1.2 client to a Samsung OCF appliance.
//!
//! The appliance asks for a client certificate and authorises by the UUID in
//! its subject (see [`crate::cert`]). The verified configuration completes an
//! ECDHE-ECDSA-AES128-GCM-SHA256 / P-256 handshake; the appliance's own
//! certificate is self-signed and not trust-anchored, so verification is
//! skipped (the UUID binding, not a CA, is the trust here). CoAP datagrams ride
//! on top (M4).

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use tokio::net::UdpSocket;
use webrtc_dtls::config::{Config, ExtendedMasterSecretType};
use webrtc_dtls::conn::DTLSConn;

use crate::cert;

/// Open a DTLS session to `host:port`, presenting the Samsung client identity.
pub(crate) async fn connect(
    host: &str,
    port: u16,
    timeout: Duration,
) -> anyhow::Result<Arc<DTLSConn>> {
    let identity = cert::identity()?;

    let socket = UdpSocket::bind(("0.0.0.0", 0))
        .await
        .context("socket UDP")?;
    socket
        .connect((host, port))
        .await
        .with_context(|| format!("connexion {host}:{port}"))?;
    let conn: Arc<dyn webrtc_util::Conn + Send + Sync> = Arc::new(socket);

    let config = Config {
        certificates: vec![identity],
        insecure_skip_verify: true,
        extended_master_secret: ExtendedMasterSecretType::Request,
        ..Default::default()
    };

    let handshake = DTLSConn::new(conn, config, true, None);
    let dtls = tokio::time::timeout(timeout, handshake)
        .await
        .context("handshake DTLS expiré")?
        .context("handshake DTLS")?;
    Ok(Arc::new(dtls))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ocf;

    /// Live DTLS handshake against a real appliance. Skipped unless
    /// `SAMSUNG_LIVE_HOST` is set; run on the home network with host
    /// networking, and with no other client holding the appliance's single
    /// DTLS session.
    #[tokio::test]
    async fn live_handshake() {
        let Ok(host) = std::env::var("SAMSUNG_LIVE_HOST") else {
            return;
        };
        let found = ocf::discover(&host, ocf::DISCO_PORT, Duration::from_secs(4))
            .await
            .expect("discovery");
        let port = *found.secure_ports.first().expect("a secure port");
        match connect(&host, port, Duration::from_secs(12)).await {
            Ok(_session) => eprintln!("DTLS OK vers {host}:{port}"),
            Err(e) => panic!("handshake DTLS vers {host}:{port}: {e:?}"),
        }
    }
}
