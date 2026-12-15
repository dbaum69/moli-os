//! CoAP requests over an established DTLS session.
//!
//! Each OCF resource is read with a confirmable `GET <href>` carrying an
//! `Accept: application/cbor`; the appliance answers `2.05 Content` with a CBOR
//! body. Individual resources (a temperature, a door, the energy block) fit in
//! one datagram, so block-wise transfer is not needed here — only the full
//! `/oic/res` directory is large, and discovery reads that in the clear (see
//! [`crate::ocf`]).

use std::time::Duration;

use anyhow::Context as _;
use ciborium::value::Value as Cbor;
use coap_lite::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType};
use webrtc_dtls::conn::DTLSConn;
use webrtc_util::Conn as _;

/// How long to wait for a resource read to answer.
const READ_TIMEOUT: Duration = Duration::from_secs(6);

/// A small rolling counter for CoAP message ids / tokens within one session.
#[derive(Debug, Default)]
pub(crate) struct Seq(u16);

impl Seq {
    fn next(&mut self) -> u16 {
        self.0 = self.0.wrapping_add(1);
        self.0
    }
}

/// `GET href` over `conn`, returning the decoded CBOR body.
///
/// Samsung's firmware intermittently answers `5.00 Internal Server Error` to a
/// read — the first request on a fresh session, or any read while another
/// client (e.g. a second hub) is talking to the appliance at the same time. A
/// GET is idempotent, so a single retry absorbs these without dropping the
/// session and forcing a reconnect.
pub(crate) async fn get(conn: &DTLSConn, seq: &mut Seq, href: &str) -> anyhow::Result<Cbor> {
    let (code, payload) = get_once(conn, seq, href).await?;
    let (code, payload) = if matches!(
        code,
        MessageClass::Response(ResponseType::InternalServerError)
    ) {
        get_once(conn, seq, href).await?
    } else {
        (code, payload)
    };
    match code {
        MessageClass::Response(ResponseType::Content) => {}
        other => anyhow::bail!("{href} a répondu {other:?}"),
    }
    ciborium::de::from_reader::<Cbor, _>(payload.as_slice())
        .with_context(|| format!("CBOR invalide pour {href}"))
}

/// One GET attempt; returns the response code and body so [`get`] can retry
/// `5.00`.
async fn get_once(
    conn: &DTLSConn,
    seq: &mut Seq,
    href: &str,
) -> anyhow::Result<(MessageClass, Vec<u8>)> {
    let mid = seq.next();
    let token = mid.to_be_bytes().to_vec();

    let mut packet = Packet::new();
    packet.header.set_type(MessageType::Confirmable);
    packet.header.code = MessageClass::Request(RequestType::Get);
    packet.header.message_id = mid;
    packet.set_token(token.clone());
    for segment in href.split('/').filter(|s| !s.is_empty()) {
        packet.add_option(CoapOption::UriPath, segment.as_bytes().to_vec());
    }
    packet.add_option(CoapOption::Accept, vec![60]); // application/cbor

    let bytes = packet.to_bytes().context("encodage CoAP")?;
    conn.send(&bytes).await.context("envoi CoAP")?;

    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(READ_TIMEOUT, conn.recv(&mut buf))
        .await
        .with_context(|| format!("pas de réponse pour {href}"))?
        .context("réception CoAP")?;
    let response = Packet::from_bytes(&buf[..n]).context("décodage CoAP")?;

    if response.get_token() != token.as_slice() {
        anyhow::bail!("réponse CoAP d'un autre jeton pour {href}");
    }
    Ok((response.header.code, response.payload))
}

/// `POST body` to `href` over `conn` (an OCF resource update). The body is the
/// changed property only; the appliance answers `2.04 Changed` (some firmwares
/// `2.05 Content`).
///
/// Samsung's firmware answers the first write to a resource on a fresh session
/// with `5.00 Internal Server Error`; a second, identical write succeeds. These
/// writes are idempotent (they set a value, not toggle it), so a single retry
/// on `5.00` makes the first command after a reconnect reliable.
pub(crate) async fn post(
    conn: &DTLSConn,
    seq: &mut Seq,
    href: &str,
    body: &Cbor,
) -> anyhow::Result<()> {
    let code = post_once(conn, seq, href, body).await?;
    let code = if matches!(
        code,
        MessageClass::Response(ResponseType::InternalServerError)
    ) {
        post_once(conn, seq, href, body).await?
    } else {
        code
    };
    match code {
        MessageClass::Response(ResponseType::Changed | ResponseType::Content) => Ok(()),
        other => anyhow::bail!("l'appareil a refusé l'écriture {href} ({other:?})"),
    }
}

/// One POST attempt; returns the response code so [`post`] can retry `5.00`.
async fn post_once(
    conn: &DTLSConn,
    seq: &mut Seq,
    href: &str,
    body: &Cbor,
) -> anyhow::Result<MessageClass> {
    let mid = seq.next();
    let token = mid.to_be_bytes().to_vec();

    let mut payload = Vec::new();
    ciborium::ser::into_writer(body, &mut payload).context("encodage CBOR")?;

    let mut packet = Packet::new();
    packet.header.set_type(MessageType::Confirmable);
    packet.header.code = MessageClass::Request(RequestType::Post);
    packet.header.message_id = mid;
    packet.set_token(token.clone());
    for segment in href.split('/').filter(|s| !s.is_empty()) {
        packet.add_option(CoapOption::UriPath, segment.as_bytes().to_vec());
    }
    packet.add_option(CoapOption::ContentFormat, vec![60]); // application/cbor
    packet.add_option(CoapOption::Accept, vec![60]);
    packet.payload = payload;

    let bytes = packet.to_bytes().context("encodage CoAP")?;
    conn.send(&bytes).await.context("envoi CoAP")?;

    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(READ_TIMEOUT, conn.recv(&mut buf))
        .await
        .with_context(|| format!("pas de réponse pour l'écriture {href}"))?
        .context("réception CoAP")?;
    let response = Packet::from_bytes(&buf[..n]).context("décodage CoAP")?;

    if response.get_token() != token.as_slice() {
        anyhow::bail!("réponse CoAP d'un autre jeton pour {href}");
    }
    Ok(response.header.code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{cert, dtls, ocf};

    /// Live read of one fridge resource over DTLS. Skipped unless
    /// `SAMSUNG_LIVE_HOST` is set; needs host networking.
    #[tokio::test]
    async fn live_read_freezer_setpoint() {
        let Ok(host) = std::env::var("SAMSUNG_LIVE_HOST") else {
            return;
        };
        let _ = cert::CLIENT_UUID; // keep cert in the dependency path
        let found = ocf::discover(&host, ocf::DISCO_PORT, Duration::from_secs(4))
            .await
            .expect("discovery");
        let port = *found.secure_ports.first().expect("a secure port");
        let conn = dtls::connect(&host, port, Duration::from_secs(12))
            .await
            .expect("dtls");
        let mut seq = Seq::default();
        let value = get(&conn, &mut seq, "/temperature/desired/freezer/0")
            .await
            .expect("read");
        eprintln!("freezer setpoint resource = {value:?}");
    }

    /// Live write that changes nothing: read the freezer setpoint, write the
    /// same value back, and confirm the appliance accepts the POST. Skipped
    /// unless `SAMSUNG_LIVE_HOST` is set; needs host networking.
    #[tokio::test]
    async fn live_write_same_setpoint() {
        let Ok(host) = std::env::var("SAMSUNG_LIVE_HOST") else {
            return;
        };
        let found = ocf::discover(&host, ocf::DISCO_PORT, Duration::from_secs(4))
            .await
            .expect("discovery");
        let port = *found.secure_ports.first().expect("a secure port");
        let conn = dtls::connect(&host, port, Duration::from_secs(12))
            .await
            .expect("dtls");
        let mut seq = Seq::default();
        let states = crate::model::read_fridge(&conn, &mut seq)
            .await
            .expect("read");
        let (_, value) = states
            .iter()
            .find(|(k, _)| *k == crate::model::FREEZER_TARGET)
            .expect("freezer setpoint present");
        let (href, body) =
            crate::model::fridge_write(crate::model::FREEZER_TARGET, value).expect("writable");
        post(&conn, &mut seq, href, &body)
            .await
            .expect("setpoint write");

        // Rapid-fridge to its current value (harmless): exercises the enum path.
        let (_, rv) = states
            .iter()
            .find(|(k, _)| *k == crate::model::RAPID_FRIDGE)
            .expect("rapid present");
        let (rh, rb) =
            crate::model::fridge_write(crate::model::RAPID_FRIDGE, rv).expect("writable");
        post(&conn, &mut seq, rh, &rb).await.expect("rapid write");
        eprintln!("écritures (identiques) consigne + mode rapide acceptées");
    }

    /// Read the freezer setpoint off `/temperature/desired/freezer/0`.
    async fn read_target(conn: &DTLSConn, seq: &mut Seq) -> f64 {
        let m = get(conn, seq, "/temperature/desired/freezer/0")
            .await
            .expect("read");
        let Cbor::Map(entries) = m else { panic!("map") };
        let (_, t) = entries
            .iter()
            .find(|(k, _)| matches!(k, Cbor::Text(s) if s == "temperature"))
            .expect("temperature field");
        match t {
            Cbor::Float(f) => *f,
            Cbor::Integer(i) => {
                let n: i128 = (*i).into();
                i32::try_from(n).map(f64::from).expect("small int")
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    /// End-to-end proof of control: nudge the freezer setpoint by 1°C, read it
    /// back, then restore the original. Reversible; skipped unless
    /// `SAMSUNG_LIVE_HOST` is set. Needs host networking.
    #[tokio::test]
    async fn live_roundtrip_setpoint() {
        let Ok(host) = std::env::var("SAMSUNG_LIVE_HOST") else {
            return;
        };
        let found = ocf::discover(&host, ocf::DISCO_PORT, Duration::from_secs(4))
            .await
            .expect("discovery");
        let port = *found.secure_ports.first().expect("a secure port");
        let conn = dtls::connect(&host, port, Duration::from_secs(12))
            .await
            .expect("dtls");
        let mut seq = Seq::default();

        let original = read_target(&conn, &mut seq).await;
        let nudged = original - 1.0; // colder: harmless
        eprintln!("consigne congélateur: {original} -> {nudged}");

        let (href, body) = crate::model::fridge_write(
            crate::model::FREEZER_TARGET,
            &moli_core::Value::Float(nudged),
        )
        .expect("writable");
        post(&conn, &mut seq, href, &body)
            .await
            .expect("write nudge");

        tokio::time::sleep(Duration::from_secs(4)).await;
        let after = read_target(&conn, &mut seq).await;
        eprintln!("relecture après écriture = {after}");

        // Restore no matter what the read showed, then assert.
        let (href, body) = crate::model::fridge_write(
            crate::model::FREEZER_TARGET,
            &moli_core::Value::Float(original),
        )
        .expect("writable");
        post(&conn, &mut seq, href, &body)
            .await
            .expect("restore write");

        assert!(
            (after - nudged).abs() < 0.5,
            "setpoint did not take: wanted {nudged}, read {after}"
        );
    }
}
