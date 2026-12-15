//! Plaintext OCF discovery: find an appliance's secure (DTLS) port.
//!
//! Before any DTLS, an appliance answers a plaintext CoAP `GET /oic/res` on
//! UDP 5683 with its public resource directory. The secure port is written in
//! the security links' policy (`p.sec == true`, `p.port`), and the device id
//! (`di`) is there too. We ask the **filtered** directory `?rt=oic.r.doxm`,
//! which returns just the doxm link in a single small datagram (no block-wise),
//! enough to learn the port and id. The port is unauthenticated here; the DTLS
//! handshake that follows is what actually proves it.
//!
//! Format observed on a real refrigerator (`reference/fridge-state.json` is the
//! secured model; the directory answer is a CBOR array of
//! `{di, links:[{href, rt, p:{sec, port}}]}`).

use std::time::Duration;

use anyhow::Context as _;
use ciborium::value::Value as Cbor;
use coap_lite::{CoapOption, MessageClass, MessageType, Packet, RequestType};
use tokio::net::UdpSocket;

/// Default plaintext OCF discovery port.
pub(crate) const DISCO_PORT: u16 = 5683;

/// What discovery learned about an appliance.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Discovered {
    /// The appliance's stable OCF device id (`di`), if present.
    pub device_id: Option<String>,
    /// Advertised secure (DTLS) ports, most trusted first.
    pub secure_ports: Vec<u16>,
}

/// Build the filtered `GET /oic/res?rt=oic.r.doxm` discovery datagram.
fn query_datagram() -> anyhow::Result<Vec<u8>> {
    let mut packet = Packet::new();
    packet.header.set_type(MessageType::Confirmable);
    packet.header.code = MessageClass::Request(RequestType::Get);
    packet.header.message_id = 1;
    packet.set_token(vec![0x53, 0x41, 0x4d, 0x53]); // "SAMS"
    packet.add_option(CoapOption::UriPath, b"oic".to_vec());
    packet.add_option(CoapOption::UriPath, b"res".to_vec());
    packet.add_option(CoapOption::UriQuery, b"rt=oic.r.doxm".to_vec());
    packet.add_option(CoapOption::Accept, vec![60]); // application/cbor
    packet.to_bytes().context("encodage CoAP")
}

/// Ask `host` for its secure port over plaintext OCF discovery.
pub(crate) async fn discover(
    host: &str,
    disco_port: u16,
    timeout: Duration,
) -> anyhow::Result<Discovered> {
    let socket = UdpSocket::bind(("0.0.0.0", 0))
        .await
        .context("socket UDP")?;
    // Unconnected: some appliances answer from an ephemeral source port, so we
    // accept the reply from any source and send by address.
    socket
        .send_to(&query_datagram()?, (host, disco_port))
        .await
        .with_context(|| format!("envoi vers {host}:{disco_port}"))?;

    let mut buf = vec![0u8; 8192];
    let (n, _from) = tokio::time::timeout(timeout, socket.recv_from(&mut buf))
        .await
        .context("pas de réponse à la découverte")?
        .context("réception")?;
    let packet = Packet::from_bytes(&buf[..n]).context("décodage CoAP")?;
    Ok(parse(&packet.payload))
}

/// Parse an `/oic/res` CBOR answer into its device id and secure ports.
fn parse(payload: &[u8]) -> Discovered {
    let Ok(value) = ciborium::de::from_reader::<Cbor, _>(payload) else {
        return Discovered::default();
    };
    Discovered {
        device_id: device_id_from(&value),
        secure_ports: secure_ports_from(&value),
    }
}

/// Look up a text-keyed field in a CBOR map.
fn get<'a>(value: &'a Cbor, key: &str) -> Option<&'a Cbor> {
    let Cbor::Map(entries) = value else {
        return None;
    };
    entries
        .iter()
        .find(|(k, _)| matches!(k, Cbor::Text(t) if t == key))
        .map(|(_, v)| v)
}

/// The containers of a directory answer are either `[{...}]` or `{...}`.
fn containers(value: &Cbor) -> Vec<&Cbor> {
    match value {
        Cbor::Array(items) => items.iter().collect(),
        other => vec![other],
    }
}

/// Links of one container: its `links` array, or the container itself if it is
/// a link (`href` present).
fn links(container: &Cbor) -> Vec<&Cbor> {
    if let Some(Cbor::Array(items)) = get(container, "links") {
        return items.iter().collect();
    }
    if get(container, "href").is_some() {
        return vec![container];
    }
    Vec::new()
}

fn as_u16(value: &Cbor) -> Option<u16> {
    if let Cbor::Integer(i) = value {
        let n: i128 = (*i).into();
        u16::try_from(n).ok()
    } else {
        None
    }
}

/// Secure ports from a directory answer: the `p.port` of any link whose policy
/// marks it secure (`p.sec == true`).
fn secure_ports_from(value: &Cbor) -> Vec<u16> {
    let mut ports = Vec::new();
    for container in containers(value) {
        for link in links(container) {
            let Some(policy) = get(link, "p") else {
                continue;
            };
            if get(policy, "sec") != Some(&Cbor::Bool(true)) {
                continue;
            }
            if let Some(port) = get(policy, "port").and_then(as_u16)
                && port != 0
                && !ports.contains(&port)
            {
                ports.push(port);
            }
        }
    }
    ports
}

/// The device id (`di`) from the first container that carries one.
fn device_id_from(value: &Cbor) -> Option<String> {
    for container in containers(value) {
        if let Some(Cbor::Text(di)) = get(container, "di") {
            return Some(di.clone());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds the CBOR of the real filtered answer observed on the fridge:
    /// `[{di, links:[{href, rt, if, p:{bm, sec:true, port:49154, …}}]}]`.
    fn fridge_answer() -> Cbor {
        let text = |s: &str| Cbor::Text(s.to_owned());
        let policy = Cbor::Map(vec![
            (text("bm"), Cbor::Integer(1.into())),
            (text("sec"), Cbor::Bool(true)),
            (text("port"), Cbor::Integer(49154.into())),
            (text("x.org.iotivity.tls"), Cbor::Integer(0.into())),
        ]);
        let link = Cbor::Map(vec![
            (text("href"), text("/oic/sec/doxm")),
            (text("rt"), Cbor::Array(vec![text("oic.r.doxm")])),
            (text("if"), Cbor::Array(vec![text("oic.if.baseline")])),
            (text("p"), policy),
        ]);
        Cbor::Array(vec![Cbor::Map(vec![
            (text("di"), text("f006561f-0f8d-cb0b-6d7d-e2710b5b851f")),
            (text("links"), Cbor::Array(vec![link])),
        ])])
    }

    #[test]
    fn extracts_port_and_device_id() {
        let v = fridge_answer();
        assert_eq!(secure_ports_from(&v), vec![49154]);
        assert_eq!(
            device_id_from(&v).as_deref(),
            Some("f006561f-0f8d-cb0b-6d7d-e2710b5b851f")
        );
    }

    #[test]
    fn empty_payload_is_empty() {
        assert_eq!(parse(&[]), Discovered::default());
    }

    #[test]
    fn query_datagram_encodes() {
        let bytes = query_datagram().unwrap();
        let p = Packet::from_bytes(&bytes).unwrap();
        assert_eq!(p.header.code, MessageClass::Request(RequestType::Get));
    }

    /// Live check against a real appliance. Skipped unless `SAMSUNG_LIVE_HOST`
    /// is set; run on the home network with host networking.
    #[tokio::test]
    async fn live_discovery() {
        let Ok(host) = std::env::var("SAMSUNG_LIVE_HOST") else {
            return;
        };
        let d = discover(&host, DISCO_PORT, Duration::from_secs(4))
            .await
            .unwrap();
        assert!(
            !d.secure_ports.is_empty(),
            "no secure port discovered from {host}"
        );
        eprintln!("discovered {d:?}");
    }
}
