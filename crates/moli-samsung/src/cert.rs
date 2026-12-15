//! The client certificate for the Samsung OCF DTLS handshake.
//!
//! A compatible appliance authorises a client by the **UUID in the certificate
//! subject** — its on-device ACL grants that UUID full access — not by the
//! signer or the key, so a self-signed leaf works and nothing contacts the
//! Samsung cloud. The UUID is a published constant (the cloud-service identity
//! that appliances' ACLs grant). The subject must carry it as `uuid:<uuid>`:
//! TizenRT's IoTivity locates the peer UUID with `memmem(subject, "uuid:")`.
//!
//! Because authorisation is by UUID and not by the key, the leaf is minted
//! fresh in memory at driver start — no persistence is needed for correctness.
//! Key type is ECDSA P-256, which completes the appliance's DTLS handshake
//! (confirmed against a real refrigerator and washer).

use anyhow::Context as _;
use rcgen::{Certificate, CertificateParams, DistinguishedName, DnType, KeyPair};
use webrtc_dtls::crypto::{Certificate as DtlsCertificate, CryptoPrivateKey};

/// Published cloud-service identity UUID that compatible appliances' ACLs grant
/// `perm=31` on `href=*`. Constant on purpose (rotating it is infeasible for
/// Samsung).
pub const CLIENT_UUID: &str = "ab0b0ac4-aae9-4958-a04d-8ec36fe1b2f9";

/// The client identity for the DTLS handshake, built fresh.
pub fn identity() -> anyhow::Result<DtlsCertificate> {
    let (cert, key) = build(CLIENT_UUID)?;
    let private_key =
        CryptoPrivateKey::from_key_pair(&key).map_err(|e| anyhow::anyhow!("clé DTLS: {e}"))?;
    Ok(DtlsCertificate {
        certificate: vec![cert.der().to_owned()],
        private_key,
    })
}

/// Build a self-signed client leaf whose subject carries the Samsung UUID,
/// returning the certificate and its key pair.
fn build(uuid: &str) -> anyhow::Result<(Certificate, KeyPair)> {
    let mut params =
        CertificateParams::new(Vec::<String>::new()).context("paramètres de certificat")?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CountryName, "KR");
    dn.push(DnType::OrganizationName, "Samsung Electronics");
    dn.push(DnType::OrganizationalUnitName, format!("uuid:{uuid}"));
    dn.push(DnType::CommonName, format!("urn:uuid:{uuid}"));
    params.distinguished_name = dn;

    let key = KeyPair::generate().context("génération de la clé")?;
    let cert = params.self_signed(&key).context("auto-signature")?;
    Ok((cert, key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_produces_a_leaf() {
        let (cert, _key) = build(CLIENT_UUID).unwrap();
        assert!(cert.pem().contains("BEGIN CERTIFICATE"));
    }

    #[test]
    fn identity_has_one_certificate() {
        let id = identity().unwrap();
        assert_eq!(id.certificate.len(), 1);
    }
}
