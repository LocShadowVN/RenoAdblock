use crate::der;
use chrono::{Duration, Utc};
use lru::LruCache;
use parking_lot::Mutex;
use reno_core::AppPaths;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{
    EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING,
};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use std::fs;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;

const OID_EC_PUBLIC_KEY: &[u32] = &[1, 2, 840, 10045, 2, 1];
const OID_PRIME256V1: &[u32] = &[1, 2, 840, 10045, 3, 1, 7];
const OID_SECP384R1: &[u32] = &[1, 3, 132, 0, 34];
const OID_ECDSA_WITH_SHA256: &[u32] = &[1, 2, 840, 10045, 4, 3, 2];
const OID_ECDSA_WITH_SHA384: &[u32] = &[1, 2, 840, 10045, 4, 3, 3];

const OID_COMMON_NAME: &[u32] = &[2, 5, 4, 3];
const OID_COUNTRY_NAME: &[u32] = &[2, 5, 4, 6];
const OID_ORG_NAME: &[u32] = &[2, 5, 4, 10];

const OID_EXT_SKI: &[u32] = &[2, 5, 29, 14];
const OID_EXT_KEY_USAGE: &[u32] = &[2, 5, 29, 15];
const OID_EXT_SAN: &[u32] = &[2, 5, 29, 17];
const OID_EXT_BASIC_CONSTRAINTS: &[u32] = &[2, 5, 29, 19];
const OID_EXT_AKI: &[u32] = &[2, 5, 29, 35];
const OID_EXT_EKU: &[u32] = &[2, 5, 29, 37];
const OID_EKU_SERVER_AUTH: &[u32] = &[1, 3, 6, 1, 5, 5, 7, 3, 1];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaCurve {
    /// NIST P-384 (secp384r1 + SHA-384) — 192-bit security, compliant with Chrome/Edge/Apple 2027+ CA policies.
    P384,
    /// Legacy NIST P-256 (secp256r1 + SHA-256) loaded from pre-v1.1.0 disk storage.
    P256Legacy,
}

impl CaCurve {
    pub fn label(self) -> &'static str {
        match self {
            Self::P384 => "ECDSA P-384 (SHA-384)",
            Self::P256Legacy => "Legacy ECDSA P-256 (Upgrade to P-384 recommended)",
        }
    }

    fn signing_alg(self) -> &'static ring::signature::EcdsaSigningAlgorithm {
        match self {
            Self::P384 => &ECDSA_P384_SHA384_ASN1_SIGNING,
            Self::P256Legacy => &ECDSA_P256_SHA256_ASN1_SIGNING,
        }
    }

    fn sig_alg_id(self) -> Vec<u8> {
        match self {
            Self::P384 => der::sequence(&[der::oid(OID_ECDSA_WITH_SHA384)]),
            Self::P256Legacy => der::sequence(&[der::oid(OID_ECDSA_WITH_SHA256)]),
        }
    }

    fn spki(self, uncompressed_pubkey: &[u8]) -> Vec<u8> {
        let curve_oid = match self {
            Self::P384 => OID_SECP384R1,
            Self::P256Legacy => OID_PRIME256V1,
        };
        let alg = der::sequence(&[der::oid(OID_EC_PUBLIC_KEY), der::oid(curve_oid)]);
        let key_bits = der::bit_string(0, uncompressed_pubkey);
        der::sequence(&[alg, key_bits])
    }
}

#[derive(Debug, Error)]
pub enum TlsError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Cryptographic key generation/signing error")]
    Crypto,
    #[error("Invalid PEM certificate or key on disk")]
    InvalidPem,
    #[error("TLS server config error: {0}")]
    Rustls(#[from] rustls::Error),
}

pub struct CertAuthority {
    ca_curve: CaCurve,
    ca_key_pair: EcdsaKeyPair,
    ca_cert_der: Vec<u8>,
    ca_cert_pem: String,
    ca_ski: [u8; 20],
    ca_subject_der: Vec<u8>,
    cert_pem_path: PathBuf,
    cert_der_path: PathBuf,
    rng: SystemRandom,
    leaf_cache: Mutex<LruCache<(String, bool), Arc<ServerConfig>>>,
}

impl CertAuthority {
    /// Loads existing Root CA from `paths.certs_dir` (supporting both P-384 and legacy P-256 keys)
    /// or generates & persists a new unique **ECDSA P-384 (SHA-384)** Root CA.
    pub fn load_or_create(paths: &AppPaths) -> Result<Arc<Self>, TlsError> {
        fs::create_dir_all(&paths.certs_dir)?;
        let cert_pem_path = paths.certs_dir.join("renoadblock-root-ca.crt");
        let cert_der_path = paths.certs_dir.join("renoadblock-root-ca.cer");
        let key_pem_path = paths.certs_dir.join("renoadblock-root-ca.key");
        let rng = SystemRandom::new();

        if cert_pem_path.exists() && key_pem_path.exists() {
            let cert_pem = fs::read_to_string(&cert_pem_path)?;
            let key_pem = fs::read_to_string(&key_pem_path)?;
            if let (Some(cert_der), Some(key_pkcs8)) =
                (der::pem_decode(&cert_pem), der::pem_decode(&key_pem))
            {
                let loaded = EcdsaKeyPair::from_pkcs8(
                    &ECDSA_P384_SHA384_ASN1_SIGNING,
                    &key_pkcs8,
                    &rng,
                )
                .map(|kp| (CaCurve::P384, kp))
                .or_else(|_| {
                    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &key_pkcs8, &rng)
                        .map(|kp| (CaCurve::P256Legacy, kp))
                });

                if let Ok((ca_curve, ca_key_pair)) = loaded {
                    if !cert_der_path.exists() {
                        let _ = fs::write(&cert_der_path, &cert_der);
                    }
                    let ca_ski = compute_ski(ca_key_pair.public_key().as_ref());
                    let ca_subject_der = build_ca_name();
                    return Ok(Arc::new(Self {
                        ca_curve,
                        ca_key_pair,
                        ca_cert_der: cert_der,
                        ca_cert_pem: cert_pem,
                        ca_ski,
                        ca_subject_der,
                        cert_pem_path,
                        cert_der_path,
                        rng,
                        leaf_cache: Mutex::new(LruCache::new(NonZeroUsize::new(1024).unwrap())),
                    }));
                }
            }
        }

        Self::generate_p384_at(paths)
    }

    /// Generates a brand-new **ECDSA P-384 (SHA-384)** Root CA, overwriting any older CA files
    /// (used for fresh installs and 1-click migration from legacy P-256).
    pub fn regenerate_p384(paths: &AppPaths) -> Result<Arc<Self>, TlsError> {
        Self::generate_p384_at(paths)
    }

    fn generate_p384_at(paths: &AppPaths) -> Result<Arc<Self>, TlsError> {
        fs::create_dir_all(&paths.certs_dir)?;
        let cert_pem_path = paths.certs_dir.join("renoadblock-root-ca.crt");
        let cert_der_path = paths.certs_dir.join("renoadblock-root-ca.cer");
        let key_pem_path = paths.certs_dir.join("renoadblock-root-ca.key");
        let rng = SystemRandom::new();

        let ca_curve = CaCurve::P384;
        let pkcs8_doc = EcdsaKeyPair::generate_pkcs8(ca_curve.signing_alg(), &rng)
            .map_err(|_| TlsError::Crypto)?;
        let ca_key_pair =
            EcdsaKeyPair::from_pkcs8(ca_curve.signing_alg(), pkcs8_doc.as_ref(), &rng)
                .map_err(|_| TlsError::Crypto)?;

        let ca_subject_der = build_ca_name();
        let ca_ski = compute_ski(ca_key_pair.public_key().as_ref());
        let ca_cert_der = build_root_ca_cert(ca_curve, &ca_key_pair, &ca_subject_der, &ca_ski, &rng)?;
        let ca_cert_pem = der::pem_encode("CERTIFICATE", &ca_cert_der);
        let key_pem = der::pem_encode("PRIVATE KEY", pkcs8_doc.as_ref());

        fs::write(&cert_pem_path, &ca_cert_pem)?;
        fs::write(&cert_der_path, &ca_cert_der)?;
        write_private_key_secure(&key_pem_path, &key_pem)?;

        Ok(Arc::new(Self {
            ca_curve,
            ca_key_pair,
            ca_cert_der,
            ca_cert_pem,
            ca_ski,
            ca_subject_der,
            cert_pem_path,
            cert_der_path,
            rng,
            leaf_cache: Mutex::new(LruCache::new(NonZeroUsize::new(1024).unwrap())),
        }))
    }

    pub fn curve(&self) -> CaCurve {
        self.ca_curve
    }

    pub fn is_p384(&self) -> bool {
        self.ca_curve == CaCurve::P384
    }

    pub fn ca_cert_der(&self) -> &[u8] {
        &self.ca_cert_der
    }

    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    pub fn cert_pem_path(&self) -> &Path {
        &self.cert_pem_path
    }

    pub fn cert_der_path(&self) -> &Path {
        &self.cert_der_path
    }

    /// SHA-256 fingerprint formatted as `AA:BB:CC:...`
    pub fn fingerprint_sha256(&self) -> String {
        let digest = Sha256::digest(&self.ca_cert_der);
        digest
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    }

    /// Generates an end-entity ECDSA P-384 leaf certificate DER and PKCS#8 private key DER for `host`.
    /// Leaf validity is kept to 45 days (compliant with 2026–2029 Chrome/Edge/Apple short-lived TLS rules).
    pub fn issue_leaf_cert(&self, host: &str) -> Result<(Vec<u8>, Vec<u8>), TlsError> {
        let clean_host = host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();

        let leaf_curve = CaCurve::P384;
        let leaf_pkcs8 = EcdsaKeyPair::generate_pkcs8(leaf_curve.signing_alg(), &self.rng)
            .map_err(|_| TlsError::Crypto)?;
        let leaf_kp =
            EcdsaKeyPair::from_pkcs8(leaf_curve.signing_alg(), leaf_pkcs8.as_ref(), &self.rng)
                .map_err(|_| TlsError::Crypto)?;

        let leaf_cert_der = build_leaf_cert(
            &clean_host,
            leaf_curve,
            leaf_kp.public_key().as_ref(),
            self.ca_curve,
            &self.ca_key_pair,
            &self.ca_subject_der,
            &self.ca_ski,
            &self.rng,
        )?;

        Ok((leaf_cert_der, leaf_pkcs8.as_ref().to_vec()))
    }

    /// Returns a cached `rustls::ServerConfig` for TLS MITM termination on `host` (HTTP/1.1).
    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<ServerConfig>, TlsError> {
        self.server_config_for_host_with_alpn(host, false)
    }

    /// Returns a cached `rustls::ServerConfig` supporting HTTP/2 (`h2`) + HTTP/1.1 ALPN when enabled.
    pub fn server_config_for_host_with_alpn(
        &self,
        host: &str,
        enable_h2: bool,
    ) -> Result<Arc<ServerConfig>, TlsError> {
        let key = (host.trim().to_ascii_lowercase(), enable_h2);
        {
            let mut cache = self.leaf_cache.lock();
            if let Some(cfg) = cache.get(&key) {
                return Ok(Arc::clone(cfg));
            }
        }

        let (leaf_der, leaf_pkcs8) = self.issue_leaf_cert(&key.0)?;
        let cert_chain = vec![
            CertificateDer::from(leaf_der),
            CertificateDer::from(self.ca_cert_der.clone()),
        ];
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_pkcs8));

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(cert_chain, private_key)?;
        config.alpn_protocols = if enable_h2 {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        } else {
            vec![b"http/1.1".to_vec()]
        };

        let arc = Arc::new(config);
        self.leaf_cache.lock().put(key, Arc::clone(&arc));
        Ok(arc)
    }

    /// Exports Root CA PEM certificate to a user-selected file path.
    pub fn export_pem(&self, target: &Path) -> Result<(), TlsError> {
        fs::write(target, &self.ca_cert_pem)?;
        Ok(())
    }
}

fn write_private_key_secure(path: &Path, pem: &str) -> Result<(), std::io::Error> {
    fs::write(path, pem)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn compute_ski(pubkey_bytes: &[u8]) -> [u8; 20] {
    let digest = Sha256::digest(pubkey_bytes);
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest[..20]);
    out
}

fn random_serial(rng: &SystemRandom) -> Result<Vec<u8>, TlsError> {
    let mut serial = [0u8; 16];
    rng.fill(&mut serial).map_err(|_| TlsError::Crypto)?;
    serial[0] = (serial[0] & 0x7F) | 0x01;
    Ok(der::integer_unsigned_bytes(&serial))
}

fn rdn(oid: &[u32], val: Vec<u8>) -> Vec<u8> {
    der::set(&[der::sequence(&[der::oid(oid), val])])
}

fn build_ca_name() -> Vec<u8> {
    der::sequence(&[
        rdn(OID_COUNTRY_NAME, der::printable_string("US")),
        rdn(OID_ORG_NAME, der::utf8_string("RenoAdblock")),
        rdn(OID_COMMON_NAME, der::utf8_string("RenoAdblock Local Root CA")),
    ])
}

fn build_leaf_name(host: &str) -> Vec<u8> {
    der::sequence(&[
        rdn(OID_ORG_NAME, der::utf8_string("RenoAdblock Filtered Host")),
        rdn(OID_COMMON_NAME, der::utf8_string(host)),
    ])
}

fn extension(oid: &[u32], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut parts = vec![der::oid(oid)];
    if critical {
        parts.push(der::boolean(true));
    }
    parts.push(der::octet_string(value));
    der::sequence(&parts)
}

fn sign_tbs(
    tbs: &[u8],
    signer_curve: CaCurve,
    signer: &EcdsaKeyPair,
    rng: &SystemRandom,
) -> Result<Vec<u8>, TlsError> {
    let sig = signer.sign(rng, tbs).map_err(|_| TlsError::Crypto)?;
    Ok(der::sequence(&[
        tbs.to_vec(),
        signer_curve.sig_alg_id(),
        der::bit_string(0, sig.as_ref()),
    ]))
}

fn build_root_ca_cert(
    ca_curve: CaCurve,
    ca_kp: &EcdsaKeyPair,
    ca_name: &[u8],
    ca_ski: &[u8; 20],
    rng: &SystemRandom,
) -> Result<Vec<u8>, TlsError> {
    let now = Utc::now();
    let not_before = now - Duration::days(1);
    let not_after = now + Duration::days(3650); // 10 years

    let bc_val = der::sequence(&[der::boolean(true), der::integer_u64(0)]);
    let ku_val = der::bit_string(1, &[0x06]);
    let ski_val = der::octet_string(ca_ski);
    let aki_val = der::sequence(&[der::implicit_context_primitive(0, ca_ski)]);

    let exts = der::sequence(&[
        extension(OID_EXT_BASIC_CONSTRAINTS, true, &bc_val),
        extension(OID_EXT_KEY_USAGE, true, &ku_val),
        extension(OID_EXT_SKI, false, &ski_val),
        extension(OID_EXT_AKI, false, &aki_val),
    ]);

    let tbs = der::sequence(&[
        der::explicit_context(0, &der::integer_u64(2)), // v3
        random_serial(rng)?,
        ca_curve.sig_alg_id(),
        ca_name.to_vec(),
        der::sequence(&[der::x509_time(not_before), der::x509_time(not_after)]),
        ca_name.to_vec(),
        ca_curve.spki(ca_kp.public_key().as_ref()),
        der::explicit_context(3, &exts),
    ]);

    sign_tbs(&tbs, ca_curve, ca_kp, rng)
}

#[allow(clippy::too_many_arguments)]
fn build_leaf_cert(
    host: &str,
    leaf_curve: CaCurve,
    leaf_pubkey: &[u8],
    ca_curve: CaCurve,
    ca_kp: &EcdsaKeyPair,
    ca_name: &[u8],
    ca_ski: &[u8; 20],
    rng: &SystemRandom,
) -> Result<Vec<u8>, TlsError> {
    let now = Utc::now();
    // 45-day short-lived leaf validity: compliant with Chrome/Edge/Apple 2026–2029 TLS limits (<= 47d)
    let not_before = now - Duration::hours(24);
    let not_after = now + Duration::days(45);

    let bc_val = der::sequence(&[]);
    let ku_val = der::bit_string(7, &[0x80]);
    let eku_val = der::sequence(&[der::oid(OID_EKU_SERVER_AUTH)]);

    let san_entry = match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => der::implicit_context_primitive(7, &v4.octets()),
        Ok(IpAddr::V6(v6)) => der::implicit_context_primitive(7, &v6.octets()),
        Err(_) => der::implicit_context_primitive(2, host.as_bytes()),
    };
    let san_val = der::sequence(&[san_entry]);

    let leaf_ski = compute_ski(leaf_pubkey);
    let ski_val = der::octet_string(&leaf_ski);
    let aki_val = der::sequence(&[der::implicit_context_primitive(0, ca_ski)]);

    let exts = der::sequence(&[
        extension(OID_EXT_BASIC_CONSTRAINTS, true, &bc_val),
        extension(OID_EXT_KEY_USAGE, true, &ku_val),
        extension(OID_EXT_EKU, false, &eku_val),
        extension(OID_EXT_SAN, false, &san_val),
        extension(OID_EXT_SKI, false, &ski_val),
        extension(OID_EXT_AKI, false, &aki_val),
    ]);

    let tbs = der::sequence(&[
        der::explicit_context(0, &der::integer_u64(2)), // v3
        random_serial(rng)?,
        ca_curve.sig_alg_id(),
        ca_name.to_vec(),
        der::sequence(&[der::x509_time(not_before), der::x509_time(not_after)]),
        build_leaf_name(host),
        leaf_curve.spki(leaf_pubkey),
        der::explicit_context(3, &exts),
    ]);

    sign_tbs(&tbs, ca_curve, ca_kp, rng)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls_pki_types::{ServerName, UnixTime};
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn temp_paths(tag: &str) -> (PathBuf, AppPaths) {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("reno_tls_{tag}_{nonce}"));
        let paths = AppPaths::from_root(&dir);
        (dir, paths)
    }

    #[test]
    fn generated_p384_ca_and_leaf_certs_pass_strict_webpki_verification() {
        let (dir, paths) = temp_paths("webpki_p384");
        let ca = CertAuthority::load_or_create(&paths).expect("create P-384 CA");
        assert_eq!(ca.curve(), CaCurve::P384);
        assert!(ca.is_p384());
        let fp1 = ca.fingerprint_sha256();

        // Reload from disk and verify exact P-384 persistence
        let ca2 = CertAuthority::load_or_create(&paths).expect("reload P-384 CA");
        assert_eq!(ca2.curve(), CaCurve::P384);
        assert_eq!(fp1, ca2.fingerprint_sha256());

        let ca_cert = CertificateDer::from(ca.ca_cert_der().to_vec());
        let trust_anchor =
            webpki::anchor_from_trusted_cert(&ca_cert).expect("valid P-384 root CA anchor");

        for target in ["example.com", "sub.ads.example.org", "127.0.0.1"] {
            let (leaf_der, _) = ca.issue_leaf_cert(target).expect("issue P-384 leaf");
            let leaf_cert = CertificateDer::from(leaf_der);
            let end_entity = webpki::EndEntityCert::try_from(&leaf_cert).expect("parse leaf");

            end_entity
                .verify_for_usage(
                    webpki::ALL_VERIFICATION_ALGS,
                    std::slice::from_ref(&trust_anchor),
                    &[],
                    UnixTime::now(),
                    webpki::KeyUsage::server_auth(),
                    None,
                    None,
                )
                .expect("P-384 leaf cert must verify against P-384 Root CA");

            let sname = ServerName::try_from(target).expect("valid server name");
            end_entity
                .verify_is_valid_for_subject_name(&sname)
                .expect("SAN must match host");
        }

        // Regenerate P-384 produces a fresh unique CA
        let rotated = CertAuthority::regenerate_p384(&paths).expect("rotate P-384 CA");
        assert_eq!(rotated.curve(), CaCurve::P384);
        assert_ne!(rotated.fingerprint_sha256(), fp1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn full_tls_handshake_succeeds_with_p384_leaf() {
        let (dir, paths) = temp_paths("handshake_p384");
        let ca = CertAuthority::load_or_create(&paths).expect("create P-384 CA");
        assert!(ca.is_p384());
        let server_cfg = ca
            .server_config_for_host("privacy.example.test")
            .expect("server config");

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca.ca_cert_der().to_vec()))
            .expect("add root");

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );

        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);
        let connector = tokio_rustls::TlsConnector::from(client_cfg);

        let server_task = tokio::spawn(async move {
            let mut tls = acceptor.accept(server_io).await.expect("server accept");
            let mut buf = [0u8; 5];
            tls.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello");
            tls.write_all(b"world").await.unwrap();
            tls.shutdown().await.unwrap();
        });

        let sname = ServerName::try_from("privacy.example.test").unwrap();
        let mut client_tls = connector
            .connect(sname, client_io)
            .await
            .expect("client connect");
        client_tls.write_all(b"hello").await.unwrap();
        let mut resp = [0u8; 5];
        client_tls.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"world");

        server_task.await.unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
