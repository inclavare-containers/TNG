#![allow(dead_code)]
use anyhow::Result;
use std::path::PathBuf;

/// Self-signed CA that signs the gateway server cert. The ingress trusts this
/// via `ohttp.tls_ca_certs`.
pub const CA_CERT_PEM: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../tng/testdata/ohttp_tls/ca.pem"
));

/// Gateway server cert, signed by CA_CERT_PEM, with SANs
/// IP:192.168.1.1, IP:192.168.1.252, IP:127.0.0.1, DNS:localhost.
pub const SERVER_CERT_PEM: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../tng/testdata/ohttp_tls/server_cert.pem"
));

/// Private key matching SERVER_CERT_PEM (unencrypted PKCS#8).
pub const SERVER_KEY_PEM: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../tng/testdata/ohttp_tls/server_key.pem"
));

/// Write the CA cert PEM to a temp file and return its path. The path is fed
/// to the ingress config's `ohttp.tls_ca_certs`.
pub fn write_ca_to_tempfile() -> Result<PathBuf> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("tng-test-ohttp-ca.pem");
    std::fs::write(&path, CA_CERT_PEM)?;
    // Leak the tempdir so the file survives the test (drop would delete it).
    std::mem::forget(dir);
    Ok(path)
}
