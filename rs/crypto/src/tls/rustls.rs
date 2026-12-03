use crate::tls::rustls::csp_server_signing_key::CspServerEd25519SigningKey;
use ic_crypto_tls_interfaces::TlsPublicKeyCert;
use rustls::{
    crypto::{
        CryptoProvider,
        aws_lc_rs::{
            cipher_suite::{TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384},
            kx_group::{SECP256R1, SECP384R1, X25519, X25519MLKEM768},
        },
    },
    pki_types::CertificateDer,
    sign::CertifiedKey,
};
use std::sync::Arc;

mod cert_resolver;
pub mod client_handshake;
mod csp_server_signing_key;
mod node_cert_verifier;
pub mod server_handshake;

/// The crypto provider for all node TLS configs: aws-lc-rs restricted to the
/// TLS 1.3 AES-GCM cipher suites.
///
/// The hybrid post-quantum key exchange group X25519MLKEM768 is listed first,
/// so a node acting as a client offers it first. The client also sends an
/// X25519 key share (the classical component of the hybrid), so a server that
/// prefers X25519 can complete the handshake without a HelloRetryRequest. A
/// rustls server picks the first group in the client's order that it
/// supports, so clients that list X25519 first still negotiate X25519 with a
/// node acting as server.
fn node_crypto_provider() -> CryptoProvider {
    let mut crypto_provider = rustls::crypto::aws_lc_rs::default_provider();
    crypto_provider.cipher_suites = vec![TLS13_AES_256_GCM_SHA384, TLS13_AES_128_GCM_SHA256];
    crypto_provider.kx_groups = vec![X25519MLKEM768, X25519, SECP256R1, SECP384R1];
    crypto_provider
}

fn certified_key(
    self_tls_cert: TlsPublicKeyCert,
    csp_server_signing_key: CspServerEd25519SigningKey,
) -> CertifiedKey {
    CertifiedKey {
        cert: vec![CertificateDer::from(self_tls_cert.as_der().clone())],
        key: Arc::new(csp_server_signing_key),
        ocsp: None,
    }
}
