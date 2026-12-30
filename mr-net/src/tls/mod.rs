// Copyright 2021 Parity Technologies (UK) Ltd.
// Copyright 2022 Protocol Labs.
//
// Permission is hereby granted, free of charge, to any person obtaining a
// copy of this software and associated documentation files (the "Software"),
// to deal in the Software without restriction, including without limitation
// the rights to use, copy, modify, merge, publish, distribute, sublicense,
// and/or sell copies of the Software, and to permit persons to whom the
// Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
// OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
// FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
// DEALINGS IN THE SOFTWARE.

//! Encrypted link between neighbours: libp2p's TLS 1.3 with **X25519MLKEM768** key exchange.
//!
//! A copy of `libp2p-tls` 0.6.2 (MIT license, above) with one substantive change: the rustls provider
//! offers and accepts only the hybrid group of [`kx`]. `libp2p-tls` builds its configuration internally
//! with ring's classical groups and does not let them be changed. The protocol is announced as
//! [`PROTOCOL`], so an arbitrary libp2p node does not mistake it for standard TLS.
//!
//! What the hybrid protects is confidentiality: traffic recorded today cannot be decrypted with a
//! quantum computer. Authentication adds, on top of libp2p's certificate signed with the node's Ed25519
//! key, an ML-DSA-44 signature over the session (see `upgrade.rs`, DECISIONS B100).
//!
//! libp2p specification: <https://github.com/libp2p/specs/blob/master/tls/tls.md>.

pub mod certificate;
pub mod kx;
mod upgrade;
mod verifier;

/// Name of the security protocol in libp2p's negotiation.
pub const PROTOCOL: &str = "/murimaru/tls-mlkem/1.0.0";

use std::sync::Arc;

use certificate::AlwaysResolvesCert;
pub use futures_rustls::TlsStream;
use libp2p_identity::{Keypair, PeerId};
pub use upgrade::{Config, Expect, UpgradeError};

const P2P_ALPN: [u8; 6] = *b"libp2p";

/// rustls provider: ring for encryption and signatures, and only X25519MLKEM768 for key exchange.
fn provider() -> rustls::crypto::CryptoProvider {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites = verifier::CIPHERSUITES.to_vec();
    provider.kx_groups = vec![kx::X25519MLKEM768];
    provider
}

/// Create a TLS client configuration for libp2p.
pub fn make_client_config(
    keypair: &Keypair,
    remote_peer_id: Option<PeerId>,
) -> Result<rustls::ClientConfig, certificate::GenError> {
    let (certificate, private_key) = certificate::generate(keypair)?;

    let provider = provider();

    let cert_resolver = Arc::new(
        AlwaysResolvesCert::new(certificate, &private_key)
            .expect("Client cert key DER is valid; qed"),
    );

    let mut crypto = rustls::ClientConfig::builder_with_provider(provider.into())
        .with_protocol_versions(verifier::PROTOCOL_VERSIONS)
        .expect("Cipher suites and kx groups are configured; qed")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(
            verifier::Libp2pCertificateVerifier::with_remote_peer_id(remote_peer_id),
        ))
        .with_client_cert_resolver(cert_resolver);
    crypto.alpn_protocols = vec![P2P_ALPN.to_vec()];

    Ok(crypto)
}

/// Create a TLS server configuration for libp2p.
pub fn make_server_config(
    keypair: &Keypair,
) -> Result<rustls::ServerConfig, certificate::GenError> {
    let (certificate, private_key) = certificate::generate(keypair)?;

    let provider = provider();

    let cert_resolver = Arc::new(
        AlwaysResolvesCert::new(certificate, &private_key)
            .expect("Server cert key DER is valid; qed"),
    );

    let mut crypto = rustls::ServerConfig::builder_with_provider(provider.into())
        .with_protocol_versions(verifier::PROTOCOL_VERSIONS)
        .expect("Cipher suites and kx groups are configured; qed")
        .with_client_cert_verifier(Arc::new(verifier::Libp2pCertificateVerifier::new()))
        .with_cert_resolver(cert_resolver);
    crypto.alpn_protocols = vec![P2P_ALPN.to_vec()];

    Ok(crypto)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::ServerName;
    use rustls::{ClientConnection, NamedGroup, ServerConnection};

    fn name() -> ServerName<'static> {
        ServerName::IpAddress(rustls::pki_types::IpAddr::from(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)))
    }

    /// Carries the messages from one side to the other until the handshake finishes or fails.
    fn handshake(c: &mut ClientConnection, s: &mut ServerConnection) -> Result<(), rustls::Error> {
        for _ in 0..20 {
            let mut buf = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                s.read_tls(&mut &buf[..]).unwrap();
                s.process_new_packets()?;
            }
            let mut buf = Vec::new();
            while s.wants_write() {
                s.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                c.read_tls(&mut &buf[..]).unwrap();
                c.process_new_packets()?;
            }
            if !c.is_handshaking() && !s.is_handshaking() {
                return Ok(());
            }
        }
        panic!("the handshake did not finish");
    }

    #[test]
    fn the_link_agrees_on_x25519mlkem768_and_knows_the_peer() {
        let (a, b) = (Keypair::generate_ed25519(), Keypair::generate_ed25519());
        let client = make_client_config(&a, Some(b.public().to_peer_id())).unwrap();
        let server = make_server_config(&b).unwrap();
        let mut c = ClientConnection::new(Arc::new(client), name()).unwrap();
        let mut s = ServerConnection::new(Arc::new(server)).unwrap();
        handshake(&mut c, &mut s).unwrap();
        assert_eq!(c.negotiated_key_exchange_group().unwrap().name(), NamedGroup::X25519MLKEM768);
        assert_eq!(s.negotiated_key_exchange_group().unwrap().name(), NamedGroup::X25519MLKEM768);
        let [cert] = s.peer_certificates().unwrap() else { panic!() };
        assert_eq!(certificate::parse(cert).unwrap().peer_id(), a.public().to_peer_id());
    }

    #[test]
    fn a_classical_only_peer_is_refused() {
        // A standard libp2p-tls client (only classical groups) gets no link without ML-KEM.
        let (a, b) = (Keypair::generate_ed25519(), Keypair::generate_ed25519());
        let ours = make_client_config(&a, None).unwrap();
        let mut provider = rustls::crypto::ring::default_provider();
        provider.cipher_suites = verifier::CIPHERSUITES.to_vec();
        let mut classical = rustls::ClientConfig::builder_with_provider(provider.into())
            .with_protocol_versions(verifier::PROTOCOL_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier::Libp2pCertificateVerifier::new()))
            .with_client_cert_resolver(ours.client_auth_cert_resolver.clone());
        classical.alpn_protocols = ours.alpn_protocols.clone();
        let mut c = ClientConnection::new(Arc::new(classical), name()).unwrap();
        let mut s = ServerConnection::new(Arc::new(make_server_config(&b).unwrap())).unwrap();
        assert!(handshake(&mut c, &mut s).is_err());
    }

    #[test]
    fn the_wrong_peer_is_refused() {
        let (a, b, other) = (Keypair::generate_ed25519(), Keypair::generate_ed25519(), Keypair::generate_ed25519());
        let client = make_client_config(&a, Some(other.public().to_peer_id())).unwrap();
        let mut c = ClientConnection::new(Arc::new(client), name()).unwrap();
        let mut s = ServerConnection::new(Arc::new(make_server_config(&b).unwrap())).unwrap();
        assert!(handshake(&mut c, &mut s).is_err());
    }
}
