//! X25519MLKEM768 for rustls, in pure Rust (`ml-kem` and `x25519-dalek`, the same libraries as the
//! circuits' handshake).
//!
//! Follows `draft-ietf-tls-ecdhe-mlkem` (group code 0x11EC, the one browsers use):
//!
//! - the client sends `ML-KEM-768 encapsulation key (1184) ‖ X25519 public key (32)`;
//! - the server answers `ML-KEM-768 ciphertext (1088) ‖ X25519 public key (32)`;
//! - the shared secret is `ML-KEM secret (32) ‖ X25519 secret (32)`.
//!
//! The link stays protected as long as either of the two parts still stands.

use ml_kem::{Decapsulate, DecapsulationKey768, Encapsulate, EncapsulationKey768, KeyExport, TryKeyInit};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};
use zeroize::Zeroize;

/// ML-KEM-768 encapsulation key.
pub const EK_LEN: usize = 1184;
/// ML-KEM-768 ciphertext.
pub const CT_LEN: usize = 1088;
/// X25519 public key.
pub const X25519_LEN: usize = 32;

/// The group, to put in a `CryptoProvider`.
pub static X25519MLKEM768: &dyn SupportedKxGroup = &Hybrid;

fn bad_share() -> Error {
    Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
}

/// X25519 secret, refusing a zero result (small-order public key).
fn x25519_secret(sk: [u8; 32], peer: &[u8]) -> Result<[u8; 32], Error> {
    let peer: [u8; X25519_LEN] = peer.try_into().map_err(|_| bad_share())?;
    let shared = x25519(sk, peer);
    if shared == [0u8; 32] {
        return Err(bad_share());
    }
    Ok(shared)
}

fn random32() -> Result<[u8; 32], Error> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|_| Error::FailedToGetRandomBytes)?;
    Ok(b)
}

#[derive(Debug)]
struct Hybrid;

impl SupportedKxGroup for Hybrid {
    /// Client side: a new ML-KEM key and a new X25519 key.
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut seed = [0u8; 64];
        getrandom::fill(&mut seed).map_err(|_| Error::FailedToGetRandomBytes)?;
        let dk = DecapsulationKey768::from_seed(seed.into());
        seed.zeroize();
        let x_sk = random32()?;
        let mut share = Vec::with_capacity(EK_LEN + X25519_LEN);
        let ek = dk.encapsulation_key().to_bytes();
        let ek: &[u8] = ek.as_ref();
        share.extend_from_slice(ek);
        share.extend_from_slice(&x25519(x_sk, X25519_BASEPOINT_BYTES));
        Ok(Box::new(Active { dk, x_sk, share }))
    }

    /// Server side: encapsulates for the client's key and answers with its own X25519.
    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != EK_LEN + X25519_LEN {
            return Err(bad_share());
        }
        let (ek, x_peer) = client_share.split_at(EK_LEN);
        let ek = EncapsulationKey768::new_from_slice(ek).map_err(|_| bad_share())?;
        let (ct, kem_ss) = ek.encapsulate();
        let x_sk = random32()?;
        let x_ss = x25519_secret(x_sk, x_peer)?;
        let mut pub_key = Vec::with_capacity(CT_LEN + X25519_LEN);
        let ct: &[u8] = ct.as_ref();
        pub_key.extend_from_slice(ct);
        pub_key.extend_from_slice(&x25519(x_sk, X25519_BASEPOINT_BYTES));
        Ok(CompletedKeyExchange { group: self.name(), pub_key, secret: secret(kem_ss.as_ref(), &x_ss) })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

/// `ML-KEM secret ‖ X25519 secret`.
fn secret(kem: &[u8], x: &[u8; 32]) -> SharedSecret {
    let mut both = Vec::with_capacity(64);
    both.extend_from_slice(kem);
    both.extend_from_slice(x);
    SharedSecret::from(both)
}

struct Active {
    dk: DecapsulationKey768,
    x_sk: [u8; 32],
    share: Vec<u8>,
}

impl Drop for Active {
    fn drop(&mut self) {
        self.x_sk.zeroize();
    }
}

impl ActiveKeyExchange for Active {
    fn complete(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, Error> {
        if server_share.len() != CT_LEN + X25519_LEN {
            return Err(bad_share());
        }
        let (ct, x_peer) = server_share.split_at(CT_LEN);
        let kem_ss = self.dk.decapsulate_slice(ct).map_err(|_| bad_share())?;
        let x_ss = x25519_secret(self.x_sk, x_peer)?;
        Ok(secret(kem_ss.as_ref(), &x_ss))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_reach_the_same_secret() {
        let client = X25519MLKEM768.start().unwrap();
        assert_eq!(client.pub_key().len(), EK_LEN + X25519_LEN);
        let server = X25519MLKEM768.start_and_complete(client.pub_key()).unwrap();
        assert_eq!(server.pub_key.len(), CT_LEN + X25519_LEN);
        assert_eq!(server.group, NamedGroup::X25519MLKEM768);
        let ours = client.complete(&server.pub_key).unwrap();
        assert_eq!(ours.secret_bytes(), server.secret.secret_bytes());
        assert_eq!(ours.secret_bytes().len(), 64);
    }

    #[test]
    fn bad_shares_are_refused() {
        assert!(X25519MLKEM768.start_and_complete(&[0; 10]).is_err());
        // Zero X25519 key: the secret would come out zero.
        let client = X25519MLKEM768.start().unwrap();
        let mut share = client.pub_key().to_vec();
        share[EK_LEN..].fill(0);
        assert!(X25519MLKEM768.start_and_complete(&share).is_err());
        let server = X25519MLKEM768.start_and_complete(client.pub_key()).unwrap();
        assert!(client.complete(&server.pub_key[..100]).is_err());
    }

    #[test]
    fn each_part_matters() {
        // Changing the ML-KEM ciphertext or the X25519 key gives another secret (or an error): both
        // parts count.
        for pos in [10, CT_LEN + 5] {
            let client = X25519MLKEM768.start().unwrap();
            let server = X25519MLKEM768.start_and_complete(client.pub_key()).unwrap();
            let mut tampered = server.pub_key.clone();
            tampered[pos] ^= 1;
            match client.complete(&tampered) {
                Ok(s) => assert_ne!(s.secret_bytes(), server.secret.secret_bytes()),
                Err(_) => {}
            }
        }
    }
}

/// Interoperability with OpenSSL 3.5 or later (which has X25519MLKEM768): checks that this group builds
/// and understands the standard's messages, both ways. It needs `openssl` for the certificate and a
/// `python3` linked with OpenSSL 3.5. Ignored by default:
/// `cargo test -p mr-net --release -- --ignored interop`.
#[cfg(test)]
mod interop {
    use super::*;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, SignatureScheme};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::process::{Command, Stdio};
    use std::sync::Arc;

    fn provider() -> Arc<rustls::crypto::CryptoProvider> {
        let mut p = rustls::crypto::ring::default_provider();
        p.kx_groups = vec![X25519MLKEM768];
        Arc::new(p)
    }

    #[derive(Debug)]
    struct AnyCert;
    impl ServerCertVerifier for AnyCert {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            provider().signature_verification_algorithms.supported_schemes()
        }
    }

    fn certificate(dir: &std::path::Path) {
        let ok = Command::new("openssl")
            .args(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1", "-subj", "/CN=test"])
            .arg("-keyout")
            .arg(dir.join("key.pem"))
            .arg("-out")
            .arg(dir.join("cert.pem"))
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success();
        assert!(ok, "could not create the certificate");
    }

    #[test]
    #[ignore]
    fn interop_with_openssl_in_both_directions() {
        let dir = std::env::temp_dir().join(format!("mr-tls-interop-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        certificate(&dir);

        // 1) OpenSSL serves; rustls with this group (and no other) connects.
        let server = format!(
            r#"
import socket, ssl
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain(r"{0}/cert.pem", r"{0}/key.pem")
s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(1); print(s.getsockname()[1], flush=True)
c, _ = s.accept(); t = ctx.wrap_socket(c, server_side=True); t.sendall(t.recv(100).upper()); t.close()
"#,
            dir.display()
        );
        let mut py = Command::new("python3").args(["-c", &server]).stdout(Stdio::piped()).spawn().unwrap();
        let mut port = String::new();
        let mut out = py.stdout.take().unwrap();
        let mut b = [0u8; 1];
        while out.read(&mut b).unwrap() == 1 && b[0] != b'\n' {
            port.push(b[0] as char);
        }
        let config = rustls::ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCert))
            .with_no_client_auth();
        let mut conn = rustls::ClientConnection::new(Arc::new(config), ServerName::try_from("test").unwrap()).unwrap();
        let mut sock = TcpStream::connect(("127.0.0.1", port.trim().parse::<u16>().unwrap())).unwrap();
        let mut tls = rustls::Stream::new(&mut conn, &mut sock);
        tls.write_all(b"hello from rustls").unwrap();
        let mut reply = Vec::new();
        let _ = tls.read_to_end(&mut reply);
        assert_eq!(reply, b"HELLO FROM RUSTLS");
        assert_eq!(conn.negotiated_key_exchange_group().unwrap().name(), NamedGroup::X25519MLKEM768);
        py.wait().unwrap();

        // 2) rustls serves only with this group; OpenSSL connects with its default groups.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let client = format!(
            r#"
import socket, ssl
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
t = ctx.wrap_socket(socket.create_connection(("127.0.0.1", {port})))
t.sendall(b"hello from openssl"); print(t.recv(100).decode(), flush=True)
"#
        );
        let py = Command::new("python3").args(["-c", &client]).stdout(Stdio::piped()).spawn().unwrap();
        let cert = CertificateDer::from_pem_file(dir.join("cert.pem")).unwrap();
        let key = PrivateKeyDer::from_pem_file(dir.join("key.pem")).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        let (mut sock, _) = listener.accept().unwrap();
        let mut conn = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        let mut tls = rustls::Stream::new(&mut conn, &mut sock);
        let mut buf = [0u8; 100];
        let n = tls.read(&mut buf).unwrap();
        tls.write_all(&buf[..n].to_ascii_uppercase()).unwrap();
        conn.send_close_notify();
        let _ = conn.complete_io(&mut sock);
        assert_eq!(conn.negotiated_key_exchange_group().unwrap().name(), NamedGroup::X25519MLKEM768);
        let out = py.wait_with_output().unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "HELLO FROM OPENSSL");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
