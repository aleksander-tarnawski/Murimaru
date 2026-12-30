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

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
};

use futures::{future::BoxFuture, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, FutureExt};
use futures_rustls::TlsStream;
use libp2p_core::{
    upgrade::{InboundConnectionUpgrade, OutboundConnectionUpgrade},
    UpgradeInfo,
};
use libp2p_identity as identity;
use libp2p_identity::PeerId;
use rustls::{pki_types::ServerName, CommonState};

use crate::tls::{certificate, certificate::P2pCertificate};

#[derive(thiserror::Error, Debug)]
pub enum UpgradeError {
    #[error("Failed to generate certificate")]
    CertificateGeneration(#[from] certificate::GenError),
    #[error("Failed to upgrade server connection")]
    ServerUpgrade(std::io::Error),
    #[error("Failed to upgrade client connection")]
    ClientUpgrade(std::io::Error),
    #[error("Failed to parse certificate")]
    BadCertificate(#[from] certificate::ParseError),
    #[error("post-quantum link authentication: {0}")]
    LinkAuth(String),
}

/// Relay the chain says is behind a `PeerId`, if it is a known one.
pub type Expect = Arc<dyn Fn(&PeerId) -> Option<[u8; 32]> + Send + Sync>;

// Post-quantum link authentication (DECISIONS B100). The `PeerId` only proves Ed25519. After the
// handshake, each side sends its ML-DSA-44 key and its signature over the material exported from this TLS
// session. Ed25519 and ML-DSA together form the `relay_id`, which the chain registered with both
// signatures: if the other side is a relay of the directory, it has to give exactly that `relay_id`.
// Whoever breaks Ed25519 still needs the ML-DSA key to impersonate a relay, and the signature is useless
// on another connection.
const LINK_MAGIC: &[u8; 4] = b"MRL1";
const LINK_LABEL: &[u8] = b"EXPORTER-murimaru-link-v1";
const LINK_LEN: usize = 4 + mr_id::ML_DSA_LEN + mr_id::LINK_SIG_LEN;

#[derive(Clone)]
pub struct Config {
    server: rustls::ServerConfig,
    client: rustls::ClientConfig,
    link: Arc<mr_id::RelayIdentity>,
    expect: Expect,
}

impl Config {
    /// Without a directory: authenticates the other's ML-DSA key but compares it with none.
    pub fn new(identity: &identity::Keypair) -> Result<Self, certificate::GenError> {
        Self::with_expect(identity, Arc::new(|_| None))
    }

    /// With `expect`, which says which `relay_id` each known relay must give.
    pub fn with_expect(identity: &identity::Keypair, expect: Expect) -> Result<Self, certificate::GenError> {
        // The ML-DSA key comes from the same seed as the Ed25519 one, as in `mr_id::RelayIdentity`.
        let seed: [u8; 32] = identity
            .clone()
            .try_into_ed25519()
            .map_err(|_| rcgen::Error::RingUnspecified)?
            .secret()
            .as_ref()
            .try_into()
            .map_err(|_| rcgen::Error::RingUnspecified)?;
        Ok(Self {
            server: crate::tls::make_server_config(identity)?,
            client: crate::tls::make_client_config(identity, None)?,
            link: Arc::new(mr_id::RelayIdentity::from_seed(&seed)),
            expect,
        })
    }
}

/// Sends our own proof, reads the other's and checks it. `mine` is our own role (`b'c'` or `b's'`).
async fn authenticate<S>(
    stream: &mut S,
    exporter: [u8; 32],
    mine: u8,
    link: &mr_id::RelayIdentity,
    expect: &Expect,
    peer: PeerId,
    ed25519: [u8; 32],
) -> Result<(), UpgradeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let fail = |m: &str| UpgradeError::LinkAuth(m.to_string());
    let mut out = Vec::with_capacity(LINK_LEN);
    out.extend_from_slice(LINK_MAGIC);
    out.extend_from_slice(link.ml_dsa());
    out.extend_from_slice(&link.sign_link(mine, &exporter));
    stream.write_all(&out).await.map_err(|e| UpgradeError::LinkAuth(e.to_string()))?;
    stream.flush().await.map_err(|e| UpgradeError::LinkAuth(e.to_string()))?;

    let mut got = vec![0u8; LINK_LEN];
    stream.read_exact(&mut got).await.map_err(|e| UpgradeError::LinkAuth(e.to_string()))?;
    if &got[..4] != LINK_MAGIC {
        return Err(fail("the other side did not send its ML-DSA proof"));
    }
    let ml_dsa: [u8; mr_id::ML_DSA_LEN] = got[4..4 + mr_id::ML_DSA_LEN].try_into().expect("fixed length");
    let theirs = if mine == b'c' { b's' } else { b'c' };
    let id = mr_id::verify_link(&ed25519, &ml_dsa, theirs, &exporter, &got[4 + mr_id::ML_DSA_LEN..])
        .ok_or_else(|| fail("invalid ML-DSA link signature"))?;
    match expect(&peer) {
        Some(want) if want != id => Err(fail("the ML-DSA key is not the one the chain registered for that relay")),
        _ => Ok(()),
    }
}

fn exporter(conn: &rustls::ConnectionCommon<impl Sized>) -> Result<[u8; 32], UpgradeError> {
    conn.export_keying_material([0u8; 32], LINK_LABEL, None).map_err(|e| UpgradeError::LinkAuth(e.to_string()))
}

fn peer_keys(state: &CommonState) -> Result<(PeerId, [u8; 32]), UpgradeError> {
    let cert = extract_single_certificate(state)?;
    let ed = cert.ed25519().ok_or_else(|| UpgradeError::LinkAuth("the identity is not Ed25519".to_string()))?;
    Ok((cert.peer_id(), ed))
}

impl UpgradeInfo for Config {
    type Info = &'static str;
    type InfoIter = std::iter::Once<Self::Info>;

    fn protocol_info(&self) -> Self::InfoIter {
        std::iter::once(crate::tls::PROTOCOL)
    }
}

impl<C> InboundConnectionUpgrade<C> for Config
where
    C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    type Output = (PeerId, TlsStream<C>);
    type Error = UpgradeError;
    type Future = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn upgrade_inbound(self, socket: C, _: Self::Info) -> Self::Future {
        async move {
            let mut stream = futures_rustls::TlsAcceptor::from(Arc::new(self.server))
                .accept(socket)
                .await
                .map_err(UpgradeError::ServerUpgrade)?;

            let (peer_id, ed) = peer_keys(stream.get_ref().1)?;
            let ekm = exporter(stream.get_ref().1)?;
            authenticate(&mut stream, ekm, b's', &self.link, &self.expect, peer_id, ed).await?;

            Ok((peer_id, stream.into()))
        }
        .boxed()
    }
}

impl<C> OutboundConnectionUpgrade<C> for Config
where
    C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    type Output = (PeerId, TlsStream<C>);
    type Error = UpgradeError;
    type Future = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn upgrade_outbound(self, socket: C, _: Self::Info) -> Self::Future {
        async move {
            // Spec: In order to keep this flexibility for future versions, clients that only
            // support the version of the handshake defined in this document MUST NOT send any value
            // in the Server Name Indication. Setting `ServerName` to unspecified will
            // disable the use of the SNI extension.
            let name = ServerName::IpAddress(rustls::pki_types::IpAddr::from(IpAddr::V4(
                Ipv4Addr::UNSPECIFIED,
            )));

            let mut stream = futures_rustls::TlsConnector::from(Arc::new(self.client))
                .connect(name, socket)
                .await
                .map_err(UpgradeError::ClientUpgrade)?;

            let (peer_id, ed) = peer_keys(stream.get_ref().1)?;
            let ekm = exporter(stream.get_ref().1)?;
            authenticate(&mut stream, ekm, b'c', &self.link, &self.expect, peer_id, ed).await?;

            Ok((peer_id, stream.into()))
        }
        .boxed()
    }
}

fn extract_single_certificate(
    state: &CommonState,
) -> Result<P2pCertificate<'_>, certificate::ParseError> {
    let Some([cert]) = state.peer_certificates() else {
        panic!("config enforces exactly one certificate");
    };

    certificate::parse(cert)
}
