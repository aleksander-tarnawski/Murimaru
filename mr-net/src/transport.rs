//! libp2p transport: one unidirectional stream per neighbour and direction.
//!
//! To talk to a neighbour an outgoing stream is opened (`open_stream`) and frames are written; incoming
//! streams are read in separate tasks and every frame arrives through [`Transport::recv`]. Answering a
//! neighbour that called us does not need its address: the connection is reused.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::{AsyncReadExt, AsyncWriteExt, StreamExt};
use libp2p::identity::Keypair;
use libp2p::swarm::dial_opts::DialOpts;
use libp2p::swarm::{Stream, StreamProtocol, SwarmEvent};
use libp2p::{Multiaddr, PeerId, SwarmBuilder};
use libp2p_stream::Control;
use tokio::sync::mpsc;

use crate::frame::{Frame, FRAME_LEN};

/// Murimaru's cell protocol.
pub const PROTOCOL: &str = "/murimaru/cell/2";

/// Transport errors.
#[derive(Debug)]
pub enum NetError {
    /// Failure building or starting the transport.
    Setup(String),
    /// The transport or the stream closed.
    Closed,
    /// Timed out.
    Timeout,
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetError::Setup(m) => write!(f, "start-up error: {}", m),
            NetError::Closed => f.write_str("closed"),
            NetError::Timeout => f.write_str("timed out"),
        }
    }
}

impl std::error::Error for NetError {}

enum Cmd {
    Dial { peer: PeerId, addr: Multiaddr },
}

type Writers = Arc<Mutex<HashMap<PeerId, mpsc::Sender<Frame>>>>;

/// Handle to send frames; it can be cloned and shared between tasks.
#[derive(Clone)]
pub struct Sender {
    control: Control,
    cmd_tx: mpsc::Sender<Cmd>,
    writers: Writers,
}

impl Sender {
    /// Sends a frame to neighbour `peer`. The first time its `addr` must be given (from the directory);
    /// to answer someone already connected `None` is enough. Frames to the same neighbour arrive in
    /// order. If the stream cannot be opened, the queued frames are dropped and the next `send` will try
    /// again.
    pub async fn send(
        &self,
        peer: PeerId,
        addr: Option<Multiaddr>,
        frame: Frame,
    ) -> Result<(), NetError> {
        let tx = {
            let mut writers = self.writers.lock().expect("writers lock");
            match writers.get(&peer) {
                Some(tx) => tx.clone(),
                None => {
                    let (tx, rx) = mpsc::channel(1024);
                    writers.insert(peer, tx.clone());
                    tokio::spawn(writer_task(
                        peer,
                        addr,
                        self.control.clone(),
                        self.cmd_tx.clone(),
                        self.writers.clone(),
                        tx.downgrade(),
                        rx,
                    ));
                    tx
                }
            }
        };
        tx.send(frame).await.map_err(|_| NetError::Closed)
    }
}

async fn writer_task(
    peer: PeerId,
    addr: Option<Multiaddr>,
    mut control: Control,
    cmd_tx: mpsc::Sender<Cmd>,
    writers: Writers,
    own: mpsc::WeakSender<Frame>,
    mut rx: mpsc::Receiver<Frame>,
) {
    let mut stream: Option<Stream> = None;
    for attempt in 0..60u32 {
        if own.upgrade().is_none() {
            break; // the link was given up as lost
        }
        if attempt % 10 == 0 {
            if let Some(a) = &addr {
                let _ = cmd_tx.send(Cmd::Dial { peer, addr: a.clone() }).await;
            }
        }
        match control.open_stream(peer, StreamProtocol::new(PROTOCOL)).await {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
    if let Some(mut s) = stream {
        while let Some(frame) = rx.recv().await {
            let bytes = frame.to_bytes();
            if s.write_all(&bytes).await.is_err() || s.flush().await.is_err() {
                break;
            }
        }
    }
    // There may already be another, newer queue for the same neighbour: that one is left alone.
    let mut writers = writers.lock().expect("writers lock");
    if own.upgrade().is_some_and(|own| writers.get(&peer).is_some_and(|tx| tx.same_channel(&own))) {
        writers.remove(&peer);
    }
}

async fn read_loop(peer: PeerId, mut stream: Stream, tx: mpsc::Sender<(PeerId, Frame)>) {
    let mut buf = [0u8; FRAME_LEN];
    loop {
        if stream.read_exact(&mut buf).await.is_err() {
            break;
        }
        match Frame::from_bytes(&buf) {
            Ok(frame) => {
                if tx.send((peer, frame)).await.is_err() {
                    break;
                }
            }
            // a malformed frame closes the stream: the neighbour is not following the protocol
            Err(_) => break,
        }
    }
}

/// A running transport: link identity, listening address and input and output queues.
pub struct Transport {
    peer_id: PeerId,
    listen_addr: Multiaddr,
    sender: Sender,
    inbound: mpsc::Receiver<(PeerId, Frame)>,
    gone: mpsc::UnboundedReceiver<PeerId>,
    swarm: tokio::task::JoinHandle<()>,
}

/// What happens on the links.
#[derive(Debug)]
pub enum Incoming {
    /// A frame arrived.
    Frame(PeerId, Frame),
    /// The link with that neighbour closed, or could not be opened. Whatever was on its way was lost.
    Gone(PeerId),
}

impl Drop for Transport {
    fn drop(&mut self) {
        self.swarm.abort(); // closes the connections: the neighbours notice
    }
}

impl Transport {
    /// Starts a transport with the Ed25519 identity derived from `seed` and listens on `listen`
    /// (for example, `/ip4/127.0.0.1/tcp/0`). Must be called inside a tokio runtime.
    pub async fn start(seed: [u8; 32], listen: Multiaddr) -> Result<Transport, NetError> {
        Self::start_with(seed, listen, Arc::new(|_| None)).await
    }

    /// Like [`Transport::start`], and also requires from each known relay the `relay_id` that `expect`
    /// gives: the link is cut if its ML-DSA-44 key is not the registered one (DECISIONS B100).
    pub async fn start_with(seed: [u8; 32], listen: Multiaddr, expect: crate::tls::Expect) -> Result<Transport, NetError> {
        let keypair = Keypair::ed25519_from_bytes(seed)
            .map_err(|e| NetError::Setup(format!("{e:?}")))?;
        let peer_id = keypair.public().to_peer_id();

        let mut swarm = SwarmBuilder::with_existing_identity(keypair)
            .with_tokio()
            .with_tcp(
                libp2p::tcp::Config::default().nodelay(true),
                move |k: &Keypair| crate::tls::Config::with_expect(k, expect),
                libp2p::yamux::Config::default,
            )
            .map_err(|e| NetError::Setup(format!("{e:?}")))?
            .with_behaviour(|_| libp2p_stream::Behaviour::new())
            .map_err(|e| NetError::Setup(format!("{e:?}")))?
            .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(300)))
            .build();

        let mut control = swarm.behaviour().new_control();
        let mut incoming = control
            .accept(StreamProtocol::new(PROTOCOL))
            .map_err(|_| NetError::Setup("protocol already registered".into()))?;

        swarm.listen_on(listen).map_err(|e| NetError::Setup(format!("{e:?}")))?;
        let listen_addr = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
                    return address;
                }
            }
        })
        .await
        .map_err(|_| NetError::Timeout)?;

        let (cmd_tx, mut cmd_rx) = mpsc::channel::<Cmd>(256);
        let (gone_tx, gone) = mpsc::unbounded_channel();
        let writers: Writers = Arc::new(Mutex::new(HashMap::new()));
        let open_writers = writers.clone();
        let swarm = tokio::spawn(async move {
            loop {
                tokio::select! {
                    event = swarm.select_next_some() => {
                        let lost = match event {
                            SwarmEvent::ConnectionClosed { peer_id, .. } => Some(peer_id),
                            SwarmEvent::OutgoingConnectionError { peer_id, .. } => peer_id,
                            _ => None,
                        };
                        // there may be another connection left with the same neighbour
                        if let Some(peer) = lost.filter(|p| !swarm.is_connected(p)) {
                            // Without this, the next frame would go to a dead stream instead of calling again.
                            open_writers.lock().expect("writers lock").remove(&peer);
                            let _ = gone_tx.send(peer);
                        }
                    }
                    cmd = cmd_rx.recv() => match cmd {
                        Some(Cmd::Dial { peer, addr }) => {
                            let opts = DialOpts::peer_id(peer).addresses(vec![addr]).build();
                            let _ = swarm.dial(opts);
                        }
                        None => break,
                    }
                }
            }
        });

        let (in_tx, inbound) = mpsc::channel(4096);
        tokio::spawn(async move {
            while let Some((peer, stream)) = incoming.next().await {
                tokio::spawn(read_loop(peer, stream, in_tx.clone()));
            }
        });

        let sender = Sender { control, cmd_tx, writers };
        Ok(Transport { peer_id, listen_addr, sender, inbound, gone, swarm })
    }

    /// Link identity of this transport.
    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// Address it listens on (without the `/p2p/...` suffix).
    pub fn listen_addr(&self) -> &Multiaddr {
        &self.listen_addr
    }

    /// Send handle, clonable.
    pub fn sender(&self) -> Sender {
        self.sender.clone()
    }

    /// Next event. `None` if the transport closed. It can be cancelled without losing anything.
    pub async fn next(&mut self) -> Option<Incoming> {
        tokio::select! {
            biased; // first what already arrived; then, that the link closed
            frame = self.inbound.recv() => frame.map(|(p, f)| Incoming::Frame(p, f)),
            Some(peer) = self.gone.recv() => Some(Incoming::Gone(peer)),
        }
    }

    /// Next received frame and the neighbour that sent it. `None` if the transport closed.
    pub async fn recv(&mut self) -> Option<(PeerId, Frame)> {
        self.inbound.recv().await
    }
}
