//! Two and three real transports on localhost (TCP + TLS 1.3 with X25519MLKEM768 + Yamux).

use std::time::Duration;

use mr_cell::{Cell, CellCmd};
use mr_net::{Dir, Frame, Transport};
use tokio::time::timeout;

const T: Duration = Duration::from_secs(15);

fn frame(dir: Dir, n: u8) -> Frame {
    Frame::new(dir, Cell::new(u32::from(n), CellCmd::Relay, &[n; 200]).unwrap())
}

async fn node(seed: u8) -> Transport {
    Transport::start([seed; 32], "/ip4/127.0.0.1/tcp/0".parse().unwrap()).await.unwrap()
}

#[tokio::test]
async fn two_nodes_exchange_frames_in_both_directions() {
    let mut a = node(1).await;
    let mut b = node(2).await;
    assert_ne!(a.peer_id(), b.peer_id());

    // a calls b with its address
    a.sender()
        .send(b.peer_id(), Some(b.listen_addr().clone()), frame(Dir::Forward, 1))
        .await
        .unwrap();
    let (from, got) = timeout(T, b.recv()).await.unwrap().unwrap();
    assert_eq!(from, a.peer_id());
    assert_eq!(got, frame(Dir::Forward, 1));

    // b answers without knowing a's address: it reuses the incoming connection
    b.sender().send(a.peer_id(), None, frame(Dir::Backward, 2)).await.unwrap();
    let (from, got) = timeout(T, a.recv()).await.unwrap().unwrap();
    assert_eq!(from, b.peer_id());
    assert_eq!(got, frame(Dir::Backward, 2));
}

#[tokio::test]
async fn many_frames_arrive_complete_and_in_order() {
    let a = node(3).await;
    let mut b = node(4).await;
    let sender = a.sender();
    let addr = b.listen_addr().clone();
    for n in 0..100u8 {
        sender.send(b.peer_id(), Some(addr.clone()), frame(Dir::Forward, n)).await.unwrap();
    }
    for n in 0..100u8 {
        let (from, got) = timeout(T, b.recv()).await.unwrap().unwrap();
        assert_eq!(from, a.peer_id());
        assert_eq!(got, frame(Dir::Forward, n), "frame {n}");
    }
}

#[tokio::test]
async fn a_relay_in_the_middle_forwards_between_two_neighbours() {
    // a -> m -> c and back: m only knows its two neighbours
    let a = node(5).await;
    let mut m = node(6).await;
    let mut c = node(7).await;

    a.sender()
        .send(m.peer_id(), Some(m.listen_addr().clone()), frame(Dir::Forward, 10))
        .await
        .unwrap();
    let (_, got) = timeout(T, m.recv()).await.unwrap().unwrap();
    m.sender().send(c.peer_id(), Some(c.listen_addr().clone()), got).await.unwrap();
    let (from, got) = timeout(T, c.recv()).await.unwrap().unwrap();
    assert_eq!(from, m.peer_id());
    assert_eq!(got, frame(Dir::Forward, 10));

    c.sender().send(m.peer_id(), None, frame(Dir::Backward, 11)).await.unwrap();
    let (_, back) = timeout(T, m.recv()).await.unwrap().unwrap();
    assert_eq!(back, frame(Dir::Backward, 11));
}

/// Transport that requires relay `id` from `peer`.
async fn strict(seed: u8, peer: mr_net::PeerId, id: [u8; 32]) -> Transport {
    let expect: mr_net::tls::Expect = std::sync::Arc::new(move |p| (*p == peer).then_some(id));
    Transport::start_with([seed; 32], "/ip4/127.0.0.1/tcp/0".parse().unwrap(), expect).await.unwrap()
}

#[tokio::test]
async fn a_relay_with_its_registered_ml_dsa_key_gets_the_link() {
    let mut b = node(11).await;
    let id = mr_id::RelayIdentity::from_seed(&[11; 32]).relay_id();
    let a = strict(10, b.peer_id(), id).await;
    a.sender().send(b.peer_id(), Some(b.listen_addr().clone()), frame(Dir::Forward, 5)).await.unwrap();
    let (from, got) = timeout(T, b.recv()).await.unwrap().unwrap();
    assert_eq!((from, got), (a.peer_id(), frame(Dir::Forward, 5)));
}

#[tokio::test]
async fn a_peer_whose_ml_dsa_key_is_not_the_registered_one_gets_no_link() {
    // For the chain, another relay (another ML-DSA key) is behind that PeerId: as if someone had broken
    // the relay's Ed25519 and did not have its ML-DSA key.
    let mut b = node(13).await;
    let other = mr_id::RelayIdentity::from_seed(&[99; 32]).relay_id();
    let a = strict(12, b.peer_id(), other).await;
    let _ = a.sender().send(b.peer_id(), Some(b.listen_addr().clone()), frame(Dir::Forward, 6)).await;
    assert!(timeout(Duration::from_secs(5), b.recv()).await.is_err(), "a frame passed without the registered key");

    // And the same on the answering side: b requires from a a relay that a is not.
    let mut c = strict(14, a.peer_id(), other).await;
    let _ = a.sender().send(c.peer_id(), Some(c.listen_addr().clone()), frame(Dir::Forward, 7)).await;
    assert!(timeout(Duration::from_secs(5), c.recv()).await.is_err(), "a frame passed without the registered key");
}
