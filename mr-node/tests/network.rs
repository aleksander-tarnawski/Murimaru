//! The same flows as in the simulator, now over a real transport on localhost (TCP + TLS with
//! X25519MLKEM768 + Yamux): each relay and each client has its own link identity.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use mr_addr::Address;
use mr_cell::{rendezvous1_payload, ClientEvent, NodeId, RelayCmd};
use mr_desc::ServiceKeys;
use mr_hs::{fetch_plan, pick_descriptor, prepare_introduction, Service};
use mr_node::{
    spawn_relay, spawn_relay_with, ClientError, Directory, NetClient, RelayHandle, SharedDirectory,
};

const T: Duration = Duration::from_secs(20);

async fn network(n: usize) -> (SharedDirectory, Vec<RelayHandle>) {
    let dir = Directory::shared([9u8; 32]);
    let mut relays = Vec::new();
    for i in 0..n {
        let h = spawn_relay([(i + 1) as u8; 32], "/ip4/127.0.0.1/tcp/0".parse().unwrap(), Arc::clone(&dir))
            .await
            .unwrap();
        dir.write().unwrap().insert(h.entry.clone());
        relays.push(h);
    }
    (dir, relays)
}

fn cmd(c: RelayCmd) -> impl Fn(&ClientEvent) -> bool {
    move |e| matches!(e, ClientEvent::Command { cmd, .. } if *cmd == c)
}

async fn eventually(mut f: impl FnMut() -> bool) -> bool {
    for _ in 0..60 {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn directory_text_roundtrips_with_real_relay_entries() {
    let (dir, relays) = network(4).await;
    let text = dir.read().unwrap().to_text();
    let parsed = Directory::from_text(&text).unwrap();
    assert_eq!(parsed.ids(), dir.read().unwrap().ids());
    for r in &relays {
        let e = parsed.get(&r.entry.relay_id).unwrap();
        assert_eq!(e.peer, r.entry.peer);
        assert_eq!(e.addr, r.entry.addr);
        assert!(e.onion == r.entry.onion);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_three_hop_circuit_delivers_data_and_is_cleaned_up() {
    let (dir, mut relays) = network(5).await;
    let ids: Vec<NodeId> = dir.read().unwrap().ids();
    let mut client = NetClient::start([200; 32], Arc::clone(&dir)).await.unwrap();

    let cid = client.open_circuit(&[ids[0], ids[1], ids[2]]).await.unwrap();
    client.send_data(cid, b"data through three real relays").await.unwrap();
    let (stream, data) = tokio::time::timeout(T, relays[2].exits.recv()).await.unwrap().unwrap();
    assert_eq!(stream, 1);
    assert_eq!(data, b"data through three real relays".to_vec());
    assert!(relays[0].exits.try_recv().is_err() && relays[1].exits.try_recv().is_err());

    for r in &relays[..3] {
        assert_eq!(r.circuit_count(), 1);
    }
    client.close_circuit(cid).await.unwrap();
    assert!(eventually(|| relays[..3].iter().all(|r| r.circuit_count() == 0)).await);
    assert!(relays.iter().all(|r| r.errors().is_empty()), "errors: {:?}", relays[0].errors());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hidden_service_over_the_real_network() {
    let (dir, mut relays) = network(12).await;
    let ids: Vec<NodeId> = dir.read().unwrap().ids();
    let seed = |e: u64| dir.read().unwrap().epoch_seed(e);
    let index = |id: &NodeId| ids.iter().position(|x| x == id).unwrap();
    let via = |t: usize, salt: usize| [ids[(t + 1 + salt) % 12], ids[(t + 2 + salt) % 12]];

    let mut svc_net = NetClient::start([200; 32], Arc::clone(&dir)).await.unwrap();
    let mut cli_net = NetClient::start([201; 32], Arc::clone(&dir)).await.unwrap();
    let mut svc = Service::new(ServiceKeys::from_seed(&[42u8; 32]).unwrap());
    let address_text = format!("{}.muri32", svc.address());

    // --- the service registers its introduction point
    let ip = ids[8];
    let token = svc.add_intro_point(ip).unwrap();
    let c_intro = svc_net.open_circuit(&[ids[0], ids[1], ip]).await.unwrap();
    svc_net.send_cmd(c_intro, 2, RelayCmd::EstablishIntro, 0, &token).await.unwrap();
    svc_net.wait_for(c_intro, cmd(RelayCmd::IntroEstablished), T).await.unwrap();

    // --- it publishes the descriptor at the responsible relays, over real circuits
    let desc = svc.build_descriptor(10, 10).unwrap();
    let plan = svc.publication_plan(&desc, &ids, seed, 3).unwrap();
    assert_eq!(plan.len(), 3);
    for p in &plan {
        let t = index(&p.relay);
        let v = via(t, 0);
        let status = svc_net.dir_put(&[v[0], v[1], p.relay], &p.position, &p.blob).await.unwrap();
        assert_eq!(status, 0);
    }

    // --- the client only has the address
    let address: Address = address_text.parse().unwrap();
    let fp = fetch_plan(&address, 10, &ids, &seed(10), 3);
    let mut found = None;
    for r in &fp.relays {
        let v = via(index(r), 3);
        let blobs = cli_net.dir_get_all(&[v[0], v[1], *r], &fp.position).await.unwrap();
        if let Some(d) = pick_descriptor(&blobs, &address, 10) {
            found = Some(d);
            break;
        }
    }
    let found = found.expect("descriptor found over the network");
    assert!(found == desc);

    // --- introduction and rendezvous
    let rp = ids[10];
    let intro = prepare_introduction(&found, 0, &rp).unwrap();
    let c_rp = cli_net.open_circuit(&[ids[2], ids[3], rp]).await.unwrap();
    cli_net.send_cmd(c_rp, 2, RelayCmd::EstablishRendezvous, 0, &intro.cookie).await.unwrap();
    cli_net.wait_for(c_rp, cmd(RelayCmd::RendezvousEstablished), T).await.unwrap();

    let c_ci = cli_net.open_circuit(&[ids[4], ids[5], intro.intro_relay]).await.unwrap();
    cli_net.send_cmd(c_ci, 2, RelayCmd::Introduce1, 0, &intro.payload).await.unwrap();
    let ack = cli_net.wait_for(c_ci, cmd(RelayCmd::IntroduceAck), T).await.unwrap();
    assert!(matches!(ack, ClientEvent::Command { payload, .. } if payload == vec![0u8]));
    let introduce2 = match svc_net.wait_for(c_intro, cmd(RelayCmd::Introduce2), T).await.unwrap() {
        ClientEvent::Command { payload, .. } => payload,
        other => panic!("unexpected event: {:?}", other),
    };

    let accepted = svc.accept_introduction(&introduce2).unwrap();
    assert_eq!(accepted.request.rp_id, rp);
    let c_srp = svc_net.open_circuit(&[ids[6], ids[7], rp]).await.unwrap();
    let p = rendezvous1_payload(&accepted.request.cookie, &accepted.reply);
    svc_net.send_cmd(c_srp, 2, RelayCmd::Rendezvous1, 0, &p).await.unwrap();
    let r2 = cli_net.wait_for(c_rp, cmd(RelayCmd::Rendezvous2), T).await.unwrap();
    let reply = match r2 {
        ClientEvent::Command { payload, .. } => payload,
        other => panic!("unexpected event: {:?}", other),
    };
    assert_eq!(reply, accepted.reply.to_vec());
    svc_net.add_hop(c_srp, accepted.keys.bwd, accepted.keys.fwd).unwrap();
    let ckeys = intro.finish(&reply).unwrap();
    cli_net.add_hop(c_rp, ckeys.fwd, ckeys.bwd).unwrap();

    // --- end-to-end data both ways, through 6 real relays
    for i in 0..20u32 {
        let m = format!("ida {i}").into_bytes();
        cli_net.send_data(c_rp, &m).await.unwrap();
        let ev = svc_net.wait_for(c_srp, |e| matches!(e, ClientEvent::Data { .. }), T).await.unwrap();
        assert_eq!(ev, ClientEvent::Data { hop: 3, stream_id: 1, data: m });
        let r = format!("back {i}").into_bytes();
        svc_net.send_data(c_srp, &r).await.unwrap();
        let ev = cli_net.wait_for(c_rp, |e| matches!(e, ClientEvent::Data { .. }), T).await.unwrap();
        assert_eq!(ev, ClientEvent::Data { hop: 3, stream_id: 1, data: r });
    }

    // no relay treated anything as exit or saw protocol errors
    for r in relays.iter_mut() {
        assert!(r.exits.try_recv().is_err());
        assert!(r.errors().is_empty(), "errors of a relay: {:?}", r.errors());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_identity_is_stable_and_onion_keys_rotate() {
    let dir = Directory::shared([9u8; 32]);
    let listen = || -> mr_net::Multiaddr { "/ip4/127.0.0.1/tcp/0".parse().unwrap() };
    let a = spawn_relay_with([77u8; 32], listen(), Arc::clone(&dir), 0).await.unwrap();
    let b = spawn_relay_with([77u8; 32], listen(), Arc::clone(&dir), 0).await.unwrap();
    // same origin, same identity and same keys; only the port changes
    assert_eq!(a.entry.relay_id, b.entry.relay_id);
    assert!(a.entry.onion == b.entry.onion);
    assert_ne!(a.entry.addr, b.entry.addr);
    // another epoch: same identity, different keys
    let c = spawn_relay_with([77u8; 32], listen(), Arc::clone(&dir), 3).await.unwrap();
    assert_eq!(a.entry.relay_id, c.entry.relay_id);
    assert_eq!(c.entry.onion.key_epoch, 3);
    assert!(a.entry.onion.mlkem_ek != c.entry.onion.mlkem_ek);
    // rotation on the fly
    let rotated = a.rotate(1).await.expect("rotated");
    assert_eq!(rotated.relay_id, a.entry.relay_id);
    assert_eq!(rotated.onion.key_epoch, 1);
    assert_eq!(rotated.addr, a.entry.addr);
    assert!(a.rotate(1).await.is_none(), "not repeated");
    assert!(a.rotate(0).await.is_none(), "no going back");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn circuits_survive_rotation_and_only_one_previous_epoch_is_accepted() {
    let (live, mut relays) = network(4).await;
    let ids: Vec<NodeId> = live.read().unwrap().ids();
    // a client with the directory from before the rotations
    let stale: SharedDirectory =
        Arc::new(RwLock::new(Directory::from_text(&live.read().unwrap().to_text()).unwrap()));
    let mut fresh = NetClient::start([210; 32], Arc::clone(&live)).await.unwrap();
    let mut old = NetClient::start([211; 32], Arc::clone(&stale)).await.unwrap();
    old.set_step(Duration::from_secs(3));
    let path = [ids[0], ids[1], ids[2]];

    // circuit opened before rotating
    let c0 = fresh.open_circuit(&path).await.unwrap();

    // the first relay rotates to epoch 1 and is published
    let e1 = relays[0].rotate(1).await.expect("rotated to epoch 1");
    live.write().unwrap().insert_if_newer(e1);

    // the earlier circuit still delivers data
    fresh.send_data(c0, b"circuit from before the rotation").await.unwrap();
    let (_, data) = tokio::time::timeout(T, relays[2].exits.recv()).await.unwrap().unwrap();
    assert_eq!(data, b"circuit from before the rotation".to_vec());

    // a client with the old directory (epoch 0) still builds circuits
    let _c1 = old.open_circuit(&path).await.unwrap();
    // and one with the new directory (epoch 1) too
    let _c2 = fresh.open_circuit(&path).await.unwrap();

    // second rotation: epoch 0 stops existing
    let e2 = relays[0].rotate(2).await.expect("rotated to epoch 2");
    live.write().unwrap().insert_if_newer(e2);
    let err = old.open_circuit(&path).await.err().expect("must fail");
    assert!(matches!(err, ClientError::Timeout), "{err:?}");
    assert!(eventually(|| relays[0].errors().iter().any(|e| e.contains("unknown"))).await);

    // with the updated directory it works again
    let _c3 = fresh.open_circuit(&path).await.unwrap();
}

/// The identity registered on the chain is the one that answers on the network: the same `relay_id`, and
/// the `PeerId` comes from the registered Ed25519 key.
#[tokio::test]
async fn chain_identity_matches_the_network_identity() {
    let (_dir, relays) = network(2).await;
    for (i, h) in relays.iter().enumerate() {
        let id = mr_id::RelayIdentity::from_seed(&[(i + 1) as u8; 32]);
        assert_eq!(h.entry.relay_id, id.relay_id());
        assert_eq!(Some(h.entry.peer), mr_net::peer_id_of(&id.ed25519()));
    }
}

/// Hands out fake vouchers, one byte with the credits, and notes the requests; with 0 credits it spends
/// nothing.
fn fake_wallet() -> (tokio::sync::mpsc::UnboundedSender<mr_node::VoucherRequest>, Arc<RwLock<Vec<NodeId>>>) {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<mr_node::VoucherRequest>();
    let spent = Arc::new(RwLock::new(Vec::new()));
    let log = Arc::clone(&spent);
    tokio::spawn(async move {
        while let Some(r) = rx.recv().await {
            if r.credits > 0 {
                log.write().unwrap().push(r.relay);
            }
            let _ = r.reply.send(Some(vec![r.credits as u8]));
        }
    });
    (tx, spent)
}

async fn charging_network(n: u8) -> (SharedDirectory, Vec<RelayHandle>) {
    let dir = Directory::shared([9u8; 32]);
    let mut relays = Vec::new();
    for i in 0..n {
        let listen = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
        let mut h = mr_node::spawn_charging_relay([i + 1; 32], listen, Arc::clone(&dir), 0).await.unwrap();
        dir.write().unwrap().insert(h.entry.clone());
        let settler = h.settler();
        let mut payments = std::mem::replace(&mut h.payments, tokio::sync::mpsc::unbounded_channel().1);
        tokio::spawn(async move {
            while let Some(p) = payments.recv().await {
                settler.settle(&p, mr_node::CREDIT_CELLS * u64::from(p.voucher[0]));
            }
        });
        relays.push(h);
    }
    (dir, relays)
}

/// Probes tell a fast relay, a slow one and one that is off apart, and a slow neighbour does no harm.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probes_tell_fast_slow_and_dead_relays_apart() {
    use mr_node::probe;
    let (dir, mut relays) = charging_network(6).await;
    let ids = dir.read().unwrap().ids();
    let (wallet, spent) = fake_wallet();
    relays[1].limit(1_000);
    relays.remove(5).stop();
    // partial directories, to choose where each measurement goes
    let only = |keep: &[usize]| {
        let d = Directory::shared([9u8; 32]);
        for i in keep {
            d.write().unwrap().insert(dir.read().unwrap().get(&ids[*i]).unwrap().clone());
        }
        d
    };
    let fast = probe::speed(&only(&[0, 2, 3]), ids[0], None, Some(&wallet)).await.unwrap();
    let slow = probe::speed(&only(&[1, 2, 3]), ids[1], None, Some(&wallet)).await.unwrap();
    assert!((700..=1_100).contains(&slow), "slow: {slow} KiB/s");
    assert!(fast > 3 * slow, "fast: {fast} KiB/s; slow: {slow} KiB/s");
    // three three-hop circuits per measurement
    assert_eq!(spent.read().unwrap().len(), 18);
    // with the slow one among the possible neighbours, the fast one still looks fast
    let mut seen = Vec::new();
    for _ in 0..3 {
        seen.push(probe::speed(&only(&[0, 1, 2, 3, 4]), ids[0], None, Some(&wallet)).await.unwrap());
    }
    assert!(seen.iter().max().unwrap() > &(2 * slow), "{seen:?} KiB/s with a slow neighbour");

    assert_eq!(probe::reach(&dir, ids[0], None).await, Some(true));
    assert_eq!(probe::reach(&dir, ids[5], None).await, Some(false));
    assert_eq!(probe::speed(&dir, ids[5], None, Some(&wallet)).await, None);
    assert_eq!(probe::reach(&only(&[0, 1]), ids[0], None).await, None, "without paths there is no opinion");
}

/// Charging relays: whoever pays carries more than one payment covers, because it renews it; whoever
/// does not pay gets cut off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn charging_relays_serve_payers_and_cut_the_rest() {
    let (dir, mut relays) = charging_network(3).await;
    let ids = dir.read().unwrap().ids();

    let mut payer = NetClient::start([200; 32], Arc::clone(&dir)).await.unwrap();
    let (wallet, spent) = fake_wallet();
    payer.set_payer(wallet);
    let cid = payer.open_circuit(&ids).await.unwrap();
    let total = 2 * mr_node::CREDIT_CELLS;
    // The exit queue is bounded: it is read while sending, as a real reader would.
    let mut exits = std::mem::replace(&mut relays[2].exits, tokio::sync::mpsc::channel(1).1);
    let reader = tokio::spawn(async move {
        for _ in 0..total {
            tokio::time::timeout(T, exits.recv()).await.unwrap().unwrap();
        }
        exits
    });
    for _ in 0..total {
        payer.send_data(cid, b"x").await.unwrap();
        // serves renewals; no data is expected
        let _ = payer.next_event(Duration::ZERO).await;
    }
    relays[2].exits = reader.await.unwrap();
    assert!(payer.is_open(cid));
    let spent = spent.read().unwrap().clone();
    assert!(spent.len() >= 9, "{} payments", spent.len()); // three rounds of three relays
    assert!(ids.iter().all(|id| spent.iter().filter(|s| *s == id).count() == spent.len() / 3));

    let mut free = NetClient::start([201; 32], Arc::clone(&dir)).await.unwrap();
    let cid = free.open_circuit(&ids).await.unwrap();
    for _ in 0..mr_node::FREE_CELLS + 5 {
        let _ = free.send_data(cid, b"x").await;
    }
    let end = free.wait_for(cid, |_| false, Duration::from_secs(5)).await;
    assert!(matches!(end, Err(ClientError::Cell(mr_cell::CellError::Destroyed))), "{end:?}");
}

/// The client learns at once that a relay went off: with the circuit open and when opening another.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_dies_is_noticed_quickly_and_avoided() {
    let (dir, mut relays) = network(4).await;
    let ids = dir.read().unwrap().ids();
    let mut client = NetClient::start([200; 32], Arc::clone(&dir)).await.unwrap();
    let cid = client.open_circuit(&[ids[0], ids[1], ids[2]]).await.unwrap();
    relays.remove(1).stop();

    let start = std::time::Instant::now();
    let end = client.wait_for(cid, |_| false, T).await;
    assert!(matches!(end, Err(ClientError::Cell(mr_cell::CellError::Destroyed))), "{end:?}");
    assert!(client.open_circuit(&[ids[0], ids[1], ids[2]]).await.is_err());
    assert!(client.open_circuit(&[ids[1], ids[0], ids[2]]).await.is_err());
    assert!(start.elapsed() < Duration::from_secs(5), "{:?}", start.elapsed());
    assert!(dir.read().unwrap().is_down(&ids[1]) && !dir.read().unwrap().is_down(&ids[2]));
    client.open_circuit(&[ids[0], ids[3], ids[2]]).await.unwrap();
}
