//! Whole flow of a hidden service, in a single process and without a real network:
//! identity -> introduction -> descriptor -> publication through circuits -> lookup with only the
//! address -> introduction -> rendezvous -> end-to-end data.

use mr_addr::Address;
use mr_cell::{
    rendezvous1_payload, ClientEvent, RelayCmd, DIR_BLOB_LEN, DIR_MAX_PER_POSITION,
    DIR_PUT_CHUNK_LEN,
};
use mr_desc::{ServiceKeys, BLOB_LEN};
use mr_hs::sim::Net;
use mr_hs::{fetch_plan, pick_descriptor, prepare_introduction, Service};

fn seed(epoch: u64) -> [u8; 32] {
    *blake3::hash(&epoch.to_be_bytes()).as_bytes()
}

/// Two middle relays different from the destination, for a 3-hop circuit.
fn via(target: usize, n: usize, salt: usize) -> [usize; 2] {
    [(target + 1 + salt) % n, (target + 2 + salt) % n]
}

fn cmd(hop: usize, cmd: RelayCmd, payload: &[u8]) -> ClientEvent {
    ClientEvent::Command { hop, cmd, stream_id: 0, payload: payload.to_vec() }
}

fn new_service(seed_byte: u8) -> Service {
    Service::new(ServiceKeys::from_seed(&[seed_byte; 32]).unwrap())
}

/// Registers `ip` as an introduction point of the service, with circuit `[a, b, ip]`.
fn register_intro(net: &mut Net, svc: &mut Service, ip: usize, a: usize, b: usize) -> u32 {
    let token = svc.add_intro_point(net.id(ip)).unwrap();
    let cid = net.open_circuit(&[a, b, ip]);
    let ev = net.client_send(cid, |c| c.send_cmd(2, RelayCmd::EstablishIntro, 0, &token)).unwrap();
    assert_eq!(ev, vec![(cid, cmd(2, RelayCmd::IntroEstablished, &[]))]);
    cid
}

/// Publishes the whole plan and checks that every relay accepts it.
fn publish_all(net: &mut Net, svc: &Service, desc: &mr_desc::SignedDescriptor, replicas: usize) -> usize {
    let n = net.ids.len();
    let relays = net.ids.clone();
    let plan = svc.publication_plan(desc, &relays, seed, replicas).unwrap();
    for p in &plan {
        let t = net.index_of(&p.relay);
        let status = net.dir_put(&via(t, n, 0), t, &p.position, &p.blob).unwrap();
        assert_eq!(status, 0, "the relay refused the publication");
    }
    plan.len()
}

/// Looks for the descriptor with only the address, querying the responsible relays.
fn lookup(net: &mut Net, address: &Address, epoch: u64, replicas: usize) -> Option<mr_desc::SignedDescriptor> {
    let n = net.ids.len();
    let relays = net.ids.clone();
    let plan = fetch_plan(address, epoch, &relays, &seed(epoch), replicas);
    for r in &plan.relays {
        let t = net.index_of(r);
        let blobs = net.dir_get_all(&via(t, n, 3), t, &plan.position).unwrap();
        if let Some(d) = pick_descriptor(&blobs, address, epoch) {
            return Some(d);
        }
    }
    None
}

#[test]
fn constants_agree_across_crates() {
    assert_eq!(DIR_BLOB_LEN, BLOB_LEN);
    assert_eq!(DIR_BLOB_LEN.div_ceil(DIR_PUT_CHUNK_LEN), 5);
}

#[test]
fn hidden_service_end_to_end() {
    let mut net = Net::new(30);

    // --- the service: identity, introduction points and descriptor
    let mut svc = new_service(42);
    let address_text = format!("{}.muri32", svc.address());
    let svc_intro_a = register_intro(&mut net, &mut svc, 20, 10, 11);
    let _svc_intro_b = register_intro(&mut net, &mut svc, 21, 12, 13);
    let desc = svc.build_descriptor(10, 11).unwrap();
    let published = publish_all(&mut net, &svc, &desc, 6);
    assert_eq!(published, 12); // 2 epochs x 6 replicas

    // --- the client: only knows the address (text)
    let address: Address = address_text.parse().unwrap();
    let epoch = 10;
    let found = lookup(&mut net, &address, epoch, 6).expect("descriptor found");
    assert!(found == desc);
    assert_eq!(found.body.intro_points.len(), 2);

    // --- introduction and rendezvous with the data of the descriptor found
    let rp = 25;
    let intro = prepare_introduction(&found, 0, &net.id(rp)).unwrap();
    assert_eq!(intro.intro_relay, net.id(20));
    let cookie = intro.cookie;

    let c_rp = net.open_circuit(&[3, 4, rp]);
    let ev = net.client_send(c_rp, |c| c.send_cmd(2, RelayCmd::EstablishRendezvous, 0, &cookie)).unwrap();
    assert_eq!(ev, vec![(c_rp, cmd(2, RelayCmd::RendezvousEstablished, &[]))]);

    let c_intro = net.open_circuit(&[5, 6, net.index_of(&intro.intro_relay)]);
    let ev = net.client_send(c_intro, |c| c.send_cmd(2, RelayCmd::Introduce1, 0, &intro.payload)).unwrap();
    let ack = ev.iter().find(|(c, _)| *c == c_intro).expect("ack");
    assert_eq!(ack.1, cmd(2, RelayCmd::IntroduceAck, &[0]));
    let introduce2 = match &ev.iter().find(|(c, _)| *c == svc_intro_a).expect("introduction").1 {
        ClientEvent::Command { cmd: RelayCmd::Introduce2, payload, .. } => payload.clone(),
        other => panic!("unexpected event: {:?}", other),
    };

    // --- the service accepts, connects to the rendezvous point and presents itself
    let accepted = svc.accept_introduction(&introduce2).unwrap();
    assert_eq!(accepted.request.rp_id, net.id(rp));
    assert_eq!(accepted.request.cookie, cookie);
    let c_svc_rp = net.open_circuit(&[8, 9, rp]);
    let p = rendezvous1_payload(&accepted.request.cookie, &accepted.reply);
    let ev = net.client_send(c_svc_rp, |c| c.send_cmd(2, RelayCmd::Rendezvous1, 0, &p)).unwrap();
    assert_eq!(ev, vec![(c_rp, cmd(2, RelayCmd::Rendezvous2, &accepted.reply))]);

    net.clients.get_mut(&c_svc_rp).unwrap().add_hop(accepted.keys.bwd, accepted.keys.fwd);
    let ckeys = intro.finish(&accepted.reply).unwrap();
    net.clients.get_mut(&c_rp).unwrap().add_hop(ckeys.fwd, ckeys.bwd);

    // --- end-to-end data
    let secret = b"HELLO-HIDDEN-SERVICE-SECRET".to_vec();
    let ev = net.client_send(c_rp, |c| c.send_data(&secret)).unwrap();
    assert_eq!(ev, vec![(c_svc_rp, ClientEvent::Data { hop: 3, stream_id: 1, data: secret.clone() })]);
    for i in 0..50u32 {
        let r = format!("answer {i}").into_bytes();
        let ev = net.client_send(c_svc_rp, |c| c.send_data(&r)).unwrap();
        assert_eq!(ev, vec![(c_rp, ClientEvent::Data { hop: 3, stream_id: 1, data: r })]);
    }

    // --- privacy seen on the wire
    assert!(!net.wire_contains(&secret), "the content never travels in the clear");
    assert!(!net.wire_contains(svc.address().hash()), "no relay sees the address hash");
    assert!(!net.wire_contains(svc.address().as_bytes()), "nor the full address");
}

#[test]
fn unpublished_service_cannot_be_found() {
    let mut net = Net::new(12);
    let svc = new_service(1);
    assert!(lookup(&mut net, svc.address(), 10, 3).is_none());
}

#[test]
fn descriptor_is_not_found_outside_its_validity() {
    let mut net = Net::new(12);
    let mut svc = new_service(2);
    register_intro(&mut net, &mut svc, 8, 1, 2);
    let desc = svc.build_descriptor(10, 11).unwrap();
    publish_all(&mut net, &svc, &desc, 3);
    assert!(lookup(&mut net, svc.address(), 11, 3).is_some());
    assert!(lookup(&mut net, svc.address(), 9, 3).is_none());
    assert!(lookup(&mut net, svc.address(), 12, 3).is_none());
}

#[test]
fn newest_revision_wins_after_rotating_intro_points() {
    let mut net = Net::new(12);
    let mut svc = new_service(3);
    register_intro(&mut net, &mut svc, 8, 1, 2);
    let d1 = svc.build_descriptor(10, 10).unwrap();
    publish_all(&mut net, &svc, &d1, 3);

    register_intro(&mut net, &mut svc, 9, 3, 4);
    let d2 = svc.build_descriptor(10, 10).unwrap();
    publish_all(&mut net, &svc, &d2, 3);

    let found = lookup(&mut net, svc.address(), 10, 3).unwrap();
    assert_eq!(found.body.revision, 2);
    assert_eq!(found.body.intro_points.len(), 2);
}

#[test]
fn garbage_next_to_the_real_descriptor_is_ignored() {
    let mut net = Net::new(12);
    let mut svc = new_service(4);
    register_intro(&mut net, &mut svc, 8, 1, 2);
    let desc = svc.build_descriptor(10, 10).unwrap();
    let relays = net.ids.clone();
    let plan = svc.publication_plan(&desc, &relays, seed, 3).unwrap();
    // an attacker publishes junk of valid length at the same positions, before the real one
    for p in &plan {
        let t = net.index_of(&p.relay);
        let junk = vec![0xEEu8; BLOB_LEN];
        assert_eq!(net.dir_put(&via(t, 12, 0), t, &p.position, &junk).unwrap(), 0);
    }
    publish_all(&mut net, &svc, &desc, 3);
    let found = lookup(&mut net, svc.address(), 10, 3).expect("the real one is still reachable");
    assert!(found == desc);
}

#[test]
fn relays_enforce_blob_length_and_per_position_cap() {
    let mut net = Net::new(6);
    let pos = [9u8; 32];
    // wrong length: refused
    assert_eq!(net.dir_put(&[1, 2], 0, &pos, &vec![1u8; 100]).unwrap(), 1);
    assert_eq!(net.dir_put(&[1, 2], 0, &pos, &vec![1u8; BLOB_LEN + 1]).unwrap(), 1);
    // six different blobs: the 4 most recent are kept
    let blobs: Vec<Vec<u8>> = (0..6u8).map(|i| vec![i + 1; BLOB_LEN]).collect();
    for b in &blobs {
        assert_eq!(net.dir_put(&[1, 2], 0, &pos, b).unwrap(), 0);
    }
    let got = net.dir_get_all(&[1, 2], 0, &pos).unwrap();
    assert_eq!(got.len(), DIR_MAX_PER_POSITION);
    assert_eq!(got, blobs[2..].to_vec());
    // publishing the same blob again changes nothing
    assert_eq!(net.dir_put(&[1, 2], 0, &pos, &blobs[5]).unwrap(), 0);
    assert_eq!(net.dir_get_all(&[1, 2], 0, &pos).unwrap(), blobs[2..].to_vec());
    // position without descriptors
    assert!(net.dir_get_all(&[1, 2], 0, &[7u8; 32]).unwrap().is_empty());
}

/// KNOWN LIMITATION (open spam decision, section 4.5): without a publication cost, whoever knows an
/// address can fill its position and push out the real descriptor. This test documents the problem;
/// when publication credits exist it must be inverted.
#[test]
fn known_limitation_flooding_a_position_evicts_the_real_descriptor() {
    let mut net = Net::new(8);
    let mut svc = new_service(5);
    register_intro(&mut net, &mut svc, 6, 1, 2);
    let desc = svc.build_descriptor(10, 10).unwrap();
    let relays = net.ids.clone();
    let plan = svc.publication_plan(&desc, &relays, seed, 1).unwrap();
    let p = &plan[0];
    let t = net.index_of(&p.relay);
    assert_eq!(net.dir_put(&via(t, 8, 0), t, &p.position, &p.blob).unwrap(), 0);
    for i in 0..DIR_MAX_PER_POSITION as u8 {
        let junk = vec![0xA0 + i; BLOB_LEN];
        assert_eq!(net.dir_put(&via(t, 8, 0), t, &p.position, &junk).unwrap(), 0);
    }
    let blobs = net.dir_get_all(&via(t, 8, 3), t, &p.position).unwrap();
    assert!(pick_descriptor(&blobs, svc.address(), 10).is_none());
}
