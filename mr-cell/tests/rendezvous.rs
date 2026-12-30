//! Introduction and rendezvous end to end (6 hops + end-to-end layer), in a single process. Relays:
//! 0,1,2 = the service's route to the introduction point (2); 3,4,5 = the client's route to the
//! rendezvous point (5); 6,7 + 2 = the client's route to the introduction point; 8,9 + 5 = the service's
//! route to the rendezvous point.

mod common;

use common::Net;
use mr_cell::{
    build_introduce1, open_introduce2, rendezvous1_payload, CellError, ClientEvent, RelayCmd,
    INTRODUCE1_LEN, INTRODUCE2_LEN, MAX_RELAY_PAYLOAD, RENDEZVOUS1_LEN,
};
use mr_crypto::{client_finish, random_bytes, relay_respond, ClientHandshake, CryptoError, RelayOnionPublic, RelayOnionSecret};

const IP: usize = 2;
const RP: usize = 5;

struct Scenario {
    svc: RelayOnionSecret,
    svc_pub: RelayOnionPublic,
    token: [u8; 32],
    cookie: [u8; 32],
}

fn cmd(hop: usize, cmd: RelayCmd, payload: &[u8]) -> ClientEvent {
    ClientEvent::Command { hop, cmd, stream_id: 0, payload: payload.to_vec() }
}

/// The service registers its token at the introduction point and the client its cookie at the RP.
fn establish(net: &mut Net) -> Scenario {
    let svc = RelayOnionSecret::generate(random_bytes::<32>());
    let svc_pub = svc.public();
    let token = random_bytes::<32>();
    let cookie = random_bytes::<32>();

    net.build(201, &[0, 1, IP]);
    let ev = net.client_send(201, |c| c.send_cmd(2, RelayCmd::EstablishIntro, 0, &token)).unwrap();
    assert_eq!(ev, vec![(201, cmd(2, RelayCmd::IntroEstablished, &[]))]);

    net.build(101, &[3, 4, RP]);
    let ev = net.client_send(101, |c| c.send_cmd(2, RelayCmd::EstablishRendezvous, 0, &cookie)).unwrap();
    assert_eq!(ev, vec![(101, cmd(2, RelayCmd::RendezvousEstablished, &[]))]);

    Scenario { svc, svc_pub, token, cookie }
}

/// The client introduces itself; returns the pending handshake and the payload the service receives.
fn introduce(net: &mut Net, sc: &Scenario) -> (ClientHandshake, Vec<u8>) {
    net.build(102, &[6, 7, IP]);
    let rp_id = net.id(RP);
    let (payload, hs) = build_introduce1(&sc.token, &sc.svc_pub, &rp_id, &sc.cookie).unwrap();
    assert_eq!(payload.len(), INTRODUCE1_LEN);
    assert!(payload.len() <= MAX_RELAY_PAYLOAD);
    let ev = net.client_send(102, |c| c.send_cmd(2, RelayCmd::Introduce1, 0, &payload)).unwrap();
    assert_eq!(ev.len(), 2);
    let ack = ev.iter().find(|(c, _)| *c == 102).expect("ack to the client");
    assert_eq!(ack.1, cmd(2, RelayCmd::IntroduceAck, &[0]));
    let to_service = ev.iter().find(|(c, _)| *c == 201).expect("introduction to the service");
    match &to_service.1 {
        ClientEvent::Command { hop: 2, cmd: RelayCmd::Introduce2, payload, .. } => {
            assert_eq!(payload.len(), INTRODUCE2_LEN);
            (hs, payload.clone())
        }
        other => panic!("unexpected event: {:?}", other),
    }
}

/// The service opens the introduction, connects to the RP and shows up. Returns both sides' keys.
fn rendezvous(net: &mut Net, sc: &Scenario, hs: ClientHandshake, introduce2: &[u8]) {
    let req = open_introduce2(&sc.svc, introduce2).unwrap();
    assert_eq!(req.rp_id, net.id(RP));
    assert_eq!(req.cookie, sc.cookie);
    let (keys, reply) = relay_respond(&sc.svc, &req.init).unwrap();

    net.build(202, &[8, 9, RP]);
    let p = rendezvous1_payload(&req.cookie, &reply);
    assert_eq!(p.len(), RENDEZVOUS1_LEN);
    let ev = net.client_send(202, |c| c.send_cmd(2, RelayCmd::Rendezvous1, 0, &p)).unwrap();
    assert_eq!(ev, vec![(101, cmd(2, RelayCmd::Rendezvous2, &reply))]);

    // End-to-end layer: the service with the roles reversed, the client with its own.
    net.clients.get_mut(&202).unwrap().add_hop(keys.bwd, keys.fwd);
    let client_keys = client_finish(hs, &reply).unwrap();
    net.clients.get_mut(&101).unwrap().add_hop(client_keys.fwd, client_keys.bwd);
}

fn connected() -> (Net, Scenario) {
    let mut net = Net::new(10);
    let sc = establish(&mut net);
    let (hs, i2) = introduce(&mut net, &sc);
    rendezvous(&mut net, &sc, hs, &i2);
    (net, sc)
}

#[test]
fn full_rendezvous_and_end_to_end_data() {
    let (mut net, _sc) = connected();
    assert_eq!(net.clients[&101].len(), 4);
    assert_eq!(net.clients[&202].len(), 4);

    let secret = b"SECRET-E2E-SECRET-E2E-XX".to_vec();
    let ev = net.client_send(101, |c| c.send_data(&secret)).unwrap();
    assert_eq!(ev, vec![(202, ClientEvent::Data { hop: 3, stream_id: 1, data: secret.clone() })]);

    for i in 0..200u32 {
        let m = format!("ida {i}").into_bytes();
        let ev = net.client_send(101, |c| c.send_data(&m)).unwrap();
        assert_eq!(ev, vec![(202, ClientEvent::Data { hop: 3, stream_id: 1, data: m })]);
        let r = format!("back {i}").into_bytes();
        let ev = net.client_send(202, |c| c.send_data(&r)).unwrap();
        assert_eq!(ev, vec![(101, ClientEvent::Data { hop: 3, stream_id: 1, data: r })]);
    }
    // The clear text never travels over the wire: neither the RP nor any relay sees it.
    assert!(!net.wire_contains(&secret));
}

#[test]
fn unknown_token_is_nacked_and_never_reaches_the_service() {
    let mut net = Net::new(10);
    let sc = establish(&mut net);
    net.build(102, &[6, 7, IP]);
    let (payload, _hs) =
        build_introduce1(&random_bytes::<32>(), &sc.svc_pub, &net.id(RP), &sc.cookie).unwrap();
    let ev = net.client_send(102, |c| c.send_cmd(2, RelayCmd::Introduce1, 0, &payload)).unwrap();
    assert_eq!(ev, vec![(102, cmd(2, RelayCmd::IntroduceAck, &[1]))]);
}

#[test]
fn a_token_cannot_be_registered_twice() {
    let mut net = Net::new(10);
    let sc = establish(&mut net);
    net.build(103, &[6, 7, IP]);
    let r = net.client_send(103, |c| c.send_cmd(2, RelayCmd::EstablishIntro, 0, &sc.token));
    assert_eq!(r.err(), Some(CellError::Protocol("token already registered")));
}

#[test]
fn a_cookie_works_only_once_and_must_be_known() {
    let (mut net, sc) = connected();
    let reply = [7u8; 64];
    let p = rendezvous1_payload(&sc.cookie, &reply);
    let r = net.client_send(202, |c| c.send_cmd(2, RelayCmd::Rendezvous1, 0, &p));
    assert_eq!(r.err(), Some(CellError::Protocol("unknown cookie")));
    let p = rendezvous1_payload(&random_bytes::<32>(), &reply);
    let r = net.client_send(202, |c| c.send_cmd(2, RelayCmd::Rendezvous1, 0, &p));
    assert_eq!(r.err(), Some(CellError::Protocol("unknown cookie")));
}

#[test]
fn introduction_payload_is_confidential_and_authenticated() {
    let mut net = Net::new(10);
    let sc = establish(&mut net);
    let rp_id = net.id(RP);
    let (payload, _hs) = build_introduce1(&sc.token, &sc.svc_pub, &rp_id, &sc.cookie).unwrap();
    let introduce2 = &payload[32..];
    // the rendezvous point and the cookie do not appear in the clear
    assert!(!introduce2.windows(32).any(|w| w == &rp_id[..]));
    assert!(!introduce2.windows(32).any(|w| w == &sc.cookie[..]));
    // the rightful service opens it
    assert!(open_introduce2(&sc.svc, introduce2).is_ok());
    // another service does not
    let other = RelayOnionSecret::generate(random_bytes::<32>());
    assert!(open_introduce2(&other, introduce2).is_err());
    // any flipped bit in the ciphertext or the tag is detected
    for pos in [1124usize, 1150, 1187, 1188, 1203] {
        let mut bad = introduce2.to_vec();
        bad[pos] ^= 1;
        assert_eq!(
            open_introduce2(&sc.svc, &bad).err(),
            Some(CellError::Crypto(CryptoError::AuthFailed)),
            "pos {pos}"
        );
    }
    assert_eq!(open_introduce2(&sc.svc, &introduce2[..100]).err(), Some(CellError::BadLength));
}

#[test]
fn tampering_and_replay_on_the_end_to_end_leg_are_rejected() {
    let (mut net, _sc) = connected();
    let mut cell = net.clients.get_mut(&101).unwrap().send_data(b"x").unwrap();
    cell.body[200] ^= 1;
    // The first relay sees the touched cell and closes the circuit.
    assert_eq!(net.send_cell(101, cell).err(), Some(CellError::Destroyed));

    let (mut net, _sc) = connected();
    let cell = net.clients.get_mut(&101).unwrap().send_data(b"once").unwrap();
    net.send_cell(101, cell.clone()).unwrap();
    assert_eq!(net.send_cell(101, cell).err(), Some(CellError::Destroyed));
}

#[test]
fn destroying_the_intro_circuit_frees_the_token() {
    let mut net = Net::new(10);
    let sc = establish(&mut net);
    let destroy = net.clients[&201].destroy();
    net.send_cell(201, destroy).unwrap();
    // the token can be registered again from a new circuit
    net.build(301, &[0, 1, IP]);
    let ev = net.client_send(301, |c| c.send_cmd(2, RelayCmd::EstablishIntro, 0, &sc.token)).unwrap();
    assert_eq!(ev, vec![(301, cmd(2, RelayCmd::IntroEstablished, &[]))]);
}
