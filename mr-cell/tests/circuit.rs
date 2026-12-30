//! Telescoping circuits end to end in a single process, without a network.

mod common;

use common::Net;
use mr_cell::{
    Cell, CellCmd, CellError, ClientEvent, Out, BODY_LEN, CELL_LEN, INTRODUCE1_LEN, MAX_RELAY_PAYLOAD,
    RELAY_HDR_LEN,
};
use mr_crypto::{CryptoError, HS_INIT_LEN};

#[test]
fn constants_fit() {
    assert_eq!(CELL_LEN, 1344);
    assert!(32 + HS_INIT_LEN + RELAY_HDR_LEN <= BODY_LEN, "the handshake must fit in a cell");
    assert!(INTRODUCE1_LEN <= MAX_RELAY_PAYLOAD, "an introduction must fit in a cell");
    assert_eq!(MAX_RELAY_PAYLOAD, BODY_LEN - RELAY_HDR_LEN);
}

#[test]
fn builds_three_hop_circuit_and_carries_data_both_ways() {
    let mut net = Net::new(3);
    net.build(7, &[0, 1, 2]);
    assert_eq!(net.clients[&7].len(), 3);

    net.client_send(7, |c| c.send_data(b"hello from the client")).unwrap();
    assert_eq!(net.exited, vec![(net.id(2), b"hello from the client".to_vec())]);

    // The last relay answers; at relay 2 the circuit is (relay 1, id 1).
    let out = net.nodes.get_mut(&net.ids[2]).unwrap().reply_data(net.ids[1], 1, b"answer").unwrap();
    let ev = net.deliver_out(net.id(2), out).unwrap();
    assert_eq!(
        ev,
        vec![(7, ClientEvent::Data { hop: 2, stream_id: 1, data: b"answer".to_vec() })]
    );
}

#[test]
fn counters_stay_in_sync_over_many_cells() {
    let mut net = Net::new(3);
    net.build(7, &[0, 1, 2]);
    for i in 0..200u32 {
        let msg = format!("ida {i}").into_bytes();
        net.client_send(7, |c| c.send_data(&msg)).unwrap();
        let rsp = format!("back {i}").into_bytes();
        let out = net.nodes.get_mut(&net.ids[2]).unwrap().reply_data(net.ids[1], 1, &rsp).unwrap();
        let ev = net.deliver_out(net.id(2), out).unwrap();
        assert_eq!(ev, vec![(7, ClientEvent::Data { hop: 2, stream_id: 1, data: rsp })]);
    }
    assert_eq!(net.exited.len(), 200);
}

#[test]
fn full_size_payload_works() {
    let mut net = Net::new(3);
    net.build(7, &[0, 1, 2]);
    let big = vec![0xABu8; MAX_RELAY_PAYLOAD];
    net.client_send(7, |c| c.send_data(&big)).unwrap();
    assert_eq!(net.exited[0].1, big);
    let too_big = vec![0u8; MAX_RELAY_PAYLOAD + 1];
    assert_eq!(
        net.clients.get_mut(&7).unwrap().send_data(&too_big).err(),
        Some(CellError::PayloadTooLarge)
    );
}

#[test]
fn nobody_sees_plaintext_on_the_wire() {
    let mut net = Net::new(3);
    net.build(7, &[0, 1, 2]);
    let secret = b"SECRET-PAYLOAD-SECRET-PAYLOAD".to_vec();
    net.client_send(7, |c| c.send_data(&secret)).unwrap();
    assert_eq!(net.exited[0].1, secret);
    assert!(!net.wire_contains(&secret));
}

#[test]
fn a_tampered_cell_closes_the_circuit_at_the_next_hop() {
    // One bit changed in the content or in a slot: the first relay sees it and closes the circuit.
    for pos in [0, 20, 63, 64, 100, BODY_LEN - 1] {
        let mut net = Net::new(3);
        net.build(7, &[0, 1, 2]);
        let mut cell = net.clients.get_mut(&7).unwrap().send_data(b"tampered").unwrap();
        cell.body[pos] ^= 1;
        assert_eq!(net.send_cell(7, cell).err(), Some(CellError::Destroyed), "position {pos}");
        assert!(net.exited.is_empty());
        assert_eq!(net.nodes[&net.ids[0]].circuit_count(), 0);
    }
}

#[test]
fn a_relay_that_marks_a_cell_is_caught_by_the_next_one() {
    // The first relay (an accomplice) marks a cell it already processed; the middle one (honest) refuses it
    // and closes the circuit towards both sides. Nothing reaches the last one.
    let mut net = Net::new(3);
    net.build(7, &[0, 1, 2]);
    let link = net.first_link(7);
    let cell = net.clients.get_mut(&7).unwrap().send_data(b"to be marked").unwrap();
    let outs = net.nodes.get_mut(&net.ids[0]).unwrap().handle_from_prev(link, cell).unwrap();
    let [Out::ToNext { node, mut cell }] = <[Out; 1]>::try_from(outs).unwrap() else { panic!() };
    assert_eq!(node, net.id(1));
    cell.body[500] ^= 0x40;
    let outs = net.nodes.get_mut(&net.ids[1]).unwrap().handle_from_prev(net.ids[0], cell).unwrap();
    assert!(outs.iter().all(|o| matches!(o, Out::ToPrev { cell, .. } | Out::ToNext { cell, .. } if cell.cmd == CellCmd::Destroy)));
    assert!(outs.iter().any(|o| matches!(o, Out::ToNext { .. })), "it also tells the next hop");
    assert_eq!(net.nodes[&net.ids[1]].circuit_count(), 0);
    assert!(net.exited.is_empty());
}

#[test]
fn replayed_cell_is_rejected() {
    let mut net = Net::new(3);
    net.build(7, &[0, 1, 2]);
    let cell = net.clients.get_mut(&7).unwrap().send_data(b"just once").unwrap();
    net.send_cell(7, cell.clone()).unwrap();
    assert_eq!(net.exited.len(), 1);
    assert_eq!(net.send_cell(7, cell).err(), Some(CellError::Destroyed));
    assert_eq!(net.exited.len(), 1);
}

#[test]
fn a_tampered_reply_is_caught_by_the_client() {
    let mut net = Net::new(3);
    net.build(7, &[0, 1, 2]);
    let out = net.nodes.get_mut(&net.ids[2]).unwrap().reply_data(net.ids[1], 1, b"answer").unwrap();
    let Out::ToPrev { prev, mut cell } = out else { panic!() };
    cell.body[300] ^= 1;
    // The middle relay does not notice (it puts its layer on top); the client does, when removing the last one's.
    let outs = net.nodes.get_mut(&net.ids[1]).unwrap().handle_from_next(net.ids[2], cell).unwrap();
    assert_eq!(prev, net.id(1));
    let [Out::ToPrev { cell, .. }] = <[Out; 1]>::try_from(outs).unwrap() else { panic!() };
    let outs = net.nodes.get_mut(&net.ids[0]).unwrap().handle_from_next(net.ids[1], cell).unwrap();
    let [Out::ToPrev { cell, .. }] = <[Out; 1]>::try_from(outs).unwrap() else { panic!() };
    assert_eq!(net.clients.get_mut(&7).unwrap().recv(cell).err(), Some(CellError::Tampered));
}

/// Two circuits reaching the same relay over different links with the same `circ_id` must not clash
/// (circuits are indexed by link and `circ_id`).
#[test]
fn same_circ_id_from_different_links_does_not_collide() {
    let mut net = Net::new(5);
    net.build(1, &[0, 1, 4]);
    net.build(2, &[2, 3, 4]);
    net.client_send(1, |c| c.send_data(b"through circuit one")).unwrap();
    net.client_send(2, |c| c.send_data(b"through circuit two")).unwrap();
    assert_eq!(net.exited.len(), 2);
    assert_eq!(net.exited[0], (net.id(4), b"through circuit one".to_vec()));
    assert_eq!(net.exited[1], (net.id(4), b"through circuit two".to_vec()));
    assert_eq!(net.nodes[&net.ids[4]].circuit_count(), 2);
}

#[test]
fn rotation_keeps_old_circuits_and_accepts_only_one_previous_epoch() {
    let mut net = Net::new(3);
    net.build(7, &[0, 1, 2]);
    let id0 = net.id(0);
    let old0 = net.public(0); // key of epoch 0
    assert!(net.nodes.get_mut(&id0).unwrap().rotate(1));

    // the circuit already built keeps working
    net.client_send(7, |c| c.send_data(b"before rotating")).unwrap();
    assert_eq!(net.exited.len(), 1);

    // a client with the previous key (epoch 0) can still build circuits
    net.add_client(8, 0);
    let cell = net.clients.get_mut(&8).unwrap().begin(&old0).unwrap();
    assert_eq!(net.send_cell(8, cell).unwrap(), vec![(8, ClientEvent::HopAdded(1))]);

    // after a second rotation epoch 0 no longer exists
    assert!(net.nodes.get_mut(&id0).unwrap().rotate(2));
    net.add_client(9, 0);
    let cell = net.clients.get_mut(&9).unwrap().begin(&old0).unwrap();
    assert_eq!(
        net.send_cell(9, cell).err(),
        Some(CellError::Crypto(CryptoError::UnknownKeyEpoch))
    );

    // with the current key it works
    let current = net.nodes[&id0].public();
    assert_eq!(current.key_epoch, 2);
    net.add_client(10, 0);
    let cell = net.clients.get_mut(&10).unwrap().begin(&current).unwrap();
    assert_eq!(net.send_cell(10, cell).unwrap(), vec![(10, ClientEvent::HopAdded(1))]);

    // it cannot rotate backwards or repeat
    assert!(!net.nodes.get_mut(&id0).unwrap().rotate(2));
    assert!(!net.nodes.get_mut(&id0).unwrap().rotate(1));
}

#[test]
fn a_seeded_relay_keeps_its_identity_and_epoch_keys() {
    use mr_cell::RelayNode;
    let a = RelayNode::from_seed([5u8; 32], 0);
    let b = RelayNode::from_seed([5u8; 32], 0);
    assert_eq!(a.id(), b.id());
    assert!(a.public() == b.public());
    let c = RelayNode::from_seed([5u8; 32], 4);
    assert_eq!(a.id(), c.id());
    assert_eq!(c.key_epoch(), 4);
    assert!(a.public() != c.public());
    assert!(RelayNode::from_seed([6u8; 32], 0).id() != a.id());
}

#[test]
fn destroy_propagates_hop_by_hop_and_frees_state() {
    let mut net = Net::new(3);
    net.build(7, &[0, 1, 2]);
    let destroy = net.clients[&7].destroy();
    net.send_cell(7, destroy).unwrap();
    for i in 0..3 {
        assert_eq!(net.nodes[&net.ids[i]].circuit_count(), 0, "relay {i}");
    }
}

#[test]
fn cell_bytes_roundtrip_and_strict_parsing() {
    let cell = Cell::new(0xDEAD_BEEF, CellCmd::Relay, b"abc").unwrap();
    let bytes = cell.to_bytes();
    assert_eq!(Cell::from_bytes(&bytes).unwrap(), cell);
    assert_eq!(Cell::from_bytes(&bytes[..CELL_LEN - 1]).err(), Some(CellError::BadLength));
    let mut bad = bytes;
    bad[4] = 99;
    assert_eq!(Cell::from_bytes(&bad).err(), Some(CellError::BadCommand));
    assert_eq!(
        Cell::new(1, CellCmd::Relay, &vec![0u8; BODY_LEN + 1]).err(),
        Some(CellError::PayloadTooLarge)
    );
}

/// A circuit that does not pay is closed whole when the free cells run out; the one that pays goes on.
#[test]
fn unpaid_circuits_are_cut_and_paid_ones_continue() {
    use mr_cell::RelayCmd;
    let mut net = Net::new(3);
    let middle = net.id(1);
    net.nodes.get_mut(&middle).unwrap().charge_circuits(10);
    net.build(1, &[0, 1, 2]); // it costs the middle one 1 cell: the order to extend

    // pays 5 cells to the middle one: spends the voucher's and the answer's, 12 are left
    let ev = net.client_send(1, |c| c.send_cmd(1, RelayCmd::Pay, 0, &[0, 1, 5])).unwrap();
    assert!(matches!(&ev[..], [(1, ClientEvent::Command { hop: 1, cmd: RelayCmd::PayAck, payload, .. })] if payload == &[0]));
    for _ in 0..12 {
        net.client_send(1, |c| c.send_data(b"x")).unwrap();
    }
    assert_eq!(net.exited.len(), 12);

    let cut = net.client_send(1, |c| c.send_data(b"x"));
    assert_eq!(cut.err(), Some(CellError::Destroyed)); // the client learns about it
    assert_eq!(net.exited.len(), 12);
    for id in net.ids.clone() {
        assert_eq!(net.nodes[&id].circuit_count(), 0);
    }
}

#[test]
fn a_rejected_voucher_is_answered_and_adds_nothing() {
    use mr_cell::RelayCmd;
    let mut net = Net::new(1);
    let id = net.id(0);
    net.nodes.get_mut(&id).unwrap().charge_circuits(3);
    net.build(1, &[0]);
    let ev = net.client_send(1, |c| c.send_cmd(0, RelayCmd::Pay, 0, &[0, 1, 0])).unwrap();
    assert!(matches!(&ev[..], [(1, ClientEvent::Command { payload, .. })] if payload == &[1]));
    net.client_send(1, |c| c.send_data(b"x")).unwrap();
    assert!(net.client_send(1, |c| c.send_data(b"x")).is_err());
}

/// A long voucher travels in several cells and arrives whole; pieces out of order are not valid.
#[test]
fn long_vouchers_travel_in_pieces() {
    use mr_cell::{pay_chunks, RelayCmd};
    let mut net = Net::new(1);
    let id = net.id(0);
    net.nodes.get_mut(&id).unwrap().charge_circuits(20);
    net.build(1, &[0]);
    let mut voucher = vec![7u8; 2436];
    voucher[0] = 9; // the harness charges as many cells as the first byte says
    let chunks = pay_chunks(&voucher).unwrap();
    assert_eq!(chunks.len(), 2);
    assert!(net.client_send(1, |c| c.send_cmd(0, RelayCmd::Pay, 0, &chunks[0])).unwrap().is_empty());
    let ev = net.client_send(1, |c| c.send_cmd(0, RelayCmd::Pay, 0, &chunks[1])).unwrap();
    assert!(matches!(&ev[..], [(1, ClientEvent::Command { payload, .. })] if payload == &[0]));
    assert_eq!(net.paid.last(), Some(&voucher));
    assert!(pay_chunks(&[]).is_err());
    assert!(pay_chunks(&vec![0; 6000]).is_err());
}

/// If a relay disappears, its neighbours close the circuits that went through it, and only those.
#[test]
fn losing_a_link_closes_its_circuits_on_both_sides() {
    let mut net = Net::new(4);
    net.build(1, &[0, 1, 2]);
    net.build(2, &[0, 3, 2]);
    let (first, lost, last) = (net.id(0), net.id(1), net.id(2));

    let outs = net.nodes.get_mut(&first).unwrap().link_lost(lost, Some(lost));
    assert_eq!(outs.len(), 1); // tells the client and does not try to talk to the lost one
    let told = net.deliver_out(first, outs.into_iter().next().unwrap());
    assert_eq!(told.err(), Some(CellError::Destroyed));
    assert!(net.nodes.get_mut(&last).unwrap().link_lost(lost, None).is_empty());

    assert_eq!(net.nodes[&first].circuit_count(), 1);
    assert_eq!(net.nodes[&last].circuit_count(), 1);
    net.client_send(2, |c| c.send_data(b"goes on")).unwrap();
    assert_eq!(net.exited.len(), 1);
}

#[test]
fn the_gateway_carries_bytes_without_payment_up_to_its_limit() {
    use mr_cell::{RelayCmd, FREE_GATE_CELLS};
    let mut net = Net::new(1);
    let gate = net.ids[0];
    net.nodes.get_mut(&gate).unwrap().charge_circuits(4);
    net.build(7, &[0]);
    // Without the gate open, the relay refuses it.
    let cell = net.clients.get_mut(&7).unwrap().send_cmd(0, RelayCmd::Gate, 0, b"hello").unwrap();
    assert!(net.send_cell(7, cell).is_err());
    let mut net = Net::new(1);
    let gate = net.ids[0];
    net.nodes.get_mut(&gate).unwrap().charge_circuits(4);
    net.nodes.get_mut(&gate).unwrap().open_gateway();
    net.build(7, &[0]);
    // More cells than the free ones, without paying: all go through, in order.
    for i in 0..20u8 {
        let cell = net.clients.get_mut(&7).unwrap().send_cmd(0, RelayCmd::Gate, 0, &[i; 3]).unwrap();
        net.send_cell(7, cell).unwrap();
    }
    assert_eq!(net.gated.len(), 20);
    assert!(net.gated.iter().enumerate().all(|(i, g)| g.0 == gate && g.3 == vec![i as u8; 3]));
    // The answer goes back to the client.
    let (_, prev, circ, _) = net.gated[0].clone();
    let outs = net.nodes.get_mut(&gate).unwrap().reply_gate(prev, circ, b"answer");
    let [mr_cell::Out::ToPrev { cell, .. }] = <[mr_cell::Out; 1]>::try_from(outs).unwrap() else { panic!() };
    let ev = net.clients.get_mut(&7).unwrap().recv(cell).unwrap();
    assert!(matches!(ev, ClientEvent::Command { cmd: RelayCmd::Gate, ref payload, .. } if payload == b"answer"));
    assert!(FREE_GATE_CELLS > 1000);
}
