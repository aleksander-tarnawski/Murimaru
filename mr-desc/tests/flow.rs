//! End-to-end test: a service publishes and a client finds it, without a network.

use mr_crypto::RelayOnionSecret;
use mr_desc::{
    open, relay_ring_position, responsible_relays, ring_position, seal, select_best,
    DescError, DescriptorBody, IntroPoint, ServiceKeys, SignedDescriptor, BLOB_LEN, MAX_INTRO_POINTS,
    PLAIN_LEN, SIGNED_LEN, SIG_LEN, VK_LEN,
};

fn relay_ids(k: usize) -> Vec<[u8; 32]> {
    (0..k).map(|i| *blake3::hash(&(i as u32).to_be_bytes()).as_bytes()).collect()
}

fn body(keys: &ServiceKeys, revision: u64, from: u64, until: u64, intros: usize) -> DescriptorBody {
    let onion = RelayOnionSecret::generate(keys.address_hash()).public();
    DescriptorBody {
        revision,
        valid_from: from,
        valid_until: until,
        intro_points: relay_ids(intros)
            .into_iter()
            .enumerate()
            .map(|(i, relay_id)| IntroPoint {
                relay_id,
                token: *blake3::hash(&[i as u8, 0xAA]).as_bytes(),
            })
            .collect(),
        onion,
        public_key: keys.public_key().to_vec(),
    }
}

#[test]
fn sizes_match_the_design() {
    assert_eq!(VK_LEN, 1312);
    assert_eq!(SIG_LEN, 2420);
    assert_eq!(SIGNED_LEN, 3066);
    assert_eq!(PLAIN_LEN, 5486);
    assert_eq!(BLOB_LEN, 5518);
    assert_eq!(MAX_INTRO_POINTS, 8);
}

#[test]
fn publish_and_fetch_end_to_end() {
    let keys = ServiceKeys::from_seed(&[7u8; 32]).unwrap();
    assert_eq!(keys.public_key().len(), VK_LEN);
    let signed = keys.sign(body(&keys, 1, 10, 12, 3)).unwrap();
    assert_eq!(signed.signature.len(), SIG_LEN);
    assert_eq!(signed.to_plaintext().unwrap().len(), PLAIN_LEN);

    // The service encrypts for epoch 11 and picks the responsible relays.
    let addr = *keys.address();
    let blob = seal(&signed, &addr, 11).unwrap();
    assert_eq!(blob.len(), BLOB_LEN);
    let relays = relay_ids(60);
    let seed = [3u8; 32];
    let stores = responsible_relays(&ring_position(&addr, 11), &relays, 11, &seed, 6);
    assert_eq!(stores.len(), 6);

    // The client, with only the address, computes the same and opens the blob.
    let stores_client = responsible_relays(&ring_position(&addr, 11), &relays, 11, &seed, 6);
    assert_eq!(stores, stores_client);
    let opened = open(&blob, &addr, 11).unwrap();
    assert!(opened == signed);
    // Any relay only sees opaque fixed-length bytes.
    assert!(!blob.windows(32).any(|w| w == &addr.hash()[..]));
    let _ = relay_ring_position(&stores[0], 11, &seed);
}

#[test]
fn wrong_epoch_or_wrong_address_cannot_open() {
    let a = ServiceKeys::from_seed(&[1u8; 32]).unwrap();
    let b = ServiceKeys::from_seed(&[2u8; 32]).unwrap();
    let signed = a.sign(body(&a, 1, 10, 12, 2)).unwrap();
    let blob = seal(&signed, a.address(), 11).unwrap();
    assert_eq!(open(&blob, a.address(), 12).err(), Some(DescError::Decrypt));
    assert_eq!(open(&blob, b.address(), 11).err(), Some(DescError::Decrypt));
}

#[test]
fn tampered_blobs_are_rejected_everywhere() {
    let k = ServiceKeys::from_seed(&[3u8; 32]).unwrap();
    let signed = k.sign(body(&k, 1, 10, 12, 2)).unwrap();
    let blob = seal(&signed, k.address(), 10).unwrap();
    for pos in [0usize, 15, 16, 1000, 3000, BLOB_LEN - 17, BLOB_LEN - 1] {
        let mut bad = blob.clone();
        bad[pos] ^= 1;
        assert_eq!(open(&bad, k.address(), 10).err(), Some(DescError::Decrypt), "pos {pos}");
    }
    assert_eq!(open(&blob[..BLOB_LEN - 1], k.address(), 10).err(), Some(DescError::BadLength));
}

#[test]
fn validity_window_is_enforced_when_sealing() {
    let k = ServiceKeys::from_seed(&[4u8; 32]).unwrap();
    let signed = k.sign(body(&k, 1, 10, 12, 2)).unwrap();
    assert_eq!(seal(&signed, k.address(), 9).err(), Some(DescError::NotValidInEpoch));
    assert_eq!(seal(&signed, k.address(), 13).err(), Some(DescError::NotValidInEpoch));
    assert!(seal(&signed, k.address(), 12).is_ok());
}

#[test]
fn body_validation_rules() {
    let k = ServiceKeys::from_seed(&[5u8; 32]).unwrap();
    assert_eq!(k.sign(body(&k, 1, 10, 12, 0)).err(), Some(DescError::BadIntroCount));
    assert_eq!(k.sign(body(&k, 1, 10, 12, 9)).err(), Some(DescError::BadIntroCount));
    assert_eq!(k.sign(body(&k, 1, 12, 10, 2)).err(), Some(DescError::BadValidity));
    assert_eq!(k.sign(body(&k, 1, 10, 14, 2)).err(), Some(DescError::BadValidity));
    let mut dup = body(&k, 1, 10, 12, 2);
    dup.intro_points[1].relay_id = dup.intro_points[0].relay_id;
    assert_eq!(k.sign(dup).err(), Some(DescError::DuplicateIntro));
    let other = ServiceKeys::from_seed(&[6u8; 32]).unwrap();
    assert_eq!(k.sign(body(&other, 1, 10, 12, 2)).err(), Some(DescError::AddressMismatch));
}

#[test]
fn client_picks_the_newest_valid_revision_and_ignores_garbage() {
    let k = ServiceKeys::from_seed(&[8u8; 32]).unwrap();
    let addr = *k.address();
    let d1 = k.sign(body(&k, 1, 10, 12, 2)).unwrap();
    let d2 = k.sign(body(&k, 2, 10, 12, 3)).unwrap();
    let blobs = vec![
        seal(&d1, &addr, 11).unwrap(),
        vec![0u8; BLOB_LEN],
        seal(&d2, &addr, 11).unwrap(),
        vec![1u8; 17],
    ];
    let best: SignedDescriptor = select_best(&blobs, &addr, 11).unwrap();
    assert_eq!(best.body.revision, 2);
    assert_eq!(best.body.intro_points.len(), 3);
    assert!(select_best(&[vec![0u8; BLOB_LEN]], &addr, 11).is_none());
}
