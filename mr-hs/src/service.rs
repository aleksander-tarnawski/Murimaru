//! Hidden service side.

use mr_addr::Address;
use mr_cell::{open_introduce2, CellError, IntroduceRequest, NodeId};
use mr_crypto::{random_bytes, relay_respond, HopKeys, RelayOnionSecret, HS_REPLY_LEN};
use mr_desc::{
    responsible_relays, ring_position, seal, DescError, DescriptorBody, IntroPoint, ServiceKeys,
    SignedDescriptor, MAX_INTRO_POINTS,
};

/// A concrete publication: which blob goes to which relay, for which epoch.
#[derive(Clone)]
pub struct Publication {
    /// Epoch the encryption is for.
    pub epoch: u64,
    /// Responsible relay.
    pub relay: NodeId,
    /// Position on the ring.
    pub position: [u8; 32],
    /// Encrypted descriptor (fixed length).
    pub blob: Vec<u8>,
}

/// Result of accepting an introduction.
pub struct Accepted {
    /// Rendezvous point and cookie chosen by the client.
    pub request: IntroduceRequest,
    /// End-to-end keys of the service: `fwd` goes client→service, `bwd` service→client.
    pub keys: HopKeys,
    /// Handshake answer for `RENDEZVOUS1`.
    pub reply: [u8; HS_REPLY_LEN],
}

/// A hidden service.
pub struct Service {
    keys: ServiceKeys,
    onion: RelayOnionSecret,
    intro_points: Vec<IntroPoint>,
    revision: u64,
}

impl Service {
    /// Service with the given identity; generates its end-to-end session keys.
    pub fn new(keys: ServiceKeys) -> Service {
        let onion = RelayOnionSecret::generate(keys.address_hash());
        Service { keys, onion, intro_points: Vec::new(), revision: 0 }
    }

    /// Address of the service.
    pub fn address(&self) -> &Address {
        self.keys.address()
    }

    /// Adds an introduction point and returns its secret token (the one the service must register at
    /// that relay with `ESTABLISH_INTRO`).
    pub fn add_intro_point(&mut self, relay_id: NodeId) -> Result<[u8; 32], DescError> {
        if self.intro_points.len() >= MAX_INTRO_POINTS {
            return Err(DescError::BadIntroCount);
        }
        if self.intro_points.iter().any(|p| p.relay_id == relay_id) {
            return Err(DescError::DuplicateIntro);
        }
        let token = random_bytes::<32>();
        self.intro_points.push(IntroPoint { relay_id, token });
        Ok(token)
    }

    /// Forgets every introduction point (to rotate them).
    pub fn clear_intro_points(&mut self) {
        self.intro_points.clear();
    }

    /// Builds and signs a new descriptor (with the next revision).
    pub fn build_descriptor(
        &mut self,
        valid_from: u64,
        valid_until: u64,
    ) -> Result<SignedDescriptor, DescError> {
        self.revision += 1;
        let body = DescriptorBody {
            revision: self.revision,
            valid_from,
            valid_until,
            intro_points: self.intro_points.clone(),
            onion: self.onion.public(),
            public_key: self.keys.public_key().to_vec(),
        };
        self.keys.sign(body)
    }

    /// Where to publish `desc`: for each epoch of its validity, the blob encrypted for that epoch and the
    /// `replicas` relays responsible for its position. `seed_for` gives each epoch's seed.
    pub fn publication_plan<F>(
        &self,
        desc: &SignedDescriptor,
        relays: &[NodeId],
        seed_for: F,
        replicas: usize,
    ) -> Result<Vec<Publication>, DescError>
    where
        F: Fn(u64) -> [u8; 32],
    {
        let mut plan = Vec::new();
        for epoch in desc.body.valid_from..=desc.body.valid_until {
            let blob = seal(desc, self.keys.address(), epoch)?;
            let position = ring_position(self.keys.address(), epoch);
            let seed = seed_for(epoch);
            for relay in responsible_relays(&position, relays, epoch, &seed, replicas) {
                plan.push(Publication { epoch, relay, position, blob: blob.clone() });
            }
        }
        Ok(plan)
    }

    /// Opens an `INTRODUCE2` and prepares the handshake answer.
    pub fn accept_introduction(&self, introduce2: &[u8]) -> Result<Accepted, CellError> {
        let request = open_introduce2(&self.onion, introduce2)?;
        let (keys, reply) = relay_respond(&self.onion, &request.init)?;
        Ok(Accepted { request, keys, reply })
    }
}
