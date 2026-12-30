//! # mr-desc
//!
//! Murimaru's hidden service descriptors:
//!
//! * [`desc`]: content, fixed-length serialization and ML-DSA-44 signature.
//! * [`seal`]: per-epoch encryption and opening with verification.
//! * [`ring`]: position on the ring and responsible relays.
//!
//! Flow: the service signs a [`SignedDescriptor`], encrypts it with [`seal`] for each epoch of its validity
//! and sends it to the relays of [`responsible_relays`]. The client computes the same positions from the
//! address, asks for the blobs and uses [`select_best`].
//!
//! Warning: `ml-dsa` has not been independently audited. Prototype.

#![forbid(unsafe_code)]

pub mod desc;
pub mod error;
pub mod ring;
pub mod seal;

pub use desc::{
    DescriptorBody, IntroPoint, ServiceKeys, SignedDescriptor, DESC_VERSION, MAX_INTRO_POINTS,
    MAX_VALIDITY_EPOCHS, PLAIN_LEN, SIGNED_LEN, SIG_LEN, VK_LEN,
};
pub use error::DescError;
pub use ring::{relay_ring_position, responsible_relays, ring_position};
pub use seal::{is_well_formed_blob, open, seal, select_best, BLOB_LEN};
