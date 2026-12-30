//! # mr-hs
//!
//! Murimaru's hidden services: the glue between the other pieces.
//!
//! * [`Service`]: service side. Keeps its identity and introduction points, builds and signs
//!   descriptors, plans where to publish them and accepts introductions.
//! * [`fetch_plan`], [`pick_descriptor`], [`prepare_introduction`]: client side. With only the address it
//!   computes which relays to query, picks the valid descriptor with the highest revision and prepares the
//!   introduction.
//! * [`sim`]: single-process network simulator (relays, circuits and descriptor transport) to test the
//!   whole flow without a real network.
//!
//! It is all pure logic: whoever uses it decides how the cells move.

#![forbid(unsafe_code)]

mod client;
mod service;
pub mod sim;

pub use client::{
    fetch_plan, pick_descriptor, prepare_introduction, FetchPlan, Introduction,
};
pub use service::{Accepted, Publication, Service};
