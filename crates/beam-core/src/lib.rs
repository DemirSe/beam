#![forbid(unsafe_code)]

//! Core protocol and server logic for beam.

pub mod address;
pub mod admission;
pub mod bounded_read;
pub mod config;
pub mod dns;
pub mod happy_eyeballs;
pub mod metrics;
// `relay` is the server-side `splice(2)`/`io_uring` copy path (Linux/Android only).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod relay;
pub mod socket;
pub mod v2;
