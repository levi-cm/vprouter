#![deny(unsafe_code)]
//! `harness = false` runner for the privileged enrollment lab.
//!
//! Under Rust 1.99 libtest executes every `#[test]` body on a spawned thread,
//! and `linux::preflight` (Threads == 1) refuses a confined-role fork there, so
//! the one scenario that forks a real `vprouter-worker-enroll` role needs its
//! own single-threaded `main`. Same shape as `transport_lab_main.rs`.
#[allow(dead_code, unused_imports)]
#[path = "../lib.rs"]
mod admission;

fn main() {
    if !std::env::args().any(|argument| argument == "--ignored") {
        println!(
            "enrollment_lab: ignored (privileged; run with --ignored under sudo, \
             single-threaded, synthetic key and synthetic LocalAPI only)"
        );
        return;
    }
    if let Err(error) = admission::enrollment::lab::run() {
        eprintln!("enrollment_lab: FAILED: {error:?}");
        std::process::exit(1);
    }
}
