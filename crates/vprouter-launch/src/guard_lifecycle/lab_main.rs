#![deny(unsafe_code)]
//! `harness = false` runner for the privileged guard-lifecycle lab.
//!
//! libtest runs every `#[test]` body on a spawned thread, and the confined
//! Docker child (`kernel::docker_lifecycle`) refuses to fork unless the
//! process is single-threaded, so the lab needs its own `main`.
#[allow(dead_code, unused_imports)]
#[path = "../lib.rs"]
mod admission;

fn main() {
    if !std::env::args().any(|argument| argument == "--ignored") {
        println!(
            "operational_lab: ignored (privileged; run as root with --ignored: \
             private netns, labelled NetworkMode none containers, no pulls)"
        );
        return;
    }
    if let Err(error) = admission::guard_lifecycle_lab::run() {
        eprintln!("operational_lab: FAILED: {error}");
        std::process::exit(1);
    }
}
