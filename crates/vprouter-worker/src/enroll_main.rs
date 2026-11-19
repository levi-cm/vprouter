//! Confined one-shot enrollment role. The ONLY process that reads an auth key.
//!
//! There is deliberately no diagnostic channel: descriptor 2 is the pinned
//! LocalAPI connection, not a log, so a panic message or an `eprintln!` here
//! would write attacker-chosen bytes — possibly key-derived — into the daemon's
//! control socket. Only the process exit status leaves this program.
#![forbid(unsafe_code)]
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    std::process::exit(if vprouter_worker::localapi::enroll().is_ok() {
        0
    } else {
        1
    });
}
