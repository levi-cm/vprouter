#![forbid(unsafe_code)]
//! `vprouter-owner run|finish|check`: the single-threaded per-deployment
//! owner. No tokio, no profile parsing, no secret input (argv carries only
//! the manager and the public deployment digest).
fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    std::process::exit(vprouter_launch::owner_main(&args));
}
