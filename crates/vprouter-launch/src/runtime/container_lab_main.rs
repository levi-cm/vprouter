#![deny(unsafe_code)]
//! Custom test main for start step 6b against the live Docker daemon: every
//! confined child is a fork, and the fork gate requires exactly one task.
#[allow(dead_code, unused_imports)]
#[path = "../lib.rs"]
mod container_runtime;
fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() != 1 || args[0] != "--ignored" {
        println!("container_lab: ignored (run with --ignored)");
        return;
    }
    if let Err(error) = container_runtime::runtime::container::lab::run() {
        eprintln!("container_lab: {error}");
        std::process::exit(1);
    }
}
