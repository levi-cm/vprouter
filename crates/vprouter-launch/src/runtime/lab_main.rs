#![deny(unsafe_code)]
//! Custom test main for the owner runtime's fork scenarios: libtest's runner
//! adds threads, and every owner fork requires exactly one task.
#[allow(dead_code, unused_imports)]
#[path = "../lib.rs"]
mod owner_runtime;
fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() != 1 || args[0] != "--ignored" {
        println!("owner_runtime_lab: ignored (run with --ignored)");
        return;
    }
    if let Err(error) = owner_runtime::runtime::lab::run() {
        eprintln!("owner_runtime_lab: {error}");
        std::process::exit(1);
    }
}
