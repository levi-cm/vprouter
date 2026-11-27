#![deny(unsafe_code)]
#[allow(dead_code, unused_imports)]
#[path = "../lib.rs"]
mod launch;

fn main() {
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() != Some("--ignored") {
        println!("fault_matrix_lab: ignored (run with --ignored)");
        return;
    }
    if let Err(err) = launch::runtime::replay::fault_matrix::run(&args.collect::<Vec<_>>()) {
        eprintln!("fault_matrix_lab: {err}");
        std::process::exit(1);
    }
}
