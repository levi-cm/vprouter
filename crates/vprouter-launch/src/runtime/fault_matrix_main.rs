#![deny(unsafe_code)]
#[allow(dead_code, unused_imports)]
#[path = "../lib.rs"]
mod launch;

fn main() {
    if std::env::args_os().skip(1).collect::<Vec<_>>() != ["--ignored"] {
        println!("fault_matrix_lab: ignored (run with --ignored)");
        return;
    }
    if let Err(err) = launch::runtime::replay::fault_matrix::run() {
        eprintln!("fault_matrix_lab: {err}");
        std::process::exit(1);
    }
}
