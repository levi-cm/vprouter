#![forbid(unsafe_code)]
//! Single-threaded runner for the secret-free observation lab (WP-D). libtest
//! runs every test body on a spawned thread, and a confined role refuses to
//! fork from a multi-threaded process, so this target uses `harness = false`.
//! Privileged: run as root inside `unshare -n` (docs/rust-v2/network.md).
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let samples = match args.as_slice() {
        [ignored] if ignored == "--ignored" => Some(1000),
        [ignored, n] if ignored == "--ignored" => n.parse().ok().filter(|n| *n > 0),
        _ => None,
    };
    let Some(samples) = samples else {
        println!("observation_lab: ignored (root inside a disposable `unshare -n` only)");
        return;
    };
    // The renewable-deadline half first: it is short, and a renewal
    // regression should be reported before the long measurement runs.
    match vprouter_network::observation_lab::renewal_scenarios() {
        Ok(evidence) => println!("{evidence:?}"),
        Err(failure) => {
            eprintln!("observation_lab: renewal: {failure}");
            std::process::exit(1);
        }
    }
    match vprouter_network::observation_lab::sampled_observation(samples) {
        Ok(evidence) => {
            println!("{evidence:?}");
            if !evidence.within_budget() {
                std::process::exit(2);
            }
        }
        Err(failure) => {
            eprintln!("observation_lab: {failure}");
            std::process::exit(1);
        }
    }
}
