#![forbid(unsafe_code)]
//! Single-threaded runner for the WP-K activation chain lab (A2-A6 with the
//! real netfilter Offline witness). Role children refuse to fork from a
//! multi-threaded process, so this target uses `harness = false`.
//! Privileged: run only inside a disposable user+net namespace that maps
//! in-namespace 0 to the invoking uid and allows setgroups (confined roles
//! drop groups, which `unshare -Ur`'s `deny` forbids):
//!   sudo unshare -Un --map-users=0:$(id -u):1 --map-groups=0:$(id -g):1 \
//!        --setgroups=allow -S 0 -G 0 <activation_lab binary> --ignored
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.as_slice() != ["--ignored"] {
        println!("activation_lab: ignored (uid 0 inside a disposable user+net namespace only)");
        return;
    }
    match vprouter_network::activation_lab::activation_chain() {
        Ok(evidence) => println!("{evidence:?}"),
        Err(failure) => {
            eprintln!("activation_lab: {failure}");
            std::process::exit(1);
        }
    }
}
