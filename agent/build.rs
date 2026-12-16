use std::{
    env, fs,
    path::PathBuf,
};

/// Copies the eBPF object (built separately with bpf-linker, see README)
/// next to the agent so it can be embedded with `include_bytes_aligned!`.
fn main() {
    println!("cargo::rerun-if-changed=../target/bpfel-unknown-none/release");

    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("dirtywrap-guard-ebpf");

    // cdylib output name/location for the bpfel target, in expected order.
    let candidates = [
        PathBuf::from("../target/bpfel-unknown-none/release/libdirtywrap_guard_ebpf.so"),
        PathBuf::from("../target/bpfel-unknown-none/release/libdirtywrap_guard_ebpf.o"),
        PathBuf::from("../target/bpfel-unknown-none/release/dirtywrap-guard-ebpf"),
    ];
    match candidates.iter().find(|p| p.is_file()) {
        Some(obj) => match fs::copy(obj, &out) {
            Ok(n) => println!("cargo::warning=embedded eBPF object ({n} bytes from {})", obj.display()),
            Err(e) => panic!("copying {}: {e}", obj.display()),
        },
        None => {
            // Embed an empty stub; the agent detects this at startup and
            // refuses to run, instead of failing to build in IDE checks.
            fs::write(&out, []).expect("write stub object");
            println!(
                "cargo::warning=eBPF object not found ({} / {}) - \
                 build it first: cargo +nightly build -p dirtywrap-guard-ebpf \
                 --release --target bpfel-unknown-none (see README)",
                candidates[0].display(),
                candidates[1].display()
            );
        }
    }
}
