fn main() {
    let bpf_linker = which::which("bpf-linker").unwrap_or_else(|_| {
        panic!(
            "bpf-linker was not found on PATH. Install it with: cargo install bpf-linker --locked"
        );
    });
    println!("cargo:rerun-if-changed={}", bpf_linker.display());
}
