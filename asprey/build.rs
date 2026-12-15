use anyhow::{Context as _, anyhow};
use aya_build::Toolchain;

fn git_describe() -> String {
    let output = match std::process::Command::new("git")
        .args(["describe", "--tags", "--always", "--dirty"])
        .output()
    {
        Ok(output) => output,
        Err(_) => return "unknown".to_string(),
    };
    if !output.status.success() {
        return "unknown".to_string();
    }
    let text = String::from_utf8(output.stdout).unwrap_or_default();
    let text = text.trim();
    if text.is_empty() {
        "unknown".to_string()
    } else {
        text.to_string()
    }
}

fn main() -> anyhow::Result<()> {
    println!("cargo:rustc-env=ASPREY_GIT_DESCRIBE={}", git_describe());
    println!("cargo:rerun-if-changed=../.git/HEAD");
    let cargo_metadata::Metadata { packages, .. } = cargo_metadata::MetadataCommand::new()
        .no_deps()
        .exec()
        .context("read cargo metadata")?;
    let ebpf = packages
        .into_iter()
        .find(|package| package.name.as_str() == "asprey-ebpf")
        .ok_or_else(|| anyhow!("asprey-ebpf package not found in the workspace"))?;
    let root = ebpf
        .manifest_path
        .parent()
        .ok_or_else(|| anyhow!("asprey-ebpf manifest has no parent"))?;
    aya_build::build_ebpf(
        [aya_build::Package {
            name: "asprey-ebpf",
            root_dir: root.as_str(),
            ..Default::default()
        }],
        Toolchain::default(),
    )
}
