use std::{env, path::PathBuf, process::Command};

fn pkg_config_path(variable: &str) -> Option<PathBuf> {
    let output = Command::new("pkg-config")
        .args(["--variable", variable, "liboqs"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8(output.stdout).ok()?;
    let value = value.trim();
    (!value.is_empty()).then(|| PathBuf::from(value))
}

fn oqs_path(variable: &str, env_name: &str, fallback: &str, required_file: &str) -> PathBuf {
    let path = env::var_os(env_name)
        .map(PathBuf::from)
        .or_else(|| pkg_config_path(variable))
        .unwrap_or_else(|| PathBuf::from(fallback));
    if !path.join(required_file).exists() {
        panic!(
            "liboqs {required_file} not found under {}. Install liboqs (including ML-KEM-768 and ML-DSA-65) or set {env_name}.",
            path.display()
        );
    }
    println!("cargo:rerun-if-env-changed={env_name}");
    path
}

fn main() {
    println!("cargo:rerun-if-env-changed=QV_SKIP_NATIVE_OQS");
    if env::var_os("QV_SKIP_NATIVE_OQS").as_deref() == Some(std::ffi::OsStr::new("1")) {
        println!(
            "cargo:warning=QV_SKIP_NATIVE_OQS=1: native liboqs is omitted; use only for cargo check, never to build or run binaries/tests"
        );
        return;
    }

    let out = env::var("OUT_DIR").unwrap();
    let obj = format!("{out}/oqs_shim.o");
    let archive = format!("{out}/libqv_oqs_shim.a");
    let include_dir = oqs_path(
        "includedir",
        "LIBOQS_INCLUDE_DIR",
        "/usr/local/include",
        "oqs/oqs.h",
    );
    let lib_dir = oqs_path("libdir", "LIBOQS_LIB_DIR", "/usr/local/lib", "liboqs.so");

    let include_arg = format!("-I{}", include_dir.display());
    let compile_status = Command::new("cc")
        .args([
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fPIC",
            &include_arg,
            "-c",
            "src/crypto/oqs_shim.c",
            "-o",
            &obj,
        ])
        .status()
        .expect("C compiler unavailable (install build-essential)");
    assert!(
        compile_status.success(),
        "failed to compile the liboqs C shim"
    );

    let archive_status = Command::new("ar")
        .args(["crus", &archive, &obj])
        .status()
        .expect("ar unavailable (install binutils)");
    assert!(
        archive_status.success(),
        "failed to archive the liboqs C shim"
    );

    println!("cargo:rustc-link-search=native={out}");
    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    println!("cargo:rustc-link-lib=static=qv_oqs_shim");
    println!("cargo:rustc-link-lib=dylib=oqs");
    println!("cargo:rustc-link-arg=-Wl,-rpath,{}", lib_dir.display());

    println!("cargo:rerun-if-changed=src/crypto/oqs_shim.c");
}
