//! Builds MatRiCT+'s C engine with the same options Xian uses.
use std::{fs, path::Path};

fn main() {
    let native = Path::new("native");
    println!("cargo:rerun-if-changed=native");
    let mut build = cc::Build::new();
    build
        .std("c11")
        .opt_level(3)
        .include(native)
        .include(native.join("ref"))
        .include(native.join("portable"))
        .flag("-include")
        .flag("native/namespace.h")
        .flag("-fwrapv")
        .flag("-fno-strict-aliasing")
        // No contraction of floating-point operations: the wallet's sampling must give the same on every
        // machine.
        .flag("-ffp-contract=off")
        .flag_if_supported("-Wno-psabi")
        .warnings(false);
    for dir in [native.to_owned(), native.join("ref"), native.join("portable")] {
        let mut files: Vec<_> = fs::read_dir(dir)
            .expect("engine sources")
            .map(|p| p.expect("file").path())
            .filter(|p| p.extension().is_some_and(|s| s == "c"))
            .collect();
        files.sort();
        for f in files {
            build.file(f);
        }
    }
    build.compile("xian_matrict");
    println!("cargo:rustc-link-lib=m");
}
