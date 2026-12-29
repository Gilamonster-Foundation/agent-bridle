fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rerun-if-changed=src/mach_receipt/handoff.c");
        // Without a deployment target cc uses the build SDK version, even
        // when the Rust binary targets the oldest supported macOS release.
        println!("cargo:rerun-if-env-changed=MACOSX_DEPLOYMENT_TARGET");
        let mut build = cc::Build::new();
        if std::env::var_os("MACOSX_DEPLOYMENT_TARGET").is_none() {
            build.env("MACOSX_DEPLOYMENT_TARGET", "11.0");
        }
        build
            .file("src/mach_receipt/handoff.c")
            .flag("-fblocks")
            .flag("-Werror=deprecated-declarations")
            .flag("-Werror=unguarded-availability")
            .compile("bridle_receipt");
    }
}
