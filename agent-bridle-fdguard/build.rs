fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rerun-if-changed=src/mach_receipt/handoff.c");
        cc::Build::new()
            .file("src/mach_receipt/handoff.c")
            .flag("-fblocks")
            .flag("-Werror=deprecated-declarations")
            .compile("bridle_receipt");
    }
}
