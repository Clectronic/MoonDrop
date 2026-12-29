use std::env;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
    {
        // P-H08: Ensure every moondrop-daemon executable and test binary strictly
        // delay-loads FFmpeg runtime DLLs rather than requiring them at process load.
        println!("cargo:rustc-link-lib=delayimp");
        println!("cargo:rustc-link-arg=/DELAYLOAD:avcodec-63.dll");
        println!("cargo:rustc-link-arg=/DELAYLOAD:avutil-61.dll");
    }
}
