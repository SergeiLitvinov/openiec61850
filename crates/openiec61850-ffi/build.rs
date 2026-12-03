//! Configure the install name of the macOS C ABI dynamic library.

fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rustc-link-arg-cdylib=-Wl,-install_name,@rpath/libopeniec61850_ffi.dylib");
    }
}
