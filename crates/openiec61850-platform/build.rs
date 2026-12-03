//! Keep Windows GNU thread synchronization imports ahead of pcap's import archive.

fn main() {
    if std::env::var("TARGET").as_deref() == Ok("x86_64-pc-windows-gnu")
        && std::env::var_os("CARGO_FEATURE_PCAP_BACKEND").is_some()
    {
        // windows-sys 0.36 also provides WaitOnAddress via vertdll.dll.
        // Desktop processes must use the Windows synchronization API set.
        println!("cargo:rustc-link-lib=synchronization");
        // When this crate is the test executable, its native libraries can
        // precede std's references. Force resolution on the first archive pass.
        for symbol in ["WaitOnAddress", "WakeByAddressSingle", "WakeByAddressAll"] {
            println!("cargo:rustc-link-arg=-Wl,-u,__imp_{symbol}");
        }
    }
}
