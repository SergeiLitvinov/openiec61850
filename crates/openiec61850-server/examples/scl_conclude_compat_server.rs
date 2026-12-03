//! Loopback refusal using explicitly enabled non-standard primitive ConcludeError tag.
//! Compatibility diagnostic; strict BER remains the library default.
mod common;
fn main() -> common::Result<()> {
    if common::owned_server::run_with_conclude_refusal(
        1,
        Some(openiec61850_mms::error_pdu::ConcludeErrorEncoding::PrimitiveTagCompatibility),
    )? {
        println!("SERVER COMPLETE: primitive-tag refusal, continued MMS service, release and EOF");
    }
    Ok(())
}
