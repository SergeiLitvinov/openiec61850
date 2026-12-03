//! Loopback demonstration: refuse the first Conclude, then permit normal shutdown.
//! ISO 9506-2:2003 7.4.1/8.3; PROVISIONAL until the declared peer checks.
mod common;
fn main() -> common::Result<()> {
    if common::owned_server::run_with_conclude_refusal(
        1,
        Some(openiec61850_mms::error_pdu::ConcludeErrorEncoding::Standard),
    )? {
        println!("SERVER COMPLETE: refusal, continued MMS service, release and EOF");
    }
    Ok(())
}
