//! Two-client shared SCL model served by the owned MMS server facade.
//! ISO 9506-1/-2:2003 Ed.2; IEC 61850-6:2009 Ed.2.0;
//! IEC 61850-8-1:2011+A1:2020 Ed.2.1. Verification: PROVISIONAL.
//! External SCL uses the explicit edition selected by common::server_options.
mod common;
fn main() -> common::Result<()> {
    if common::owned_server::run(2)? {
        println!("MULTI SERVER COMPLETE: two clients, shared SCL model, zero retained quotas");
    }
    Ok(())
}
