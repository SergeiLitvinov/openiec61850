// SPDX-License-Identifier: MIT OR Apache-2.0
use iec61850_mms::ClientError;
use iec61850_mms::mms::MmsData;
use iec61850_mms::mms::client::{BlockingMmsClient, ConnectionState};
use std::net::SocketAddr;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr: SocketAddr = std::env::args().nth(1).ok_or("missing peer")?.parse()?;
    assert!(addr.ip().is_loopback());
    let mut client = BlockingMmsClient::new()?;
    client.connect(&addr.ip().to_string(), addr.port())?;
    let association = client.association_id();
    assert_ne!(association, 0);
    assert!(matches!(
        client.disconnect(),
        Err(ClientError::ConcludeRejected)
    ));
    assert_eq!(client.state(), ConnectionState::Connected);
    assert_eq!(
        client.read("DemoIEDLD0", "LLN0$CF$Cfg$setVal")?,
        MmsData::Boolean(false)
    );
    assert_eq!(client.association_id(), association);
    client.disconnect()?;
    assert_eq!(client.state(), ConnectionState::Closed);
    println!("CONCLUDE RETRY PASS association={association} read=false");
    Ok(())
}
