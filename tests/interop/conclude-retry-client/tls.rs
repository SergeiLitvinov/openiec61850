// SPDX-License-Identifier: MIT OR Apache-2.0
use iec61850_mms::{ClientError, mms::client::BlockingMmsClient};
use iec61850_tls::{TlsConfigBuilder, TlsConnector};

mod files;
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().collect();
    let mode = &args[4];
    if mode == "direct-shared-files" {
        let (_, runtime) = BlockingMmsClient::new()?.into_parts();
        return runtime.block_on(files::run(args[1].parse()?));
    }
    let role = mode
        .strip_prefix("direct-")
        .unwrap()
        .strip_suffix("-files")
        .unwrap();
    assert!(matches!(
        role,
        "client" | "observer" | "unknown" | "missing"
    ));
    let mut config = TlsConfigBuilder::new().add_ca_pem_file("root.crt")?;
    if role != "missing" {
        config = config.with_cert_pem_file(&format!("{role}.crt"), &format!("{role}.key"))?;
    }
    let connector = TlsConnector::new(config.build_client()?);
    let mut c = BlockingMmsClient::new()?;
    let result = c.connect_tls(
        ([127, 0, 0, 1], args[1].parse::<u16>()?).into(),
        &connector,
        "server".try_into()?,
    );
    if matches!(role, "unknown" | "missing") {
        assert!(
            matches!(result, Err(ClientError::TlsHandshake { .. })),
            "{result:?}"
        );
    } else {
        result?;
        let id = c.association_id();
        assert_ne!(id, 0);
        for extended in [false, true] {
            let s = c.status(extended)?;
            assert_eq!((s.logical_status.code(), s.physical_status.code()), (0, 0));
        }
        let identity = c.identify()?;
        assert!(
            !identity.vendor_name.is_empty()
                && !identity.model_name.is_empty()
                && !identity.revision.is_empty()
        );
        assert_eq!(c.association_id(), id);
        if std::env::var_os("OPENIEC_TLS_RAW").is_some() {
            c.close_raw();
        } else {
            c.disconnect()?;
        }
    }
    println!("TLS OK {mode}");
    Ok(())
}
