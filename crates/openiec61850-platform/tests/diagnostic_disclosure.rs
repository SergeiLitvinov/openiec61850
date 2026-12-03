//! Only the explicitly requested error source exposes opaque pcap diagnostic text.
#![cfg(all(
    feature = "pcap-backend",
    any(target_os = "linux", target_os = "windows")
))]
use core::error::Error;
use openiec61850_platform::PcapError;
#[test]
fn capture_error_does_not_implicitly_print_backend_interface_or_filter_text() {
    let error = PcapError::from(pcap::Error::PcapError(String::from(
        "private-interface-filter-marker",
    )));
    for text in [
        format!("{error}"),
        format!("{error:?}"),
        format!("{error:#?}"),
    ] {
        assert!(!text.contains("private-interface-filter-marker"));
    }
    assert!(
        error
            .source()
            .unwrap()
            .to_string()
            .contains("private-interface-filter-marker")
    );
    assert!(format!("{:?}", PcapError::ReceiveBufferTooSmall { required: 123 }).contains("123"));
}

#[test]
fn filter_contents_are_only_available_by_explicit_access() {
    let config = openiec61850_platform::PcapConfig {
        filter: Some("ether host 00:11:22:33:44:55"),
        ..Default::default()
    };
    for text in [format!("{config:?}"), format!("{config:#?}")] {
        assert!(text.contains("has_filter: true"));
        assert!(!text.contains("ether host"));
        assert!(!text.contains("00:11"));
    }
    assert_eq!(config.filter, Some("ether host 00:11:22:33:44:55"));
}
