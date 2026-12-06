fn peer_policy(metadata: bool, depth: u16) -> ServerPolicy<'static> {
    static METADATA: [u8; 11] = [0x0e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    static SERVICES: [u8; 11] = [0x0c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    ServerPolicy {
        max_nesting_level: Some(depth),
        services_supported: BitString {
            unused_bits: 3,
            bytes: if metadata { &METADATA } else { &SERVICES },
        },
        ..policy()
    }
}
