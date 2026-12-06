// SPDX-License-Identifier: MIT OR Apache-2.0
pub fn selected(mut header: &[u8], sv: bool) -> bool {
    while let Some([a, b, ..]) = header.get(12..) {
        match [*a, *b] {
            [0x88, 0xb8] => return !sv,
            [0x88, 0xba | 0xb5] => return sv,
            [0x81, 0x00] | [0x88, 0xa8] => header = &header[4..],
            _ => return false,
        }
    }
    false
}

#[test]
fn tagged_and_truncated_frames() {
    for tags in [
        vec![],
        vec![0x81, 0, 0, 1],
        vec![0x88, 0xa8, 0, 2, 0x81, 0, 0, 1],
    ] {
        for kind in [0xba, 0xb5, 0xb8, 0xff] {
            let mut frame = vec![0; 12];
            frame.extend(&tags);
            frame.extend([0x88, kind]);
            assert_eq!(selected(&frame, true), matches!(kind, 0xba | 0xb5));
            assert_eq!(selected(&frame, false), kind == 0xb8);
            for n in 0..frame.len() {
                assert!(!selected(&frame[..n], true));
            }
        }
    }
}
