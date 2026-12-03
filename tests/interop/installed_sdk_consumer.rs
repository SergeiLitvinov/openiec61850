/* SPDX-License-Identifier: MIT OR Apache-2.0 */
// Independent Rust application for the installed native SDK ABI.
#[repr(C)]
struct Bytes {
    data: *const u8,
    len: usize,
}

unsafe extern "C" {
    fn openiec61850_abi_version() -> u32;
    fn openiec61850_binary_time_format_utc(
        raw: Bytes,
        out: *mut u8,
        capacity: usize,
        required: *mut usize,
    ) -> i32;
}

fn main() {
    let raw = [0u8; 6]; // Midnight UTC on the MMS BinaryTime epoch.
    let mut out = [0xa5; 25];
    let mut size = 0;
    let mut format = |capacity| unsafe {
        openiec61850_binary_time_format_utc(
            Bytes {
                data: raw.as_ptr(),
                len: raw.len(),
            },
            out.as_mut_ptr(),
            capacity,
            &mut size,
        )
    };
    assert_eq!(unsafe { openiec61850_abi_version() }, 1);
    assert_ne!(format(23), 0);
    assert_eq!(format(24), 0);
    assert_eq!(size, 24);
    assert_eq!(&out[..24], b"1984-01-01T00:00:00.000Z");
    assert_eq!(out[24], 0xa5);
}
