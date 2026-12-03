//! MMS association advertisement for the implemented fixed-model server dispatcher.

use openiec61850_mms::BitString;

/// Owned, allocation-free services-supported-called snapshot.
/// This advertises protocol handlers, not authorization, object presence or IEC conformance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServerServices {
    bytes: [u8; 11],
}

impl ServerServices {
    /// Status, discovery, typed values, named lists, ReadJournal and InformationReport.
    /// With a configured file service, also advertise ObtainFile and file operations.
    /// Journal management/write services are not implemented and stay absent.
    #[must_use]
    pub fn fixed_model(files: bool) -> Self {
        let mut result = Self { bytes: [0; 11] };
        for bit in [0usize, 1, 2, 4, 5, 6, 11, 12, 13, 65, 79] {
            result.bytes[bit / 8] |= 0x80 >> (bit % 8);
        }
        if files {
            for bit in [46usize, 72, 73, 74, 75, 76, 77] {
                result.bytes[bit / 8] |= 0x80 >> (bit % 8);
            }
        }
        result
    }

    /// Borrow the 85-bit MMS association service bitmap; its three padding bits are zero.
    #[must_use]
    pub fn bit_string(&self) -> BitString<'_> {
        BitString {
            unused_bits: 3,
            bytes: &self.bytes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_and_file_profiles_advertise_exact_handlers_without_padding() {
        for files in [false, true] {
            let services = ServerServices::fixed_model(files);
            let bits = services.bit_string();
            assert_eq!(bits.unused_bits, 3);
            for bit in 0..88 {
                let expected = matches!(bit, 0 | 1 | 2 | 4 | 5 | 6 | 11 | 12 | 13 | 65 | 79)
                    || (files && matches!(bit, 46 | 72..=77));
                assert_eq!(
                    bits.bytes[bit / 8] & (0x80 >> (bit % 8)) != 0,
                    expected,
                    "service {bit}"
                );
            }
        }
    }
}
