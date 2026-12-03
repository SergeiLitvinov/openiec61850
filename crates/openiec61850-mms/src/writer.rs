//! Private two-pass writer shared by core MMS codecs.
use openiec61850_ber::{
    SliceEncodeError, Tag, encode_identifier_into, encode_length_into, encoded_tlv_len,
};
pub(crate) struct Writer<'a> {
    output: Option<&'a mut [u8]>,
    position: usize,
    // Public preflight traverses exactly like emission, including caller work
    // quotas, but writes no bytes. Nested length-only probes skip the second walk.
    emitting: bool,
}
impl Writer<'_> {
    /// Measure a repeatable payload once per sizing traversal. Reexecuting it in a
    /// sizing sink would multiply work exponentially with nested protocol envelopes.
    pub(crate) fn tlv_with<E: From<SliceEncodeError>>(
        &mut self,
        tag: Tag,
        contents: impl Fn(&mut Writer<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        let length = contents_size(&contents)?;
        self.header(tag, length)?;
        if self.emitting {
            contents(self)
        } else {
            self.position = self
                .position
                .checked_add(length)
                .ok_or(SliceEncodeError::SizeOverflow)?;
            Ok(())
        }
    }
    pub(crate) fn raw(&mut self, bytes: &[u8]) -> Result<(), SliceEncodeError> {
        let end = self
            .position
            .checked_add(bytes.len())
            .ok_or(SliceEncodeError::SizeOverflow)?;
        if let Some(output) = &mut self.output {
            output[self.position..end].copy_from_slice(bytes);
        }
        self.position = end;
        Ok(())
    }
    pub(crate) fn header(&mut self, tag: Tag, length: usize) -> Result<(), SliceEncodeError> {
        encoded_tlv_len(tag, length)?;
        let mut header = [0; 6];
        let count = encode_identifier_into(tag, &mut header)?;
        self.raw(&header[..count])?;
        let mut header = [0; size_of::<usize>() + 1];
        let count = encode_length_into(length, &mut header)?;
        self.raw(&header[..count])
    }
    pub(crate) fn oid(
        &mut self,
        value: openiec61850_ber::ObjectIdentifierRef<'_>,
    ) -> Result<(), SliceEncodeError> {
        let end = self
            .position
            .checked_add(value.encoded_contents_len())
            .ok_or(SliceEncodeError::SizeOverflow)?;
        if let Some(output) = &mut self.output {
            value.encode_ber_contents_into(&mut output[self.position..end])?;
        }
        self.position = end;
        Ok(())
    }
    pub(crate) fn integer(&mut self, tag: Tag, value: i64) -> Result<(), SliceEncodeError> {
        let mut bytes = [0; 8];
        let count = openiec61850_ber::encode_i64_into(value, &mut bytes)?;
        self.header(tag, count)?;
        self.raw(&bytes[..count])
    }
}
pub(crate) fn measured<E>(
    encode: impl FnOnce(&mut Writer<'_>) -> Result<(), E>,
) -> Result<usize, E> {
    let mut writer = Writer {
        output: None,
        position: 0,
        emitting: true,
    };
    encode(&mut writer)?;
    Ok(writer.position)
}
fn contents_size<E>(encode: impl FnOnce(&mut Writer<'_>) -> Result<(), E>) -> Result<usize, E> {
    let mut writer = Writer {
        output: None,
        position: 0,
        emitting: false,
    };
    encode(&mut writer)?;
    Ok(writer.position)
}

pub(crate) fn encode_into<E: From<SliceEncodeError>>(
    output: &mut [u8],
    encode: impl Fn(&mut Writer<'_>) -> Result<(), E>,
) -> Result<usize, E> {
    let required = measured(&encode)?;
    if output.len() < required {
        return Err(SliceEncodeError::BufferTooSmall { required }.into());
    }
    let mut writer = Writer {
        output: Some(output),
        position: 0,
        emitting: true,
    };
    encode(&mut writer)?;
    Ok(writer.position)
}

#[cfg(feature = "alloc")]
pub(crate) fn append<E: From<SliceEncodeError>>(
    output: &mut alloc::vec::Vec<u8>,
    encode: impl Fn(&mut Writer<'_>) -> Result<(), E>,
) -> Result<(), E> {
    append_bounded(output, usize::MAX, encode)
}

#[cfg(feature = "alloc")]
pub(crate) fn append_bounded<E: From<SliceEncodeError>>(
    output: &mut alloc::vec::Vec<u8>,
    maximum: usize,
    encode: impl Fn(&mut Writer<'_>) -> Result<(), E>,
) -> Result<(), E> {
    append_with_reserve(output, maximum, encode, |_, _| Ok(()))
}

#[cfg(feature = "alloc")]
pub(crate) fn try_append<E>(
    output: &mut alloc::vec::Vec<u8>,
    encode: impl Fn(&mut Writer<'_>) -> Result<(), E>,
) -> Result<(), E>
where
    E: From<SliceEncodeError> + From<alloc::collections::TryReserveError>,
{
    append_with_reserve(output, usize::MAX, encode, |output, required| {
        output.try_reserve_exact(required).map_err(E::from)
    })
}

#[cfg(feature = "alloc")]
fn append_with_reserve<E: From<SliceEncodeError>>(
    output: &mut alloc::vec::Vec<u8>,
    maximum: usize,
    encode: impl Fn(&mut Writer<'_>) -> Result<(), E>,
    reserve: impl FnOnce(&mut alloc::vec::Vec<u8>, usize) -> Result<(), E>,
) -> Result<(), E> {
    let required = measured(&encode)?;
    if required > maximum {
        return Err(SliceEncodeError::BufferTooSmall { required }.into());
    }
    let start = output.len();
    let end = start
        .checked_add(required)
        .ok_or(SliceEncodeError::SizeOverflow)?;
    reserve(output, required)?;
    output.resize(end, 0);
    let result = encode(&mut Writer {
        output: Some(&mut output[start..]),
        position: 0,
        emitting: true,
    });
    if result.is_err() {
        output.truncate(start);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;
    fn nested(
        depth: usize,
        visits: &Cell<usize>,
        w: &mut Writer<'_>,
    ) -> Result<(), SliceEncodeError> {
        if depth == 0 {
            visits.set(visits.get() + 1);
            w.integer(Tag::new(openiec61850_ber::Class::Universal, false, 2), 42)
        } else {
            w.tlv_with(
                Tag::new(openiec61850_ber::Class::Universal, true, 16),
                |w| nested(depth - 1, visits, w),
            )
        }
    }
    #[test]
    fn nested_sizing_has_bounded_visits_and_preserves_atomic_capacity() {
        let visits = Cell::new(0);
        assert_eq!(measured(|w| nested(16, &visits, w)).unwrap(), 35);
        assert!(visits.get() <= 20);
        let mut short = [0xa5; 34];
        assert_eq!(
            encode_into(&mut short, |w| nested(16, &visits, w)),
            Err(SliceEncodeError::BufferTooSmall { required: 35 })
        );
        assert_eq!(short, [0xa5; 34]);
        visits.set(0);
        let mut out = [0xa5; 40];
        assert_eq!(
            encode_into(&mut out, |w| nested(16, &visits, w)).unwrap(),
            35
        );
        assert!(visits.get() <= 40);
        out.fill(0xa5);
        let count = encode_into(&mut out, |w| nested(2, &visits, w)).unwrap();
        assert_eq!(&out[..count], &[0x30, 5, 0x30, 3, 2, 1, 42]);
        assert_eq!(&out[count..], &[0xa5; 33]);
    }
    #[test]
    fn long_form_lengths_and_late_refusal_remain_atomic() {
        let tag = Tag::new(openiec61850_ber::Class::ContextSpecific, true, 65);
        let bytes = [7; 128];
        let mut out = [0xa5; 140];
        let count = encode_into(&mut out, |w| w.tlv_with(tag, |w| w.raw(&bytes))).unwrap();
        assert_eq!(count, 132);
        assert_eq!(&out[..4], &[0xbf, 0x41, 0x81, 0x80]);
        assert_eq!(&out[4..132], &bytes);
        out.fill(0xa5);
        let result = encode_into(&mut out, |w| {
            w.tlv_with(tag, |w| {
                w.raw(&bytes)?;
                Err::<(), _>(SliceEncodeError::SizeOverflow)
            })
        });
        assert_eq!(result, Err(SliceEncodeError::SizeOverflow));
        assert_eq!(out, [0xa5; 140]);
    }
}
