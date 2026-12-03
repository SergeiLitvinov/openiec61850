//! Private two-pass writer shared by core ACSE and X.501 codecs.
use openiec61850_ber::{
    ObjectIdentifierRef, SliceEncodeError, Tag, encode_identifier_into, encode_length_into,
    encoded_tlv_len,
};
pub(crate) struct Writer<'a> {
    output: Option<&'a mut [u8]>,
    position: usize,
}
impl Writer<'_> {
    pub(crate) const fn position(&self) -> usize {
        self.position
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
    pub(crate) fn integer(&mut self, tag: Tag, value: i64) -> Result<(), SliceEncodeError> {
        let mut bytes = [0; 8];
        let count = openiec61850_ber::encode_i64_into(value, &mut bytes)?;
        self.header(tag, count)?;
        self.raw(&bytes[..count])
    }
    pub(crate) fn oid(
        &mut self,
        tag: Tag,
        oid: ObjectIdentifierRef<'_>,
    ) -> Result<(), SliceEncodeError> {
        let count = oid.encoded_contents_len();
        self.header(tag, count)?;
        let end = self
            .position
            .checked_add(count)
            .ok_or(SliceEncodeError::SizeOverflow)?;
        if let Some(output) = &mut self.output {
            oid.encode_ber_contents_into(&mut output[self.position..end])?;
        }
        self.position = end;
        Ok(())
    }
}
pub(crate) fn measured<E>(
    encode: impl FnOnce(&mut Writer<'_>) -> Result<(), E>,
) -> Result<usize, E> {
    let mut writer = Writer {
        output: None,
        position: 0,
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
    };
    encode(&mut writer)?;
    Ok(writer.position)
}

#[cfg(feature = "alloc")]
pub(crate) fn append(
    output: &mut alloc::vec::Vec<u8>,
    encode: impl Fn(&mut Writer<'_>) -> Result<(), crate::AcseSliceError>,
) -> Result<(), crate::AcseError> {
    let required = measured(&encode).map_err(crate::AcseError::from)?;
    let start = output.len();
    let end = start
        .checked_add(required)
        .ok_or(crate::AcseError::BerSlice(SliceEncodeError::SizeOverflow))?;
    output.resize(end, 0);
    encode(&mut Writer {
        output: Some(&mut output[start..]),
        position: 0,
    })
    .map_err(Into::into)
}
