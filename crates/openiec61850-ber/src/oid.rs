//! Allocation-free OID views, using the owned codec's strict u32 arc profile.
use crate::{
    DecodeError, EncodeError, SliceEncodeError, decode_subidentifier, subidentifier_octets,
};
use core::fmt;

#[derive(Clone, Copy)]
enum Source<'a> {
    Arcs(&'a [u32]),
    Encoded(&'a [u8]),
}
/// Validated OID borrowing numeric arcs or canonical BER contents without allocation.
/// Equality compares arcs, independent of the source representation.
#[derive(Clone, Copy)]
pub struct ObjectIdentifierRef<'a> {
    source: Source<'a>,
    count: usize,
}
impl fmt::Debug for ObjectIdentifierRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObjectIdentifierRef")
            .field("arc_count", &self.count)
            .finish_non_exhaustive()
    }
}
impl PartialEq for ObjectIdentifierRef<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.arcs().eq(other.arcs())
    }
}
impl Eq for ObjectIdentifierRef<'_> {}
impl fmt::Display for ObjectIdentifierRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, arc) in self.arcs().enumerate() {
            if index != 0 {
                f.write_str(".")?;
            }
            write!(f, "{arc}")?;
        }
        Ok(())
    }
}
impl<'a> ObjectIdentifierRef<'a> {
    /// Validate borrowed arcs; retains the existing u32 combined-first-arcs bound.
    /// # Errors
    /// Missing/invalid first or second arcs, or their combined subidentifier overflowing u32.
    pub fn from_arcs(arcs: &'a [u32]) -> Result<Self, EncodeError> {
        if arcs.len() < 2 || arcs[0] > 2 || (arcs[0] < 2 && arcs[1] >= 40) {
            return Err(EncodeError::InvalidObjectIdentifier);
        }
        arcs[0]
            .checked_mul(40)
            .and_then(|first| first.checked_add(arcs[1]))
            .ok_or(EncodeError::ObjectIdentifierOverflow)?;
        Ok(Self::validated_arcs(arcs))
    }
    pub(crate) const fn validated_arcs(arcs: &'a [u32]) -> Self {
        Self {
            source: Source::Arcs(arcs),
            count: arcs.len(),
        }
    }
    /// Validate all BER contents before returning a borrowed view.
    /// # Errors
    /// Empty, nonminimal, truncated or overflowing base-128 subidentifiers.
    pub fn from_ber_contents(contents: &'a [u8]) -> Result<Self, DecodeError> {
        let mut position = 0;
        decode_subidentifier(contents, &mut position)?;
        let mut count = 2;
        while position < contents.len() {
            decode_subidentifier(contents, &mut position)?;
            count += 1;
        }
        Ok(Self {
            source: Source::Encoded(contents),
            count,
        })
    }
    /// Iterate validated numeric arcs; cloneable, exact-size and fused.
    pub const fn arcs(self) -> ObjectIdentifierArcs<'a> {
        ObjectIdentifierArcs {
            oid: self,
            position: 0,
            yielded: 0,
            second: None,
        }
    }
    /// Allocate the existing owned OID from this validated view.
    #[cfg(feature = "alloc")]
    pub fn to_owned(self) -> crate::ObjectIdentifier {
        crate::ObjectIdentifier {
            arcs: self.arcs().collect(),
        }
    }
    /// Allocate the owned OID, returning allocation failure to the caller.
    ///
    /// # Errors
    /// The allocator refused storage for the validated arcs.
    #[cfg(feature = "alloc")]
    pub fn try_to_owned(
        self,
    ) -> Result<crate::ObjectIdentifier, alloc::collections::TryReserveError> {
        let mut arcs = alloc::vec::Vec::new();
        arcs.try_reserve_exact(self.count)?;
        arcs.extend(self.arcs());
        Ok(crate::ObjectIdentifier { arcs })
    }
    /// Exact canonical contents length, excluding tag/length.
    pub fn encoded_contents_len(self) -> usize {
        match self.source {
            Source::Encoded(contents) => contents.len(),
            Source::Arcs(arcs) => {
                let first = arcs[0] * 40 + arcs[1];
                let (_, start) = subidentifier_octets(first);
                arcs[2..].iter().fold(5 - start, |total, arc| {
                    total + 5 - subidentifier_octets(*arc).1
                })
            }
        }
    }
    /// Encode OID contents into caller memory; preserve trailing bytes and all bytes on failure.
    /// # Errors
    /// Exact capacity failure; this view has already passed arc/wire validation.
    /// ```
    /// use openiec61850_ber::ObjectIdentifierRef;
    /// let oid = ObjectIdentifierRef::from_arcs(&[1, 0, 9506, 2, 1]).unwrap();
    /// let mut bytes = [0; 16];
    /// let length = oid.encode_ber_contents_into(&mut bytes).unwrap();
    /// let wire = ObjectIdentifierRef::from_ber_contents(&bytes[..length]).unwrap();
    /// assert_eq!(wire, oid);
    /// assert_eq!(wire.arcs().count(), 5);
    /// ```
    pub fn encode_ber_contents_into(self, output: &mut [u8]) -> Result<usize, SliceEncodeError> {
        let required = self.encoded_contents_len();
        crate::require_capacity(output, required)?;
        match self.source {
            Source::Encoded(contents) => output[..required].copy_from_slice(contents),
            Source::Arcs(arcs) => {
                let mut offset = 0;
                for arc in core::iter::once(arcs[0] * 40 + arcs[1]).chain(arcs[2..].iter().copied())
                {
                    let (bytes, start) = subidentifier_octets(arc);
                    let length = 5 - start;
                    output[offset..offset + length].copy_from_slice(&bytes[start..]);
                    offset += length;
                }
            }
        }
        Ok(required)
    }
}
/// Iterator over borrowed validated OID arcs.
#[derive(Clone, Debug)]
pub struct ObjectIdentifierArcs<'a> {
    oid: ObjectIdentifierRef<'a>,
    position: usize,
    yielded: usize,
    second: Option<u32>,
}
impl Iterator for ObjectIdentifierArcs<'_> {
    type Item = u32;
    fn next(&mut self) -> Option<u32> {
        if self.yielded == self.oid.count {
            return None;
        }
        let value = match self.oid.source {
            Source::Arcs(arcs) => *arcs.get(self.yielded)?,
            Source::Encoded(contents) => {
                if let Some(second) = self.second.take() {
                    second
                } else {
                    let arc = decode_subidentifier(contents, &mut self.position).ok()?;
                    if self.yielded == 0 {
                        let first = if arc < 40 {
                            0
                        } else if arc < 80 {
                            1
                        } else {
                            2
                        };
                        self.second = Some(arc - first * 40);
                        first
                    } else {
                        arc
                    }
                }
            }
        };
        self.yielded += 1;
        Some(value)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.oid.count - self.yielded;
        (remaining, Some(remaining))
    }
}
impl ExactSizeIterator for ObjectIdentifierArcs<'_> {}
impl core::iter::FusedIterator for ObjectIdentifierArcs<'_> {}
