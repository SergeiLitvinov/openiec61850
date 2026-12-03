//! Caller-output confirmed codecs and fixed-slot request correlation.
use super::{
    CONFIRMED_REQUEST, CONFIRMED_RESPONSE, Class, ConfirmedError, ConfirmedPdu, ConfirmedService,
    Error, IDENTIFY_REQUEST, IDENTIFY_RESPONSE, INTEGER, IdentifyResponse, MODEL_NAME, REVISION,
    SliceEncodeError, Tag, VENDOR_NAME, fmt, validate_visible_string,
};
use crate::writer::{Writer, encode_into, measured};

/// Confirmed semantic validation or complete output size/capacity failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConfirmedSliceError {
    /// Existing confirmed-service validation failure.
    Invalid(ConfirmedError),
    /// Complete required capacity or size overflow.
    Output(SliceEncodeError),
}
impl fmt::Display for ConfirmedSliceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(e) => e.fmt(f),
            Self::Output(e) => e.fmt(f),
        }
    }
}
impl Error for ConfirmedSliceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Invalid(e) => Some(e),
            Self::Output(e) => Some(e),
        }
    }
}
impl From<ConfirmedError> for ConfirmedSliceError {
    fn from(e: ConfirmedError) -> Self {
        Self::Invalid(e)
    }
}
impl From<SliceEncodeError> for ConfirmedSliceError {
    fn from(e: SliceEncodeError) -> Self {
        Self::Output(e)
    }
}
impl From<ConfirmedSliceError> for ConfirmedError {
    fn from(e: ConfirmedSliceError) -> Self {
        match e {
            ConfirmedSliceError::Invalid(e) => e,
            ConfirmedSliceError::Output(e) => Self::BerSlice(e),
        }
    }
}
fn service_tag(service: ConfirmedService<'_>) -> Tag {
    Tag::new(
        Class::ContextSpecific,
        service.constructed,
        service.tag_number,
    )
}
pub(super) fn encode_confirmed(
    tag: Tag,
    pdu: ConfirmedPdu<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), SliceEncodeError> {
    encode_confirmed_with(
        tag,
        pdu.invoke_id,
        service_tag(pdu.service),
        |writer| writer.raw(pdu.service.contents),
        writer,
    )
}
pub(crate) fn encode_confirmed_with<E: From<SliceEncodeError>>(
    tag: Tag,
    invoke_id: u32,
    service: Tag,
    contents: impl Fn(&mut Writer<'_>) -> Result<(), E>,
    writer: &mut Writer<'_>,
) -> Result<(), E> {
    let fields = |writer: &mut Writer<'_>| {
        writer.integer(INTEGER, i64::from(invoke_id))?;
        writer.tlv_with(service, &contents)
    };
    writer.tlv_with(tag, fields)
}
/// Encode a confirmed request into caller storage. Opaque service contents remain unchanged.
/// Errors preserve all output; success preserves its unused tail.
/// # Errors
/// Complete required capacity or encoded size overflow.
pub fn encode_confirmed_request_into(
    pdu: ConfirmedPdu<'_>,
    output: &mut [u8],
) -> Result<usize, SliceEncodeError> {
    encode_into(output, |writer| {
        encode_confirmed(CONFIRMED_REQUEST, pdu, writer)
    })
}
/// Measure the complete confirmed response, including invoke ID and BER headers.
/// The service contents are opaque and no memory is allocated.
///
/// # Errors
/// The encoded size cannot be represented.
pub fn measure_confirmed_response(pdu: ConfirmedPdu<'_>) -> Result<usize, SliceEncodeError> {
    measured(|writer| encode_confirmed(CONFIRMED_RESPONSE, pdu, writer))
}

/// Encode a confirmed response with complete size/capacity preflight.
/// # Errors
/// Complete required capacity or encoded size overflow.
pub fn encode_confirmed_response_into(
    pdu: ConfirmedPdu<'_>,
    output: &mut [u8],
) -> Result<usize, SliceEncodeError> {
    encode_into(output, |writer| {
        encode_confirmed(CONFIRMED_RESPONSE, pdu, writer)
    })
}
/// Encode an empty Identify request with complete output preflight.
/// # Errors
/// Complete required capacity or encoded size overflow.
pub fn encode_identify_request_into(
    invoke_id: u32,
    output: &mut [u8],
) -> Result<usize, SliceEncodeError> {
    encode_confirmed_request_into(
        ConfirmedPdu {
            invoke_id,
            service: ConfirmedService {
                tag_number: IDENTIFY_REQUEST.number,
                constructed: false,
                contents: &[],
            },
        },
        output,
    )
}
pub(super) fn encode_identify(
    invoke_id: u32,
    response: IdentifyResponse<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), ConfirmedSliceError> {
    validate_visible_string(response.vendor_name)?;
    validate_visible_string(response.model_name)?;
    validate_visible_string(response.revision)?;
    let fields = |writer: &mut Writer<'_>| {
        for (tag, value) in [
            (VENDOR_NAME, response.vendor_name),
            (MODEL_NAME, response.model_name),
            (REVISION, response.revision),
        ] {
            writer.header(tag, value.len())?;
            writer.raw(value)?;
        }
        Ok::<(), SliceEncodeError>(())
    };
    let service_length = measured(fields)?;
    let body = |writer: &mut Writer<'_>| {
        writer.integer(INTEGER, i64::from(invoke_id))?;
        writer.header(IDENTIFY_RESPONSE, service_length)?;
        fields(writer)
    };
    writer.tlv_with(CONFIRMED_RESPONSE, body)?;
    Ok(())
}
/// Encode Identify response atomically using caller storage.
/// # Errors
/// Invalid VisibleString, encoded size overflow or complete output capacity.
pub fn encode_identify_response_into(
    invoke_id: u32,
    response: IdentifyResponse<'_>,
    output: &mut [u8],
) -> Result<usize, ConfirmedSliceError> {
    encode_into(output, |writer| {
        encode_identify(invoke_id, response, writer)
    })
}

/// Opaque caller-owned request slot. Construct an array with `ConfirmedSlot::EMPTY`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfirmedSlot {
    invoke_id: u32,
    deadline: Option<u64>,
}
impl ConfirmedSlot {
    /// Initial storage contents; zero is also a valid invocation ID.
    pub const EMPTY: Self = Self {
        invoke_id: 0,
        deadline: None,
    };
}
/// Outstanding requests stored in an exclusively borrowed fixed array.
/// Construction does not write slots. Only the sorted active prefix is meaningful;
/// inactive slots can retain old IDs. Dropping/reconstructing does not resume requests.
/// Scans and insertion/removal are bounded by the negotiated limit; no clock,
/// I/O, allocation or implicit wire Cancel is performed.
/// ```
/// use openiec61850_mms::confirmed::{BorrowedConfirmedTracker,ConfirmedSlot,ConfirmedError};
/// let mut slots=[ConfirmedSlot::EMPTY;2];
/// let mut tracker=BorrowedConfirmedTracker::new(2,&mut slots)?;
/// tracker.register_with_deadline(7,100)?;
/// assert_eq!(tracker.complete_at(7,100),Err(ConfirmedError::DeadlineElapsed(7)));
/// assert_eq!(tracker.pending_count(),0);
/// # Ok::<(),Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct BorrowedConfirmedTracker<'a> {
    slots: &'a mut [ConfirmedSlot],
    max_outstanding: usize,
    count: usize,
}
impl<'a> BorrowedConfirmedTracker<'a> {
    /// Start empty with caller slots and a negotiated capacity. Never writes storage.
    /// # Errors
    /// `StorageTooSmall` with the complete negotiated slot count.
    pub fn new(
        max_outstanding: usize,
        slots: &'a mut [ConfirmedSlot],
    ) -> Result<Self, ConfirmedError> {
        if slots.len() < max_outstanding {
            return Err(ConfirmedError::StorageTooSmall {
                required: max_outstanding,
            });
        }
        Ok(Self {
            slots,
            max_outstanding,
            count: 0,
        })
    }
    pub(crate) fn empty(slots: &'a mut [ConfirmedSlot]) -> Self {
        Self {
            slots,
            max_outstanding: 0,
            count: 0,
        }
    }
    pub(crate) fn require_capacity(&self, max_outstanding: usize) -> Result<(), ConfirmedError> {
        if self.slots.len() < max_outstanding {
            Err(ConfirmedError::StorageTooSmall {
                required: max_outstanding,
            })
        } else {
            Ok(())
        }
    }
    pub(crate) fn reset(&mut self, max_outstanding: usize) -> Result<(), ConfirmedError> {
        self.require_capacity(max_outstanding)?;
        self.max_outstanding = max_outstanding;
        self.count = 0;
        Ok(())
    }
    pub(crate) fn clear(&mut self) {
        self.max_outstanding = 0;
        self.count = 0;
    }
    /// Number of outstanding requests.
    pub const fn pending_count(&self) -> usize {
        self.count
    }
    fn search(&self, invoke_id: u32) -> Result<usize, usize> {
        self.slots[..self.count].binary_search_by_key(&invoke_id, |slot| slot.invoke_id)
    }
    pub(crate) fn require(&self, invoke_id: u32) -> Result<(), ConfirmedError> {
        self.search(invoke_id)
            .map(|_| ())
            .map_err(|_| ConfirmedError::UnknownInvokeId(invoke_id))
    }
    /// Register an ID without a deadline. Failure preserves all slots/state.
    /// # Errors
    /// Duplicate ID (including at capacity), or negotiated outstanding limit.
    pub fn register(&mut self, invoke_id: u32) -> Result<(), ConfirmedError> {
        self.register_inner(invoke_id, None)
    }
    /// Register an ID with an absolute deadline in the caller's monotonic time domain.
    /// # Errors
    /// Duplicate ID or negotiated outstanding limit; slots/state remain unchanged.
    pub fn register_with_deadline(
        &mut self,
        invoke_id: u32,
        deadline: u64,
    ) -> Result<(), ConfirmedError> {
        self.register_inner(invoke_id, Some(deadline))
    }
    fn register_inner(
        &mut self,
        invoke_id: u32,
        deadline: Option<u64>,
    ) -> Result<(), ConfirmedError> {
        let index = self.registration_index(invoke_id)?;
        self.slots.copy_within(index..self.count, index + 1);
        self.slots[index] = ConfirmedSlot {
            invoke_id,
            deadline,
        };
        self.count += 1;
        Ok(())
    }
    pub(crate) fn registration_index(&self, invoke_id: u32) -> Result<usize, ConfirmedError> {
        let Err(index) = self.search(invoke_id) else {
            return Err(ConfirmedError::DuplicateInvokeId(invoke_id));
        };
        if self.count >= self.max_outstanding {
            return Err(ConfirmedError::OutstandingLimit(self.max_outstanding));
        }
        Ok(index)
    }
    fn remove(&mut self, index: usize) -> ConfirmedSlot {
        let removed = self.slots[index];
        self.slots.copy_within(index + 1..self.count, index);
        self.count -= 1;
        removed
    }
    /// Complete an ID. Unknown IDs preserve slots/state.
    /// # Errors
    /// Unknown invocation ID.
    pub fn complete(&mut self, invoke_id: u32) -> Result<(), ConfirmedError> {
        let index = self
            .search(invoke_id)
            .map_err(|_| ConfirmedError::UnknownInvokeId(invoke_id))?;
        self.remove(index);
        Ok(())
    }
    /// Complete and remove an ID, including when its deadline is at or before now.
    /// # Errors
    /// Unknown ID (unchanged) or elapsed deadline (removed).
    pub fn complete_at(&mut self, invoke_id: u32, now: u64) -> Result<(), ConfirmedError> {
        let index = self
            .search(invoke_id)
            .map_err(|_| ConfirmedError::UnknownInvokeId(invoke_id))?;
        let slot = self.remove(index);
        if slot.deadline.is_some_and(|deadline| now >= deadline) {
            Err(ConfirmedError::DeadlineElapsed(invoke_id))
        } else {
            Ok(())
        }
    }
    /// Cancel locally; this does not send a Cancel PDU or claim remote cancellation.
    /// # Errors
    /// Unknown invocation ID.
    pub fn cancel(&mut self, invoke_id: u32) -> Result<(), ConfirmedError> {
        self.complete(invoke_id)
    }
    /// Remove expired IDs and copy them in sorted order into caller output.
    /// Capacity failure reports the exact ID count and preserves all slots/output.
    /// Success preserves output tail. No outstanding ID without a deadline expires.
    /// # Errors
    /// Complete required ID output capacity.
    pub fn expire_into(&mut self, now: u64, output: &mut [u32]) -> Result<usize, ConfirmedError> {
        let expires = |slot: &ConfirmedSlot| slot.deadline.is_some_and(|deadline| deadline <= now);
        let required = self.slots[..self.count]
            .iter()
            .filter(|slot| expires(slot))
            .count();
        if output.len() < required {
            return Err(ConfirmedError::StorageTooSmall { required });
        }
        let mut kept = 0;
        let mut written = 0;
        for index in 0..self.count {
            let slot = self.slots[index];
            if expires(&slot) {
                output[written] = slot.invoke_id;
                written += 1;
            } else {
                self.slots[kept] = slot;
                kept += 1;
            }
        }
        self.count = kept;
        Ok(written)
    }
    /// Reclaim the original slot slice. Contents are not zeroed; tracker state is discarded.
    pub fn into_storage(self) -> &'a mut [ConfirmedSlot] {
        self.slots
    }
}
