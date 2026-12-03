//! Owned C source identity and shared Rust multicast schema admission.
use super::{
    OpenIec61850Bytes, OpenIec61850Cancellation, OpenIec61850IedClient,
    OpenIec61850SclMulticastInput, OpenIec61850SclProjectionLimits, boundary, bytes, copy_result,
    handle, output, text,
};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARG, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OPENIEC61850_STATUS_MALFORMED_INPUT as MALFORMED,
};
use openiec61850_mms::ied::{
    multicast_schema::{MulticastControlProfile as Profile, MulticastRevisionEncoding},
    scl_values::{ProjectionDiagnostic as Diagnostic, ProjectionReason, ProjectionStage},
};
use openiec61850_platform::{Cancellation, MonotonicClock, OperationContext};
use openiec61850_scl::{
    engineering::{
        EngineeringDocument, EngineeringLimits, InputArraySelection, PublisherBindingLimits,
    },
    model::DocumentKind,
    version::CompatibilityPolicy,
};
use openiec61850_server::multicast::{
    SclMulticastSchemaAdmission as Admission, SclMulticastSchemaLimits as Limits,
    SclMulticastSchemaSource as Source,
};
mod live;
pub(super) use live::PendingMulticast;
mod group;
mod physical;
mod stream;
pub use group::*;
pub use live::*;
pub use physical::*;
pub use stream::*;
#[cfg(test)]
mod tests;
/// Sole owner of an immutable strict SCL multicast source. Destroy/retire revokes pending and
/// completed admissions/streams; their historical storage remains alive. No implicit I/O.
pub struct OpenIec61850SclMulticastSource {
    source: Source,
}
/// An unforgeable completed source/association admission. Stream creation consumes its payload;
/// the now empty handle must still be destroyed. This is distinct from caller-supplied schemas.
pub struct OpenIec61850SclMulticastAdmission {
    admission: Option<Admission>,
}
impl OpenIec61850SclMulticastAdmission {
    fn get(&self) -> Result<&Admission, i32> {
        self.admission.as_ref().ok_or(STATE)
    }
}
/// Explicit shared observation/projection limits, copied before queuing. Defaults are bounded.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclMulticastLimits {
    /// Per-schema, selected rows, complete membership and value-batch bounds.
    pub projection: OpenIec61850SclProjectionLimits,
    /// Retained complete DataSet directory bytes; must be positive.
    pub max_directory_octets: usize,
}
impl Default for OpenIec61850SclMulticastLimits {
    fn default() -> Self {
        Self {
            projection: OpenIec61850SclProjectionLimits::default(),
            max_directory_octets: Limits::default().max_directory_octets,
        }
    }
}
impl OpenIec61850SclMulticastLimits {
    fn checked(self) -> Result<Limits, i32> {
        if self.max_directory_octets == 0 {
            return Err(ARG);
        }
        Ok(Limits {
            projection: self.projection.checked()?,
            max_directory_octets: self.max_directory_octets,
        })
    }
}
/// Copy default observation quotas. No I/O; invalid output is untouched.
/// # Safety
/// Aligned writable output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_limits_default(
    out: *mut OpenIec61850SclMulticastLimits,
) -> i32 {
    boundary(|| {
        scalar::<u8, _>(std::ptr::null_mut(), out)?;
        unsafe {
            out.write(OpenIec61850SclMulticastLimits {
                projection: OpenIec61850SclProjectionLimits::default(),
                max_directory_octets: Limits::default().max_directory_octets,
            });
        }
        Ok(())
    })
}
fn profile(value: u32) -> Result<Profile, i32> {
    match value {
        1 => Ok(Profile::Goose),
        2 => Ok(Profile::MulticastSampledValues),
        3 => Ok(Profile::MulticastSampledValuesSignedRevision),
        _ => Err(ARG),
    }
}
fn distinct<A, B>(a: *mut A, b: *mut B) -> Result<(), i32> {
    if crate::ranges_overlap(
        a.cast(),
        std::mem::size_of::<A>(),
        b.cast(),
        std::mem::size_of::<B>(),
    ) {
        Err(ARG)
    } else {
        Ok(())
    }
}
fn scalar<A, T>(owner: *mut A, out: *mut T) -> Result<(), i32> {
    if out.is_null() || !out.is_aligned() {
        return Err(ARG);
    }
    distinct(owner, out)
}
fn engineering(error: &openiec61850_scl::engineering::EngineeringError) -> i32 {
    if error.code == "SCL_CANCELLED" {
        crate::OPENIEC61850_STATUS_CANCELLED
    } else if error.code == "SCL_LIMIT" {
        crate::OPENIEC61850_STATUS_RESOURCE_LIMIT
    } else {
        MALFORMED
    }
}
/// Parse and freeze one multicast source. Profile: 1=GO unsigned32,2=MS unsigned32,
/// 3=explicit MS signed32 revision bits. Exact XML edition selectors are 1, 20, 21 and 22;
/// unsupported selectors reject before parsing or network I/O. XML/rows/choices are copied;
/// default XML/node/FCDA bounds apply. Optional token is shared only during construction.
/// No port opens, Writes, control enable or implicit profile fallback. Failure preserves out.
/// # Safety
/// Readable initialized spans/arrays, optional live token; aligned writable out disjoint
/// from every input/token. All callbacks/handles externally serialized, non-reentrant/non-unwinding.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_source_create(
    input: OpenIec61850SclMulticastInput,
    wire_profile: u32,
    token: *const OpenIec61850Cancellation,
    out: *mut *mut OpenIec61850SclMulticastSource,
) -> i32 {
    unsafe { create_source(input, wire_profile, token, None, out) }
}
/// Freeze a source with explicit choices for intermediate and terminal path arrays.
/// Uses the shared native resolver; no network I/O. Uses the same exact edition selectors.
/// input.selections must be NULL/zero; choices (at most4096) replace terminal-only choices.
/// Original ExtRef rows identify choices, including rows not selected for output when their
/// publisher references also require explicit indices. Invalid/missing/duplicate choices refuse.
/// Failure preserves out. The old source_create retains its conservative terminal-only profile.
/// # Safety
/// Same readable/disjoint input and token/output lifetimes as source_create, plus readable
/// initialized choices, disjoint from out and retained through return. No concurrent destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_source_create_paths(
    input: OpenIec61850SclMulticastInput,
    wire_profile: u32,
    token: *const OpenIec61850Cancellation,
    choices: *const crate::OpenIec61850SclPathArraySelection,
    choice_count: usize,
    out: *mut *mut OpenIec61850SclMulticastSource,
) -> i32 {
    boundary(|| {
        scalar::<u8, _>(std::ptr::null_mut(), out)?;
        if input.selection_count != 0 || !input.selections.is_null() {
            return Err(ARG);
        }
        let length = choice_count
            .checked_mul(std::mem::size_of::<crate::OpenIec61850SclPathArraySelection>())
            .ok_or(ARG)?;
        if crate::ranges_overlap(
            choices.cast(),
            length,
            out.cast(),
            std::mem::size_of_val(&out),
        ) {
            return Err(ARG);
        }
        let copied = unsafe { super::scl_inputs::entries(choices, choice_count)? };
        let mut native = Vec::with_capacity(copied.len());
        for choice in copied {
            use openiec61850_scl::engineering::{InputArrayLocation as L, InputPathArraySelection};
            if choice.component >= 64 {
                return Err(ARG);
            }
            let location = match choice.kind {
                1 => L::DataObject(choice.component),
                2 => L::DataAttribute(choice.component),
                _ => return Err(ARG),
            };
            native.push(InputPathArraySelection {
                input: choice.input,
                location,
                index: choice.index,
            });
        }
        let status = unsafe { create_source(input, wire_profile, token, Some(&native), out) };
        if status == 0 { Ok(()) } else { Err(status) }
    })
}
unsafe fn create_source(
    input: OpenIec61850SclMulticastInput,
    wire_profile: u32,
    token: *const OpenIec61850Cancellation,
    paths: Option<&[openiec61850_scl::engineering::InputPathArraySelection]>,
    out: *mut *mut OpenIec61850SclMulticastSource,
) -> i32 {
    boundary(|| {
        scalar::<u8, _>(std::ptr::null_mut(), out)?;
        let profile = profile(wire_profile)?;
        let edition = super::model_edition(input.edition)?;
        for (pointer, length) in [
            (input.xml.data, input.xml.length),
            (input.kind.data, input.kind.length),
            (
                input.rows.cast(),
                input
                    .row_count
                    .checked_mul(std::mem::size_of::<usize>())
                    .ok_or(ARG)?,
            ),
            (
                input.selections.cast(),
                input
                    .selection_count
                    .checked_mul(std::mem::size_of::<super::OpenIec61850SclInputSelection>())
                    .ok_or(ARG)?,
            ),
        ] {
            if crate::ranges_overlap(pointer, length, out.cast(), std::mem::size_of_val(&out)) {
                return Err(ARG);
            }
        }
        distinct(token.cast_mut(), out)?;
        let shared = unsafe { super::cancellation::shared(token)? };
        let mut cancelled = || shared.is_cancelled();
        if cancelled() {
            return Err(crate::OPENIEC61850_STATUS_CANCELLED);
        }
        let xml = unsafe { bytes(input.xml, 4 * 1024 * 1024)? };
        let kind = DocumentKind::from_extension(&unsafe { text(input.kind, 4)? }).ok_or(ARG)?;
        let rows = unsafe { super::scl_inputs::entries(input.rows, input.row_count)? };
        let choices =
            unsafe { super::scl_inputs::entries(input.selections, input.selection_count)? }
                .into_iter()
                .map(|c| InputArraySelection {
                    input: c.input,
                    index: c.index,
                })
                .collect::<Vec<_>>();
        let graph = EngineeringDocument::parse_cancellable(
            &xml,
            kind,
            CompatibilityPolicy::Exact(edition),
            EngineeringLimits::default(),
            &mut cancelled,
        )
        .map_err(|e| engineering(&e))?;
        let source = if let Some(paths) = paths {
            Source::from_document_paths_cancellable(
                graph,
                &rows,
                paths,
                input.endpoint,
                profile,
                PublisherBindingLimits::default(),
                &mut cancelled,
            )
        } else {
            Source::from_document_cancellable(
                graph,
                &rows,
                &choices,
                input.endpoint,
                profile,
                PublisherBindingLimits::default(),
                &mut cancelled,
            )
        }
        .map_err(|e| match e {
            openiec61850_server::multicast::MulticastError::Engineering(e) => engineering(&e),
            _ => MALFORMED,
        })?;
        unsafe { output(out, OpenIec61850SclMulticastSource { source }) }
    })
}
/// Irreversibly retire this source. Existing historical data remains readable; no I/O.
/// # Safety
/// Exclusive live source.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_source_retire(
    source: *mut OpenIec61850SclMulticastSource,
) -> i32 {
    boundary(|| {
        unsafe { handle(source)? }.source.retire();
        Ok(())
    })
}
/// Destroy source ownership and retire all its admissions/streams. Null is allowed. No I/O.
/// # Safety
/// Null or exclusive unreleased source, not used concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_source_destroy(
    source: *mut OpenIec61850SclMulticastSource,
) {
    if !source.is_null() && source.is_aligned() {
        drop(unsafe { Box::from_raw(source) });
    }
}
/// Destroy a completed or consumed admission handle. Null is allowed; no I/O.
/// # Safety
/// Null or exclusive unreleased admission.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_admission_destroy(
    admission: *mut OpenIec61850SclMulticastAdmission,
) {
    if !admission.is_null() && admission.is_aligned() {
        drop(unsafe { Box::from_raw(admission) });
    }
}
/// Historical actual metadata and separate current local applicability. No remote freshness proof.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850SclMulticastAdmissionInfo {
    /// Explicit profile: 1 GO unsigned,2 MS unsigned,3 MS signed revision bits.
    pub profile: u32,
    /// Actual 0=unsigned32,1=signed32 bit pattern; never inferred or normalized silently.
    pub revision_encoding: u32,
    /// Actual observed wire integer, preserving its sign.
    pub wire_revision: i64,
    /// Matched revision bit pattern.
    pub configuration_revision: u32,
    /// Complete ordered output-column count.
    pub members: usize,
    /// Selected ExtRef output-row count.
    pub inputs: usize,
    /// 1 when the original source owner is active; independent of client state.
    pub source_current: u8,
    /// 1 when the supplied client is the original Ready association, independently of source.
    pub association_current: u8,
    /// 1 only when source and original Ready association are both applicable now.
    pub applicable: u8,
}
fn info(
    value: &Admission,
    client: &OpenIec61850IedClient,
) -> OpenIec61850SclMulticastAdmissionInfo {
    info_for_client(value, Some(&client.client))
}
fn info_for_client(
    value: &Admission,
    client: Option<
        &openiec61850_mms::ied::IedClient<crate::application::transport::OwnedTransport>,
    >,
) -> OpenIec61850SclMulticastAdmissionInfo {
    let binding = value.observation().binding();
    OpenIec61850SclMulticastAdmissionInfo {
        profile: match value.observation().reference().profile() {
            Profile::Goose => 1,
            Profile::MulticastSampledValues => 2,
            Profile::MulticastSampledValuesSignedRevision => 3,
        },
        revision_encoding: u32::from(
            binding.revision_encoding() == MulticastRevisionEncoding::Signed32Bits,
        ),
        wire_revision: binding.wire_revision(),
        configuration_revision: binding.configuration_revision(),
        members: value.projection().members(),
        inputs: value.projection().inputs(),
        source_current: u8::from(value.source_is_current()),
        association_current: u8::from(client.is_some_and(|client| value.matches_client(client))),
        applicable: u8::from(client.is_some_and(|client| value.check_application(client).is_ok())),
    }
}
/// Copy historical metadata plus source/original-client applicability. Foreign client reports
/// association_current=applicable=0 without changing either handle. Empty admission refuses.
/// # Safety
/// Distinct exclusive admission/client; aligned writable out disjoint from both/all owned storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_admission_info(
    admission: *mut OpenIec61850SclMulticastAdmission,
    client: *mut OpenIec61850IedClient,
    out: *mut OpenIec61850SclMulticastAdmissionInfo,
) -> i32 {
    boundary(|| {
        distinct(admission, client)?;
        scalar(admission, out)?;
        scalar(client, out)?;
        let value = unsafe { handle(admission)? }.get()?;
        let client = unsafe { handle(client)? };
        unsafe {
            out.write(info(value, client));
        }
        Ok(())
    })
}
/// Copy one complete canonical output-column TypeDescription BER; historical data remains
/// available after retirement/disconnect. BUFFER_TOO_SMALL writes required only, never partial bytes.
/// # Safety
/// Exclusive admission; disjoint writable buffer/aligned required and all owned storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_admission_schema(
    admission: *mut OpenIec61850SclMulticastAdmission,
    member: usize,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        let bytes = unsafe { handle(admission)? }
            .get()?
            .projection()
            .schema(member)
            .ok_or(ARG)?;
        unsafe { copy_result(admission, bytes, buffer, capacity, required) }
    })
}
/// Copy historical identity UTF-8 bytes without NUL: field 0 actual GoID/MsvID,1 actual DataSet.
/// Short buffers write required only; invalid field leaves outputs untouched. No I/O.
/// # Safety
/// Exclusive admission; disjoint writable buffer/aligned required and all owned storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_admission_identity(
    admission: *mut OpenIec61850SclMulticastAdmission,
    field: u32,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        let binding = unsafe { handle(admission)? }.get()?.observation().binding();
        let text = match field {
            0 => binding.identifier(),
            1 => binding.data_set(),
            _ => return Err(ARG),
        };
        unsafe { copy_result(admission, text.as_bytes(), buffer, capacity, required) }
    })
}

/// Copy whether this admission belongs to the exact active source owner. An identical
/// replacement source never matches; retirement returns zero. No I/O or state change.
/// # Safety
/// Distinct exclusive admission/source, aligned writable out disjoint from both/all owned storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_admission_matches_source(
    admission: *mut OpenIec61850SclMulticastAdmission,
    source: *mut OpenIec61850SclMulticastSource,
    out: *mut u8,
) -> i32 {
    boundary(|| {
        distinct(admission, source)?;
        scalar(admission, out)?;
        scalar(source, out)?;
        let value = unsafe { handle(admission)? }.get()?;
        let source = unsafe { handle(source)? };
        unsafe {
            out.write(u8::from(value.matches_source(&source.source)));
        }
        Ok(())
    })
}
