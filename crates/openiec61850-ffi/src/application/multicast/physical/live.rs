//! Physical polling uses the exact existing Rust source/schema/association/receive guards.
use super::{
    ARG, Delivery, Error, OpenIec61850Bytes, OpenIec61850IedClient,
    OpenIec61850MeasurementAssessment, OpenIec61850SclEngineeringOperation,
    OpenIec61850SclMulticastStream, OpenIec61850SclPhysicalBinding,
    OpenIec61850SclPhysicalDefinition, OpenIec61850SclPhysicalInfo, OpenIec61850SclPhysicalMapping,
    OperationContext, PollError, STATE, State, StreamError, boundary, c_void, definition, distinct,
    handle, ptr, scalar, source_copy,
};
use openiec61850_platform::OperationStop;
/// Copied lifecycle summary. Metadata remains historical when state is not Active.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclPhysicalBindingInfo {
    /// 1 active,2 foreign stream,3 foreign client,4 mapping retired,5 source retired,
    /// 6 same stream/association changed,7 explicitly/previously revoked or expired.
    pub state: u32,
    /// Frozen measurement count.
    pub measurements: usize,
    /// 1 explicit caller-declared current ingress, not interface authentication.
    pub ingress: u32,
    /// Original immutable ConfRev, not a new peer observation.
    pub configuration_revision: u32,
}
/// Copied packet metadata; event/RefrTm and sample-sync never replace selected value UTC.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclPhysicalMetadata {
    /// 1 GOOSE,2 SV,3 expiry,4 MMS InformationReport.
    pub kind: u32,
    /// 1 explicit caller-declared current ingress for measurement events; no historical authority.
    pub ingress: u32,
    /// Original stNum/smpCnt,zero for non-measurement events.
    pub count: u32,
    /// Original GOOSE sqNum,zero otherwise.
    pub sequence_number: u32,
    /// Exact admitted packet ConfRev.
    pub configuration_revision: u32,
    /// Original GOOSE TAL.
    pub time_allowed_to_live_ms: u32,
    /// bit0 simulation,bit1 commissioning.
    pub flags: u32,
    /// -1 absent,otherwise original sample-sync code.
    pub sample_sync: i32,
    /// Raw GOOSE event time / SV RefrTm when has_packet_time=1.
    pub packet_time: [u8; 8],
    /// Zero/one packet time presence, independent of value UTC.
    pub has_packet_time: u32,
}
/// One copied assessment in the original frozen measurement-definition order.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct OpenIec61850SclPhysicalMeasurement {
    /// Mapping/binding definition index, not a wire member ordinal.
    pub measurement: usize,
    /// Existing explicit-only assessment; never a normative Verified result.
    pub assessment: OpenIec61850MeasurementAssessment,
}
/// Borrowed atomic batch: copy rows to retain, never free/mutate/retain pointers or reenter.
/// Return exactly1 to accept. Refused measurement counters do not advance; frames are not retained.
/// report contains the original MMS report PDU only for kind4; otherwise empty. Expiry revokes
/// this binding and requires explicit rebinding. Saved rows require the original binding's
/// current-state check and never grant historical-PCAP or foreign-association authority.
pub type OpenIec61850SclPhysicalCallback = Option<
    unsafe extern "C" fn(
        *mut c_void,
        OpenIec61850SclPhysicalMetadata,
        *const OpenIec61850SclPhysicalMeasurement,
        usize,
        OpenIec61850Bytes,
    ) -> u8,
>;
fn current(
    binding: &OpenIec61850SclPhysicalBinding,
    stream: &OpenIec61850SclMulticastStream,
    client: &OpenIec61850IedClient,
) -> State {
    let state = binding.binding.state(&stream.stream, &client.client);
    if state == State::Active
        && (stream.invalidated || crate::application::polling::require_idle(client).is_err())
    {
        binding.binding.revoke();
        State::Revoked
    } else {
        state
    }
}
/// Bind one original mapping to one active guarded stream/schema/idle association. No I/O.
/// All source/mapping owners must remain active. Identical replacement owners do not match.
/// Cancellation/deadline or copy/quota refusal preserves out. Configured copy work is admitted
/// before later polling; foreign client/stream checks never consume the original binding.
/// # Safety
/// Distinct live mapping/stream/client and aligned writable out outside owned storage; callbacks
/// externally serialized/non-reentrant/non-unwinding. No concurrent destruction or mutation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_physical_bind(
    mapping: *mut OpenIec61850SclPhysicalMapping,
    stream: *mut OpenIec61850SclMulticastStream,
    client: *mut OpenIec61850IedClient,
    ingress: u32,
    timeout_ms: u32,
    out: *mut *mut OpenIec61850SclPhysicalBinding,
) -> i32 {
    boundary(|| {
        distinct(mapping, stream)?;
        distinct(mapping, client)?;
        distinct(stream, client)?;
        scalar(mapping, out)?;
        scalar(stream, out)?;
        scalar(client, out)?;
        if !(1..=60000).contains(&timeout_ms) {
            return Err(ARG);
        }
        let ingress = match ingress {
            1 => openiec61850_server::multicast::SclPhysicalIngress::CallerDeclaredCurrent,
            0 | 2 => return Err(STATE),
            _ => return Err(ARG),
        };
        let mapping = unsafe { handle(mapping)? };
        let stream = unsafe { handle(stream)? };
        let client = unsafe { handle(client)? };
        if stream.invalidated || crate::application::polling::require_idle(client).is_err() {
            return Err(STATE);
        }
        let limits = mapping.mapping.limits();
        let rows = mapping.mapping.definitions().len();
        let bytes = rows.saturating_mul(
            std::mem::size_of::<openiec61850_mms::iec_values::measurement::Assessment>()
                + std::mem::size_of::<OpenIec61850SclPhysicalMeasurement>(),
        );
        if bytes > limits.max_bytes
            || bytes.saturating_add(rows.saturating_mul(256)) > limits.max_work_units
        {
            return Err(crate::OPENIEC61850_STATUS_RESOURCE_LIMIT);
        }
        let end = crate::application::deadline(&client.clock, timeout_ms)?;
        let binding = mapping
            .mapping
            .bind(
                &stream.stream,
                &client.client,
                ingress,
                OperationContext::new(end, &client.clock, client.cancellation.as_ref()),
            )
            .map_err(|error| match error {
                Error::Stopped(OperationStop::Cancelled) => crate::OPENIEC61850_STATUS_CANCELLED,
                Error::Stopped(_) => crate::OPENIEC61850_STATUS_OPERATION_FAILED,
                _ => STATE,
            })?;
        unsafe {
            out.write(Box::into_raw(Box::new(OpenIec61850SclPhysicalBinding {
                binding,
                max_bytes: limits.max_bytes,
            })));
        }
        Ok(())
    })
}
/// Copy local applicability and historical source summary without I/O. Same-owner invalidation
/// is irreversible. Wrong stream/client leaves the original binding usable.
/// # Safety
/// Distinct live binding/stream/client and aligned writable disjoint out; no concurrent mutation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_physical_binding_info(
    binding: *mut OpenIec61850SclPhysicalBinding,
    stream: *mut OpenIec61850SclMulticastStream,
    client: *mut OpenIec61850IedClient,
    out: *mut OpenIec61850SclPhysicalBindingInfo,
) -> i32 {
    boundary(|| {
        distinct(binding, stream)?;
        distinct(binding, client)?;
        distinct(stream, client)?;
        scalar(binding, out)?;
        scalar(stream, out)?;
        scalar(client, out)?;
        let binding = unsafe { handle(binding)? };
        let stream = unsafe { handle(stream)? };
        let client = unsafe { handle(client)? };
        unsafe {
            out.write(OpenIec61850SclPhysicalBindingInfo {
                state: current(binding, stream, client) as u32,
                measurements: binding.binding.definitions().len(),
                ingress: binding.binding.ingress() as u32,
                configuration_revision: binding.binding.configuration_revision(),
            });
        }
        Ok(())
    })
}
/// Copy historical definition after mapping/source retirement. Success grants no current authority.
/// # Safety
/// Live binding and aligned writable output outside owned storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_physical_binding_definition(
    binding: *mut OpenIec61850SclPhysicalBinding,
    index: usize,
    out: *mut OpenIec61850SclPhysicalDefinition,
) -> i32 {
    boundary(|| {
        scalar(binding, out)?;
        let binding = unsafe { handle(binding)? };
        let row = binding.binding.definitions().get(index).ok_or(ARG)?;
        unsafe {
            let mut copied = definition(row, binding.binding.configuration_revision());
            if binding
                .binding
                .parameters()
                .iter()
                .any(|p| p.measurement == index)
            {
                copied.metadata_origin = 2;
            }
            out.write(copied);
        }
        Ok(())
    })
}
/// Revoke this receipt and all Rust clones; no I/O or freeing.
/// # Safety
/// Exclusive live binding, outside callbacks.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_physical_binding_revoke(
    binding: *mut OpenIec61850SclPhysicalBinding,
) -> i32 {
    boundary(|| {
        unsafe { handle(binding)? }.binding.revoke();
        Ok(())
    })
}
/// Release the binding handle. Mapping/source owners have independent lifetimes and revocation.
/// # Safety
/// Null or exclusive unreleased binding outside callbacks.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_physical_binding_destroy(
    binding: *mut OpenIec61850SclPhysicalBinding,
) {
    if !binding.is_null() && binding.is_aligned() {
        drop(unsafe { Box::from_raw(binding) });
    }
}
/// Copy byte-exact original XML retained by a historical receipt, including after mapping/source
/// owner destruction. Common control and atomic sizing rules match physical_mapping_source.
/// Reading history grants no current source/physical authority.
/// # Safety
/// Live binding/token and disjoint writable buffer/required/info outside all owned allocations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_physical_binding_source(
    binding: *mut OpenIec61850SclPhysicalBinding,
    control: OpenIec61850SclEngineeringOperation,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
    info: *mut OpenIec61850SclPhysicalInfo,
) -> i32 {
    unsafe {
        source_copy(
            binding,
            control,
            buffer,
            capacity,
            required,
            info,
            |value| value.binding.document().original(),
        )
    }
}
/// Check original owners before I/O, poll the same guarded Rust stream and publish a complete
/// physical batch. No Writes/automatic readmission or raw runtime bypass. Wrong-owner refusal
/// leaves correct binding usable. Stop/quota/projection prevents every user measurement callback;
/// subscriber counters do not advance. User backpressure uses the original stream behavior.
/// Already admitted callbacks may finish during concurrent retirement. Source/model/mapping
/// replacement requires retiring/dropping its old sole owner and a new mapping/binding.
/// # Safety
/// Distinct exclusive live binding/stream/client; receiver/clock/transport/delivery callbacks live,
/// bounded, serialized and non-reentrant/non-unwinding. Never free handles from any callback.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_lines,
    reason = "one guarded Rust poll and complete copied C batch preserve original callback atomicity"
)]
pub unsafe extern "C" fn openiec61850_scl_physical_poll(
    binding: *mut OpenIec61850SclPhysicalBinding,
    stream: *mut OpenIec61850SclMulticastStream,
    client: *mut OpenIec61850IedClient,
    timeout_ms: u32,
    callback: OpenIec61850SclPhysicalCallback,
    context: *mut c_void,
) -> i32 {
    boundary(|| {
        distinct(binding, stream)?;
        distinct(binding, client)?;
        distinct(stream, client)?;
        if !(1..=60000).contains(&timeout_ms) {
            return Err(ARG);
        }
        let callback = callback.ok_or(ARG)?;
        let binding = unsafe { handle(binding)? };
        let stream = unsafe { handle(stream)? };
        let client = unsafe { handle(client)? };
        if current(binding, stream, client) != State::Active {
            return Err(STATE);
        }
        let end = crate::application::deadline(&client.clock, timeout_ms)?;
        let mut failure = None;
        let operation = OperationContext::new(end, &client.clock, client.cancellation.as_ref());
        let result = binding.binding.poll(
            &mut stream.stream,
            &mut client.client,
            operation,
            |delivery| {
                let (metadata, rows, report) = match delivery {
                    Delivery::Expired => (
                        OpenIec61850SclPhysicalMetadata {
                            kind: 3,
                            sample_sync: -1,
                            ..Default::default()
                        },
                        Vec::new(),
                        &[][..],
                    ),
                    Delivery::InformationReport(report) => {
                        return unsafe {
                            callback(
                                context,
                                OpenIec61850SclPhysicalMetadata {
                                    kind: 4,
                                    sample_sync: -1,
                                    ..Default::default()
                                },
                                ptr::null(),
                                0,
                                OpenIec61850Bytes {
                                    data: report.encoded().as_ptr(),
                                    length: report.encoded().len(),
                                },
                            )
                        } == 1;
                    }
                    Delivery::Measurements {
                        metadata,
                        assessments,
                        ..
                    } => {
                        if assessments.len().saturating_mul(std::mem::size_of::<
                            OpenIec61850SclPhysicalMeasurement,
                        >()) > binding.max_bytes
                        {
                            failure = Some(crate::OPENIEC61850_STATUS_RESOURCE_LIMIT);
                            return false;
                        }
                        let rows = assessments
                            .into_iter()
                            .enumerate()
                            .map(|(measurement, assessment)| {
                                operation.checkpoint().map_err(|stop| {
                                    if stop == OperationStop::Cancelled {
                                        crate::OPENIEC61850_STATUS_CANCELLED
                                    } else {
                                        crate::OPENIEC61850_STATUS_OPERATION_FAILED
                                    }
                                })?;
                                Ok(OpenIec61850SclPhysicalMeasurement {
                                    measurement,
                                    assessment: crate::iec_values::copied_measurement(assessment),
                                })
                            })
                            .collect::<Result<Vec<_>, i32>>();
                        let rows = match rows {
                            Ok(rows) => rows,
                            Err(error) => {
                                failure = Some(error);
                                return false;
                            }
                        };
                        if let Err(stop) = operation.checkpoint() {
                            failure = Some(if stop == OperationStop::Cancelled {
                                crate::OPENIEC61850_STATUS_CANCELLED
                            } else {
                                crate::OPENIEC61850_STATUS_OPERATION_FAILED
                            });
                            return false;
                        }
                        if !binding.binding.owners_current() {
                            failure = Some(STATE);
                            return false;
                        }
                        let metadata = OpenIec61850SclPhysicalMetadata {
                            kind: metadata.kind,
                            ingress: metadata.ingress as u32,
                            count: metadata.count,
                            sequence_number: metadata.sequence_number,
                            configuration_revision: metadata.configuration_revision,
                            time_allowed_to_live_ms: metadata.time_allowed_to_live_ms,
                            flags: metadata.flags,
                            sample_sync: metadata.sample_sync.map_or(-1, i32::from),
                            packet_time: metadata.packet_time.unwrap_or([0; 8]),
                            has_packet_time: u32::from(metadata.packet_time.is_some()),
                        };
                        (metadata, rows, &[][..])
                    }
                };
                (unsafe {
                    callback(
                        context,
                        metadata,
                        rows.as_ptr(),
                        rows.len(),
                        OpenIec61850Bytes {
                            data: report.as_ptr(),
                            length: report.len(),
                        },
                    )
                }) == 1
            },
        );
        if let Some(error) = failure {
            return Err(error);
        }
        match result {
            Ok(_) => Ok(()),
            Err(PollError::Limit) => Err(crate::OPENIEC61850_STATUS_RESOURCE_LIMIT),
            Err(
                PollError::Stopped(OperationStop::Cancelled)
                | PollError::Stream(StreamError::Stopped(OperationStop::Cancelled)),
            ) => Err(crate::OPENIEC61850_STATUS_CANCELLED),
            Err(PollError::Stream(StreamError::Mms(error))) => {
                Err(client.failure.record(error.into()))
            }
            Err(PollError::Stopped(_) | PollError::Stream(StreamError::Stopped(_))) => {
                Err(crate::OPENIEC61850_STATUS_OPERATION_FAILED)
            }
            Err(_) => Err(STATE),
        }
    })
}

/// Copy historical path-array evidence retained by the original binding, including after source
/// or mapping retirement. Same row/step semantics as physical_mapping_array_projection.
/// Invalid row/step preserves out; this getter grants no current stream/association authority.
/// # Safety
/// Live binding and aligned writable output outside owned storage, externally serialized.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_physical_binding_array_projection(
    binding: *mut OpenIec61850SclPhysicalBinding,
    row: usize,
    step: usize,
    out: *mut crate::OpenIec61850SclArrayProjection,
) -> i32 {
    boundary(|| {
        scalar(binding, out)?;
        let binding = unsafe { handle(binding)? };
        let input = binding.binding.inputs().get(row).ok_or(ARG)?;
        let value = crate::application::scl_inputs::describe_array(input, step)?;
        unsafe {
            out.write(value);
        }
        Ok(())
    })
}
