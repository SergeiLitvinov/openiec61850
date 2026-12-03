//! Shared immutable RCB configuration, checked payloads and scalar acknowledgement profiles.
use super::{
    BrcbAttribute, CallerBrcbConfig, CallerBrcbStart, CallerRcbAttribute, CallerRcbError,
    CallerRcbLifecycle, CallerRcbLifecycleError, CallerRcbPhase, CallerRcbPolicy,
    CallerRcbReference, CallerRcbValue, CallerUrcbConfig, ReportClass, UrcbAttribute,
};
use crate::{
    BitString,
    data::BorrowedData,
    runner::BorrowedMmsResponseValue,
    variable_access::{BorrowedAccessResult, WriteResult},
};
fn common_attribute(policy: CallerRcbPolicy, attribute: UrcbAttribute) -> CallerRcbAttribute {
    match policy {
        CallerRcbPolicy::Unbuffered => CallerRcbAttribute::Unbuffered(attribute),
        CallerRcbPolicy::Buffered { .. } => {
            CallerRcbAttribute::Buffered(BrcbAttribute::Common(attribute))
        }
    }
}
/// Validate every intended text and complete mapped suffix before any mutation.
/// The binding supplies its real item workspace capacity and identifier budget.
/// # Errors
/// Class/profile/value/reference/workspace failure; no output or transport is modified.
pub fn validate_rcb_configuration(
    reference: CallerRcbReference<'_>,
    config: CallerUrcbConfig<'_>,
    buffered: Option<CallerBrcbConfig<'_>>,
    maximum_identifier: usize,
    item_capacity: usize,
) -> Result<(), CallerRcbError> {
    validate_configuration(
        reference,
        config,
        buffered,
        maximum_identifier,
        item_capacity,
        false,
    )
}

// Explicit compatibility for the existing owned blocking setters; not the caller-memory profile.
#[cfg(feature = "alloc")]
pub(crate) fn validate_rcb_configuration_legacy(
    reference: CallerRcbReference<'_>,
    config: CallerUrcbConfig<'_>,
    buffered: Option<CallerBrcbConfig<'_>>,
    maximum_identifier: usize,
    item_capacity: usize,
) -> Result<(), CallerRcbError> {
    validate_configuration(
        reference,
        config,
        buffered,
        maximum_identifier,
        item_capacity,
        true,
    )
}
fn validate_configuration(
    reference: CallerRcbReference<'_>,
    config: CallerUrcbConfig<'_>,
    buffered: Option<CallerBrcbConfig<'_>>,
    maximum_identifier: usize,
    item_capacity: usize,
    allow_empty: bool,
) -> Result<(), CallerRcbError> {
    let mapped = |a| {
        if buffered.is_some() {
            CallerRcbAttribute::Buffered(BrcbAttribute::Common(a))
        } else {
            CallerRcbAttribute::Unbuffered(a)
        }
    };
    let class = if buffered.is_some() {
        ReportClass::Buffered
    } else {
        ReportClass::Unbuffered
    };
    if reference.class() != class {
        return Err(CallerRcbError::WrongClass);
    }
    for (attribute, text) in [
        (UrcbAttribute::ReportId, config.report_id),
        (UrcbAttribute::DataSet, config.data_set),
    ] {
        if text.is_empty() && !allow_empty {
            return Err(CallerRcbError::InvalidValue);
        }
        CallerRcbValue::write(
            mapped(attribute),
            BorrowedData::VisibleString(text.as_bytes()),
        )?;
    }
    // Preflight every complete mapped suffix in independent local scratch,
    // including the actual IED workspace capacity, before reserving remotely.
    let mut item = [0u8; 64];
    let capacity = item_capacity.min(item.len());
    for attribute in [
        UrcbAttribute::ReportEnabled,
        UrcbAttribute::Reserved,
        UrcbAttribute::DataSet,
        UrcbAttribute::ReportId,
        UrcbAttribute::OptionalFields,
        UrcbAttribute::TriggerOptions,
        UrcbAttribute::BufferTime,
        UrcbAttribute::IntegrityPeriod,
        UrcbAttribute::GeneralInterrogation,
    ] {
        if buffered.is_some() && attribute == UrcbAttribute::Reserved {
            continue;
        }
        reference.attribute_into(mapped(attribute), maximum_identifier, &mut item[..capacity])?;
    }
    if let Some(b) = buffered {
        if b.reservation_seconds
            .is_some_and(|seconds| seconds == 0 || seconds < -1)
        {
            return Err(CallerRcbError::InvalidValue);
        }
        for attribute in [
            b.reservation_seconds
                .map(|_| BrcbAttribute::ReservationTime),
            matches!(b.start, CallerBrcbStart::Resume(_)).then_some(BrcbAttribute::EntryId),
            matches!(b.start, CallerBrcbStart::Fresh { purge: true })
                .then_some(BrcbAttribute::PurgeBuffer),
        ]
        .into_iter()
        .flatten()
        {
            reference.attribute_into(
                CallerRcbAttribute::Buffered(attribute),
                maximum_identifier,
                &mut item[..capacity],
            )?;
        }
    }
    Ok(())
}
fn configuration_attribute(lifecycle: &CallerRcbLifecycle) -> Option<UrcbAttribute> {
    use CallerRcbPhase as P;
    Some(match lifecycle.phase() {
        P::DataSet => UrcbAttribute::DataSet,
        P::ReportId => UrcbAttribute::ReportId,
        P::Options => UrcbAttribute::OptionalFields,
        P::Triggers => UrcbAttribute::TriggerOptions,
        P::BufferTime => UrcbAttribute::BufferTime,
        P::IntegrityPeriod => UrcbAttribute::IntegrityPeriod,
        _ => return None,
    })
}

/// Canonical current attribute for an already preflighted lifecycle step.
/// # Errors
/// Active/complete/failed or unsupported phase.
pub fn planned_rcb_attribute(
    lifecycle: &CallerRcbLifecycle,
) -> Result<CallerRcbAttribute, CallerRcbError> {
    use CallerRcbPhase as P;
    if matches!(lifecycle.policy(), CallerRcbPolicy::Buffered { .. }) {
        let special = match lifecycle.phase() {
            P::Reserve | P::Release => Some(BrcbAttribute::ReservationTime),
            P::EntryId => Some(BrcbAttribute::EntryId),
            P::PurgeBuffer => Some(BrcbAttribute::PurgeBuffer),
            _ => None,
        };
        if let Some(a) = special {
            return Ok(CallerRcbAttribute::Buffered(a));
        }
    }
    let a = match lifecycle.phase() {
        P::ReadEnabled | P::Enable | P::Disable => UrcbAttribute::ReportEnabled,
        P::ReadReserved | P::Reserve | P::Release => UrcbAttribute::Reserved,
        P::GeneralInterrogation => UrcbAttribute::GeneralInterrogation,
        _ => configuration_attribute(lifecycle).ok_or(CallerRcbError::InvalidValue)?,
    };
    Ok(common_attribute(lifecycle.policy(), a))
}
/// Build one checked immutable Write value. Bindings retain configuration through the lifecycle.
/// Scratch retains optional/trigger bits only until synchronous request encoding.
/// # Errors
/// Read/inactive phase, mismatched immutable buffered policy or invalid scalar configuration.
pub fn planned_rcb_value<'a>(
    lifecycle: &'a CallerRcbLifecycle,
    config: CallerUrcbConfig<'a>,
    buffered: Option<&'a CallerBrcbConfig<'a>>,
    scratch: &'a mut [u8; 3],
) -> Result<CallerRcbValue<'a>, CallerRcbError> {
    use CallerRcbPhase as P;
    let policy = buffered.map_or(CallerRcbPolicy::Unbuffered, |b| CallerRcbPolicy::Buffered {
        reservation: b.reservation_seconds.is_some(),
        start: b.start,
    });
    if lifecycle.reading() || lifecycle.policy() != policy {
        return Err(CallerRcbError::InvalidValue);
    }
    scratch[..2].copy_from_slice(&config.options.wire_bytes());
    scratch[2] = config.triggers.wire_byte();
    let options = &scratch[..2];
    let triggers = &scratch[2..];
    let (attribute, data) = match (lifecycle.phase(), buffered) {
        (P::Reserve, Some(b)) => (
            CallerRcbAttribute::Buffered(BrcbAttribute::ReservationTime),
            BorrowedData::Integer(i64::from(
                b.reservation_seconds.ok_or(CallerRcbError::InvalidValue)?,
            )),
        ),
        (P::Release, Some(_)) => (
            CallerRcbAttribute::Buffered(BrcbAttribute::ReservationTime),
            BorrowedData::Integer(0),
        ),
        (P::EntryId, Some(b)) => (
            CallerRcbAttribute::Buffered(BrcbAttribute::EntryId),
            match &b.start {
                CallerBrcbStart::Resume(entry) => BorrowedData::OctetString(entry),
                CallerBrcbStart::Fresh { .. } => {
                    return Err(CallerRcbError::InvalidValue);
                }
            },
        ),
        (P::PurgeBuffer, Some(_)) => (
            CallerRcbAttribute::Buffered(BrcbAttribute::PurgeBuffer),
            BorrowedData::Boolean(true),
        ),
        _ => {
            let (attribute, data) = match lifecycle.phase() {
                P::Reserve => (UrcbAttribute::Reserved, BorrowedData::Boolean(true)),
                P::DataSet => (
                    UrcbAttribute::DataSet,
                    BorrowedData::VisibleString(config.data_set.as_bytes()),
                ),
                P::ReportId => (
                    UrcbAttribute::ReportId,
                    BorrowedData::VisibleString(config.report_id.as_bytes()),
                ),
                P::Options => (
                    UrcbAttribute::OptionalFields,
                    BorrowedData::BitString(BitString {
                        unused_bits: 6,
                        bytes: options,
                    }),
                ),
                P::Triggers => (
                    UrcbAttribute::TriggerOptions,
                    BorrowedData::BitString(BitString {
                        unused_bits: 2,
                        bytes: triggers,
                    }),
                ),
                P::BufferTime => (
                    UrcbAttribute::BufferTime,
                    BorrowedData::Unsigned(u64::from(config.buffer_time)),
                ),
                P::IntegrityPeriod => (
                    UrcbAttribute::IntegrityPeriod,
                    BorrowedData::Unsigned(u64::from(config.integrity_period)),
                ),
                P::Enable => (UrcbAttribute::ReportEnabled, BorrowedData::Boolean(true)),
                P::GeneralInterrogation => (
                    UrcbAttribute::GeneralInterrogation,
                    BorrowedData::Boolean(true),
                ),
                P::Disable => (UrcbAttribute::ReportEnabled, BorrowedData::Boolean(false)),
                P::Release => (UrcbAttribute::Reserved, BorrowedData::Boolean(false)),
                _ => return Err(CallerRcbError::InvalidValue),
            };
            (common_attribute(lifecycle.policy(), attribute), data)
        }
    };

    CallerRcbValue::write(attribute, data)
}
/// Validate exactly one scalar outcome against the immutable intended configuration.
/// Bindings check original ID/service and full PDU before retiring; this helper does not retire.
/// # Errors
/// Negative/denied/already active, wrong shape or mismatched resume configuration.
pub fn validate_rcb_ack<E>(
    lifecycle: &CallerRcbLifecycle,
    expected_config: CallerUrcbConfig<'_>,
    response: BorrowedMmsResponseValue<'_>,
) -> Result<(), CallerRcbLifecycleError<E>> {
    use CallerRcbPhase as P;
    let verifying = lifecycle.verifying_configuration();
    let configuration_attribute = configuration_attribute(lifecycle);
    match response {
        BorrowedMmsResponseValue::Negative(_) => Err(CallerRcbLifecycleError::Negative),
        BorrowedMmsResponseValue::Read(values)
            if values.len() == 1
                && (matches!(lifecycle.phase(), P::ReadEnabled | P::ReadReserved) || verifying) =>
        {
            if verifying {
                return match values.iter().next() {
                    Some(BorrowedAccessResult::Failure(code)) => {
                        Err(CallerRcbLifecycleError::Denied(code))
                    }
                    Some(BorrowedAccessResult::Success(value)) => {
                        let attribute =
                            configuration_attribute.ok_or(CallerRcbLifecycleError::Response)?;
                        if configuration_matches(expected_config, attribute, value) {
                            Ok(())
                        } else {
                            Err(CallerRcbLifecycleError::ConfigurationMismatch)
                        }
                    }
                    _ => Err(CallerRcbLifecycleError::Response),
                };
            }
            match values.iter().next() {
                Some(BorrowedAccessResult::Success(BorrowedData::Boolean(false))) => Ok(()),
                Some(BorrowedAccessResult::Success(BorrowedData::Boolean(true))) => {
                    Err(CallerRcbLifecycleError::AlreadyActive)
                }
                Some(BorrowedAccessResult::Failure(code)) => {
                    Err(CallerRcbLifecycleError::Denied(code))
                }
                _ => Err(CallerRcbLifecycleError::Response),
            }
        }
        BorrowedMmsResponseValue::Write(values)
            if values.len() == 1
                && !matches!(lifecycle.phase(), P::ReadEnabled | P::ReadReserved)
                && !verifying =>
        {
            match values.iter().next() {
                Some(WriteResult::Success) => Ok(()),
                Some(WriteResult::Failure(code)) => Err(CallerRcbLifecycleError::Denied(code)),
                _ => Err(CallerRcbLifecycleError::Response),
            }
        }
        _ => Err(CallerRcbLifecycleError::Response),
    }
}
fn configuration_matches(
    config: CallerUrcbConfig<'_>,
    attribute: UrcbAttribute,
    value: BorrowedData<'_>,
) -> bool {
    match (attribute, value) {
        (UrcbAttribute::ReportId, BorrowedData::VisibleString(bytes)) => {
            bytes == config.report_id.as_bytes()
        }
        (UrcbAttribute::DataSet, BorrowedData::VisibleString(bytes)) => {
            bytes == config.data_set.as_bytes()
        }
        (UrcbAttribute::OptionalFields, BorrowedData::BitString(bits)) => {
            bits.unused_bits == 6 && bits.bytes == config.options.wire_bytes()
        }
        (UrcbAttribute::TriggerOptions, BorrowedData::BitString(bits)) => {
            bits.unused_bits == 2 && bits.bytes == [config.triggers.wire_byte()]
        }
        (UrcbAttribute::BufferTime, BorrowedData::Unsigned(value)) => {
            value == u64::from(config.buffer_time)
        }
        (UrcbAttribute::IntegrityPeriod, BorrowedData::Unsigned(value)) => {
            value == u64::from(config.integrity_period)
        }
        _ => false,
    }
}
