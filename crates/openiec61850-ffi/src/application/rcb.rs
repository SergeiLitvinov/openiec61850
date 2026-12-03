//! Explicit RP/BR control-block addresses; data FunctionalConstraint is not used for RCB names.
use super::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_MALFORMED_INPUT, OpenIec61850Bytes,
    OpenIec61850IedClient, OperationContext, blocking, boundary, bytes, deadline, decode_data,
    encode_data, handle, text,
};
use openiec61850_mms::{
    client::rcb::{UrcbAttribute, UrcbReference, UrcbValue},
    ied::brcb::{BrcbAttribute, BrcbReference, BrcbValue},
    runner::OwnedData,
};
/// Exact control-block components; RP/BR is selected independently of data-object FC parsing.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850RcbAddress {
    /// Exact MMS domain.
    pub domain: OpenIec61850Bytes,
    /// Logical-node instance.
    pub logical_node: OpenIec61850Bytes,
    /// Report-control instance name.
    pub name: OpenIec61850Bytes,
    /// 0=URCB/RP,1=BRCB/BR.
    pub buffered: u8,
}
pub(super) unsafe fn address(
    value: OpenIec61850RcbAddress,
) -> Result<(String, String, String), i32> {
    if value.buffered > 1 {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    Ok((
        unsafe { text(value.domain, 64)? },
        unsafe { text(value.logical_node, 64)? },
        unsafe { text(value.name, 64)? },
    ))
}
fn common(name: &str) -> Result<UrcbAttribute, i32> {
    Ok(match name {
        "RptID" => UrcbAttribute::ReportId,
        "RptEna" => UrcbAttribute::ReportEnabled,
        "Resv" => UrcbAttribute::Reserved,
        "DatSet" => UrcbAttribute::DataSet,
        "ConfRev" => UrcbAttribute::ConfigurationRevision,
        "OptFlds" => UrcbAttribute::OptionalFields,
        "BufTm" => UrcbAttribute::BufferTime,
        "SqNum" => UrcbAttribute::SequenceNumber,
        "TrgOps" => UrcbAttribute::TriggerOptions,
        "IntgPd" => UrcbAttribute::IntegrityPeriod,
        "GI" => UrcbAttribute::GeneralInterrogation,
        _ => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
    })
}
fn buffered(name: &str) -> Result<BrcbAttribute, i32> {
    Ok(match name {
        "SqNum" => BrcbAttribute::SequenceNumber,
        "EntryID" => BrcbAttribute::EntryId,
        "TimeofEntry" | "TimeOfEntry" => BrcbAttribute::TimeOfEntry,
        "PurgeBuf" => BrcbAttribute::PurgeBuffer,
        "ResvTms" => BrcbAttribute::ReservationTime,
        "Owner" => BrcbAttribute::Owner,
        "Resv" => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
        _ => BrcbAttribute::Common(common(name)?),
    })
}
/// Queue a typed BRCB Read without I/O; poll_event completes operation=2.
/// Requires buffered=1. Successful BER results have validated buffered field widths.
/// Optional fields are requested explicitly; no reservation or recovery is implied.
/// # Safety
/// Exclusive live client; readable disjoint address/attribute spans.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_brcb_read(
    client: *mut OpenIec61850IedClient,
    rcb: OpenIec61850RcbAddress,
    attribute: OpenIec61850Bytes,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        if rcb.buffered != 1 {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let (domain, ln, name) = unsafe { address(rcb)? };
        let reference = BrcbReference::new(&domain, &ln, &name)
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let attribute = buffered(&unsafe { text(attribute, 32)? })?;
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        super::polling::checkpoint(client, end)?;
        let id = client
            .client
            .begin_brcb_read(&reference, attribute, end)
            .map_err(|error| client.failure.record(error))?;
        super::polling::register_brcb_read(client, id, attribute, end);
        Ok(())
    })
}
/// Queue a typed BRCB Write without I/O; poll_event completes operation=3.
/// Requires buffered=1. Reservation, EntryID resume, purge and enable are explicit.
/// Install the report sink before enabling or requesting GI; acknowledgement is
/// not report delivery. Failed/expired writes must not be automatically replayed.
/// # Safety
/// Exclusive live client; readable disjoint address/attribute/BER value spans.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_brcb_write(
    client: *mut OpenIec61850IedClient,
    rcb: OpenIec61850RcbAddress,
    attribute: OpenIec61850Bytes,
    value: OpenIec61850Bytes,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        if rcb.buffered != 1 {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let (domain, ln, name) = unsafe { address(rcb)? };
        let reference = BrcbReference::new(&domain, &ln, &name)
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let attribute = buffered(&unsafe { text(attribute, 32)? })?;
        let encoded = unsafe { bytes(value, 65000)? };
        let decoded = decode_data(&encoded).map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
        let value = BrcbValue::from_data(attribute, OwnedData::from_borrowed(&decoded))
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        value
            .as_write()
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        if matches!(
            value,
            BrcbValue::Common(
                UrcbValue::ReportEnabled(true) | UrcbValue::GeneralInterrogation(true)
            )
        ) && client.report.is_none()
        {
            return Err(super::OPENIEC61850_STATUS_INVALID_STATE);
        }
        let end = deadline(&client.clock, timeout_ms)?;
        super::polling::checkpoint(client, end)?;
        let id = client
            .client
            .begin_brcb_write(&reference, &value, end)
            .map_err(|error| client.failure.record(error))?;
        super::polling::register(client, 3, id, end);
        Ok(())
    })
}
fn data(value: BrcbValue) -> OwnedData {
    match value {
        BrcbValue::Common(v) => v.to_data(),
        BrcbValue::SequenceNumber(v) => OwnedData::Unsigned(u64::from(v)),
        BrcbValue::EntryId(v) => OwnedData::OctetString(v.to_vec()),
        BrcbValue::TimeOfEntry(v) => OwnedData::BinaryTime(v.to_vec()),
        BrcbValue::PurgeBuffer(v) => OwnedData::Boolean(v),
        BrcbValue::ReservationTime(v) => OwnedData::Integer(i64::from(v)),
        BrcbValue::Owner(v) => OwnedData::OctetString(v),
    }
}
/// Read one typed RCB attribute into the client's BER result slot. Buffer retries cause no I/O.
/// Optional attributes must be explicitly requested; no edition-dependent field is guessed.
/// # Safety
/// Exclusive client, valid readable address/attribute spans, no suspended control session.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_rcb_read(
    client: *mut OpenIec61850IedClient,
    rcb: OpenIec61850RcbAddress,
    attribute: OpenIec61850Bytes,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        let (domain, ln, name) = unsafe { address(rcb)? };
        let attribute = unsafe { text(attribute, 32)? };
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        client.failure.clear();
        client.result.clear();
        let context = OperationContext::new(end, &client.clock, client.cancellation.as_ref());
        let value = if rcb.buffered == 0 {
            let reference = UrcbReference::new(&domain, &ln, &name)
                .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
            blocking(
                &mut client.client,
                client.report,
                client.brcb_session.as_ref(),
            )?
            .read_urcb(&reference, common(&attribute)?, context)
            .map_err(|error| client.failure.record(error))?
            .to_data()
        } else {
            let reference = BrcbReference::new(&domain, &ln, &name)
                .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
            data(
                blocking(
                    &mut client.client,
                    client.report,
                    client.brcb_session.as_ref(),
                )?
                .read_brcb(&reference, buffered(&attribute)?, context)
                .map_err(|error| client.failure.record(error))?,
            )
        };
        encode_data(&value.as_borrowed(), &mut client.result)
            .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)
    })
}
/// Validate and write one RCB attribute. Purge, reserve, resume and GI are always explicit.
/// GI acknowledgement is not report delivery. Install report callbacks before RptEna/GI.
/// # Safety
/// Exclusive live client, readable spans. Timeout/cancellation may leave remote outcome unknown.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_rcb_write(
    client: *mut OpenIec61850IedClient,
    rcb: OpenIec61850RcbAddress,
    attribute: OpenIec61850Bytes,
    value: OpenIec61850Bytes,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        let (domain, ln, name) = unsafe { address(rcb)? };
        let attribute = unsafe { text(attribute, 32)? };
        let encoded = unsafe { bytes(value, 65000)? };
        let decoded = decode_data(&encoded).map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
        let value = OwnedData::from_borrowed(&decoded);
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        client.failure.clear();
        let context = OperationContext::new(end, &client.clock, client.cancellation.as_ref());
        if rcb.buffered == 0 {
            let reference = UrcbReference::new(&domain, &ln, &name)
                .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
            let value = UrcbValue::from_data(common(&attribute)?, value)
                .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
            blocking(
                &mut client.client,
                client.report,
                client.brcb_session.as_ref(),
            )?
            .write_urcb(&reference, &value, context)
            .map_err(|error| client.failure.record(error))
        } else {
            let reference = BrcbReference::new(&domain, &ln, &name)
                .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
            let value = match (buffered(&attribute)?, value) {
                (BrcbAttribute::Common(attribute), value) => BrcbValue::Common(
                    UrcbValue::from_data(attribute, value)
                        .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
                ),
                (BrcbAttribute::EntryId, OwnedData::OctetString(value)) => BrcbValue::EntryId(
                    value
                        .try_into()
                        .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
                ),
                (BrcbAttribute::PurgeBuffer, OwnedData::Boolean(value)) => {
                    BrcbValue::PurgeBuffer(value)
                }
                (BrcbAttribute::ReservationTime, OwnedData::Integer(value))
                    if (-1..=32767).contains(&value) =>
                {
                    BrcbValue::ReservationTime(
                        i16::try_from(value).map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
                    )
                }
                _ => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
            };
            blocking(
                &mut client.client,
                client.report,
                client.brcb_session.as_ref(),
            )?
            .write_brcb(&reference, &value, context)
            .map_err(|error| client.failure.record(error))
        }
    })
}

/// Queue a typed URCB attribute Read without I/O; poll_event completes operation=2.
/// Only buffered=0 is supported here. Result uses the ordinary BER result-copy API.
/// # Safety
/// Exclusive live client; readable disjoint address/attribute spans.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_urcb_read(
    client: *mut OpenIec61850IedClient,
    rcb: OpenIec61850RcbAddress,
    attribute: OpenIec61850Bytes,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        if rcb.buffered != 0 {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let (domain, ln, name) = unsafe { address(rcb)? };
        let reference = UrcbReference::new(&domain, &ln, &name)
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let attribute = common(&unsafe { text(attribute, 32)? })?;
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        super::polling::checkpoint(client, end)?;
        let id = client
            .client
            .mms_mut()
            .read_urcb(&reference, attribute, end)
            .map_err(|error| {
                client
                    .failure
                    .record(openiec61850_mms::ied::blocking::IedError::Client(error))
            })?;
        super::polling::register(client, 2, id, end);
        Ok(())
    })
}
/// Queue a validated URCB attribute Write without I/O; poll_event completes operation=3.
/// Only buffered=0; explicitly reserve, enable and request GI as separate operations.
/// Install the report sink before enabling. A GI acknowledgement is not report delivery.
/// # Safety
/// Exclusive live client; readable disjoint address/attribute/BER value spans.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_urcb_write(
    client: *mut OpenIec61850IedClient,
    rcb: OpenIec61850RcbAddress,
    attribute: OpenIec61850Bytes,
    value: OpenIec61850Bytes,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        if rcb.buffered != 0 {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let (domain, ln, name) = unsafe { address(rcb)? };
        let reference = UrcbReference::new(&domain, &ln, &name)
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let attribute = common(&unsafe { text(attribute, 32)? })?;
        let encoded = unsafe { bytes(value, 65000)? };
        let decoded = decode_data(&encoded).map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
        let value = UrcbValue::from_data(attribute, OwnedData::from_borrowed(&decoded))
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        super::polling::checkpoint(client, end)?;
        let id = client
            .client
            .mms_mut()
            .write_urcb(&reference, &value, end)
            .map_err(|error| {
                client
                    .failure
                    .record(openiec61850_mms::ied::blocking::IedError::Client(error))
            })?;
        super::polling::register(client, 3, id, end);
        Ok(())
    })
}
