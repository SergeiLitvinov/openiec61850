//! Explicit buffered setup/resume and release through the common Rust continuation.
use super::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE, OpenIec61850Bytes,
    OpenIec61850IedClient, boundary, deadline, handle, rcb::OpenIec61850RcbAddress, text,
};
use openiec61850_mms::{
    client::rcb::{ReportOptions, TriggerOptions, UrcbValue},
    ied::{
        brcb::{BrcbReference, BrcbValue},
        reports::UrcbSubscriptionConfig,
    },
};
/// Intended BRCB configuration. Flags/bytes are explicit IEC wire bits, no API integer masks.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850BrcbSubscriptionConfig {
    /// Exact wire data-set reference, up to 129 bytes.
    pub data_set: OpenIec61850Bytes,
    /// Intended report identity, up to 129 bytes.
    pub report_id: OpenIec61850Bytes,
    /// Ten meaningful OptFlds bits in two octets, reserved/padding bits zero.
    pub optional_fields: [u8; 2],
    /// Six meaningful TrgOps bits in one octet, reserved/padding bits zero.
    pub trigger_options: u8,
    /// Buffer time in milliseconds.
    pub buffer_time_ms: u32,
    /// Integrity period in milliseconds.
    pub integrity_period_ms: u32,
    /// 0=no ResvTms access, 1=explicit reservation. No availability inference.
    pub reserve: u8,
    /// -1 or positive seconds when reserve=1; must be zero when reserve=0.
    pub reservation_seconds: i16,
    /// 0=fresh configuration, 1=verify existing configuration before EntryID resume.
    pub resume: u8,
    /// Exact resume identity; ignored when resume=0. No automatic purge/GI/reconnect.
    pub entry_id: [u8; 8],
}
/// Queue inactive-state verification without I/O, operation=12. Requires buffered=1
/// and an installed report sink. Resume verifies all configuration before mutation;
/// fresh setup writes it. Reservation, EntryID and enable each require acknowledgement.
/// Complete publishes local session ownership once, with empty client_result.
/// Failures after a mutation is queued disconnect with uncertain remote state and
/// possibly retained buffered reservation; no hidden rollback, purge or retry.
/// Explicit release uses begin_brcb_release, or destroy/close the client to discard it.
/// # Safety
/// Exclusive live client; readable configuration/address spans, copied before return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_brcb_subscription(
    client: *mut OpenIec61850IedClient,
    rcb: OpenIec61850RcbAddress,
    config: OpenIec61850BrcbSubscriptionConfig,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        if rcb.buffered != 1
            || config.reserve > 1
            || config.resume > 1
            || (config.reserve == 0 && config.reservation_seconds != 0)
            || (config.reserve == 1
                && (config.reservation_seconds == 0 || config.reservation_seconds < -1))
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let (domain, ln, name) = unsafe { super::rcb::address(rcb)? };
        let reference = BrcbReference::new(&domain, &ln, &name)
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let options = ReportOptions::from_wire(config.optional_fields)
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let triggers = TriggerOptions::from_wire(config.trigger_options)
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let subscription = UrcbSubscriptionConfig {
            data_set: unsafe { text(config.data_set, 129)? },
            report_id: unsafe { text(config.report_id, 129)? },
            optional_fields: options,
            trigger_options: triggers,
            buffer_time_ms: config.buffer_time_ms,
            integrity_period_ms: config.integrity_period_ms,
        };
        for value in [
            UrcbValue::DataSet(subscription.data_set.clone()),
            UrcbValue::ReportId(subscription.report_id.clone()),
        ] {
            BrcbValue::Common(value)
                .as_write()
                .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        }
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        if client.report.is_none()
            || client.brcb_session.is_some()
            || client.scl_urcb_session.is_some()
        {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        let end = deadline(&client.clock, timeout_ms)?;
        super::polling::checkpoint(client, end)?;
        let continuation = client
            .client
            .begin_brcb_subscription(
                &reference,
                subscription,
                (config.reserve == 1).then_some(config.reservation_seconds),
                (config.resume == 1).then_some(config.entry_id),
                end,
            )
            .map_err(|error| client.failure.record(error))?;
        super::polling::register(client, 12, continuation.initial_invoke_id(), end);
        client.brcb_lifecycle = Some(continuation);
        Ok(())
    })
}
/// Queue disable and release the reservation acquired by this successful subscription,
/// operation=13, without I/O. An absent/inactive local session is invalid state.
/// Acknowledgement is not buffer purge; failure disconnects without replay/rollback.
/// # Safety
/// Exclusive live client; report sink/callback contexts remain live until completion.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_brcb_release(
    client: *mut OpenIec61850IedClient,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        super::polling::checkpoint(client, end)?;
        let mut session = client
            .brcb_session
            .take()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let continuation = match session.begin_release(&mut client.client, end) {
            Ok(value) => value,
            Err(error) => {
                client.brcb_session = Some(session);
                return Err(client.failure.record(error));
            }
        };
        super::polling::register(client, 13, continuation.initial_invoke_id(), end);
        client.brcb_lifecycle = Some(continuation);
        Ok(())
    })
}
