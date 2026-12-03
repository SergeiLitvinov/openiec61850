//! Typed C SGCB operations with explicit edit and activation boundaries.
use super::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OpenIec61850Bytes, OpenIec61850IedClient,
    OperationContext, blocking, boundary, deadline, decode_data, handle, mem, ranges_overlap, text,
};
use openiec61850_mms::{
    ied::settings::{SettingGroupCommand, SettingGroupReference, SettingGroupStatus},
    runner::{OwnedData, ReadResult},
};
/// Snapshot of one SGCB read. Time and reservation availability remain explicit.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SettingGroupStatus {
    /// Nonzero group count.
    pub number_of_groups: u32,
    /// Active one-based group.
    pub active_group: u32,
    /// Selected group or zero.
    pub edit_group: u32,
    /// Boolean CnfEdit readback.
    pub confirm_edit: u8,
    /// Exact IEC UTC time.
    pub last_activation: [u8; 8],
    /// 1 if ResvTms was explicitly requested and returned.
    pub has_reservation: u8,
    /// ResvTms value when present.
    pub reservation_seconds: u32,
}
impl From<SettingGroupStatus> for OpenIec61850SettingGroupStatus {
    fn from(value: SettingGroupStatus) -> Self {
        Self {
            number_of_groups: value.number_of_groups,
            active_group: value.active_group,
            edit_group: value.edit_group,
            confirm_edit: u8::from(value.confirm_edit),
            last_activation: value.last_activation,
            has_reservation: u8::from(value.reservation_seconds.is_some()),
            reservation_seconds: value.reservation_seconds.unwrap_or(0),
        }
    }
}
pub(super) fn status_data(value: SettingGroupStatus) -> OwnedData {
    let mut fields = vec![
        OwnedData::Unsigned(u64::from(value.number_of_groups)),
        OwnedData::Unsigned(u64::from(value.active_group)),
        OwnedData::Unsigned(u64::from(value.edit_group)),
        OwnedData::Boolean(value.confirm_edit),
        OwnedData::UtcTime(value.last_activation.to_vec()),
    ];
    if let Some(seconds) = value.reservation_seconds {
        fields.push(OwnedData::Unsigned(u64::from(seconds)));
    }
    OwnedData::Structure(fields)
}
fn command(action: u32, group: u32) -> Result<SettingGroupCommand, i32> {
    Ok(match (action, group) {
        (1, 1..) => SettingGroupCommand::Activate(group),
        (2, 1..) => SettingGroupCommand::SelectEdit(group),
        (3, 0) => SettingGroupCommand::ConfirmEdit,
        (4, 0) => SettingGroupCommand::CancelEdit,
        _ => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
    })
}
/// Queue a five-field SGCB Read, optionally including ResvTms, without I/O.
/// Completion uses operation=2; successful result is a validated MMS Structure
/// in `NumOfSG,ActSG,EditSG,CnfEdit,LActTm[,ResvTms]` order. Result-copy calls do no I/O.
/// # Safety
/// Exclusive live client; readable reference span disjoint from its handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_setting_group_read(
    client: *mut OpenIec61850IedClient,
    name: OpenIec61850Bytes,
    include_reservation: u8,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        if include_reservation > 1 {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let reference = SettingGroupReference::parse(&unsafe { text(name, 259)? })
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        super::polling::checkpoint(client, end)?;
        let id = client
            .client
            .begin_setting_group_read(&reference, include_reservation == 1, end)
            .map_err(|error| client.failure.record(error))?;
        super::polling::register_setting_group_read(client, id, include_reservation == 1, end);
        Ok(())
    })
}
/// Queue one SGCB Write without I/O; completion uses operation=3.
/// action 1=activate,2=select edit,3=confirm,4=cancel; group is nonzero for 1/2,
/// zero for 3/4. No implicit activation, release, recovery or replay occurs.
/// SE values use the ordinary begin_read/write API between explicit commands.
/// # Safety
/// Exclusive live client; readable reference span disjoint from its handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_setting_group_command(
    client: *mut OpenIec61850IedClient,
    name: OpenIec61850Bytes,
    action: u32,
    group: u32,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        let command = command(action, group)?;
        let reference = SettingGroupReference::parse(&unsafe { text(name, 259)? })
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        super::polling::checkpoint(client, end)?;
        let id = client
            .client
            .begin_setting_group_command(&reference, command, end)
            .map_err(|error| client.failure.record(error))?;
        super::polling::register(client, 3, id, end);
        Ok(())
    })
}
/// Decode the retained BER result as SGCB status without I/O. Output changes
/// only on success; the result must be a five/six-field SGCB Structure.
/// This also works after an ordinary Read of a compatible SGCB aggregate.
/// Pending operations cannot be mixed with this typed result decoder.
/// # Safety
/// Exclusive live client; aligned writable output disjoint from the handle/result.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_setting_group_result(
    client: *mut OpenIec61850IedClient,
    out: *mut OpenIec61850SettingGroupStatus,
) -> i32 {
    boundary(|| {
        if out.is_null()
            || !out.is_aligned()
            || ranges_overlap(
                client.cast(),
                mem::size_of::<OpenIec61850IedClient>(),
                out.cast(),
                mem::size_of::<OpenIec61850SettingGroupStatus>(),
            )
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let client = unsafe { handle(client)? };
        if client.pending.is_some()
            || client.control.is_some()
            || client.client.has_suspended_control()
        {
            return Err(super::OPENIEC61850_STATUS_INVALID_STATE);
        }
        if ranges_overlap(
            client.result.as_ptr(),
            client.result.len(),
            out.cast(),
            mem::size_of::<OpenIec61850SettingGroupStatus>(),
        ) {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let decoded =
            decode_data(&client.result).map_err(|_| super::OPENIEC61850_STATUS_INVALID_STATE)?;
        let OwnedData::Structure(fields) = OwnedData::from_borrowed(&decoded) else {
            return Err(super::OPENIEC61850_STATUS_INVALID_STATE);
        };
        let reservation = fields.len() == 6;
        let value = SettingGroupStatus::from_results::<std::io::Error>(
            fields.into_iter().map(ReadResult::Success).collect(),
            reservation,
        )
        .map_err(|_| super::OPENIEC61850_STATUS_INVALID_STATE)?;
        unsafe {
            out.write(value.into());
        }
        Ok(())
    })
}
/// Read SGCB in LD/LN.SGCB notation. include_reservation is 0 or 1; optional field is not guessed.
/// Output changes only on complete success. Peer values need not form an atomic process snapshot.
/// # Safety
/// Live exclusive client, readable name and aligned writable out disjoint from all inputs/handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_setting_group_read(
    client: *mut OpenIec61850IedClient,
    name: OpenIec61850Bytes,
    include_reservation: u8,
    timeout_ms: u32,
    out: *mut OpenIec61850SettingGroupStatus,
) -> i32 {
    boundary(|| {
        if include_reservation > 1
            || out.is_null()
            || !out.is_aligned()
            || ranges_overlap(
                client.cast(),
                mem::size_of::<OpenIec61850IedClient>(),
                out.cast(),
                mem::size_of::<OpenIec61850SettingGroupStatus>(),
            )
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let name = unsafe { text(name, 259)? };
        let reference = SettingGroupReference::parse(&name)
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        client.failure.clear();
        let value = blocking(
            &mut client.client,
            client.report,
            client.brcb_session.as_ref(),
        )?
        .read_setting_group(
            &reference,
            include_reservation == 1,
            OperationContext::new(end, &client.clock, client.cancellation.as_ref()),
        )
        .map_err(|error| client.failure.record(error))?;
        unsafe {
            out.write(value.into());
        };
        Ok(())
    })
}
/// One SGCB change: action 1=activate,2=select edit,3=confirm edit,4=cancel edit.
/// group must be nonzero for actions 1/2, exactly zero for 3/4. No implicit confirm, activation,
/// release, retry or rollback. Use reference Read/Write with SE to access selected edit values.
/// Cancellation/deadline may leave remote outcome unknown.
/// # Safety
/// Exclusive live client, readable reference span disjoint from its handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_setting_group_command(
    client: *mut OpenIec61850IedClient,
    name: OpenIec61850Bytes,
    action: u32,
    group: u32,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        let command = command(action, group)?;
        let name = unsafe { text(name, 259)? };
        let reference = SettingGroupReference::parse(&name)
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        client.failure.clear();
        blocking(
            &mut client.client,
            client.report,
            client.brcb_session.as_ref(),
        )?
        .command_setting_group(
            &reference,
            command,
            OperationContext::new(end, &client.clock, client.cancellation.as_ref()),
        )
        .map_err(|error| client.failure.record(error))
    })
}
