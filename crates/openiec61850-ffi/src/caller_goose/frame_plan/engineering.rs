//! Hosted projection through the same SCL resolver used by the live publisher.
use super::OpenIec61850GooseFramePlan;
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARGUMENT,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as RESOURCE, OpenIec61850SclEngineering,
    abi_support::boundary,
    scl_runtime::{region, separate},
};
use openiec61850_server::multicast::project_scl_goose_control;

/// Select original GOOSE engineering for a portable frame plan.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclGooseFrameSelection {
    /// Original engineering graph control index.
    pub control_index: usize,
    /// Original Communication index. SIZE_MAX requires a unique matching destination.
    pub communication_index: usize,
    /// Explicit local source MAC.
    pub source: [u8; 6],
}

/// Resolve an original GSEControl and its Communication destination into a pointer-free plan.
/// The hosted resolver uses the same reference, VLAN, APPID and ConfRev rules as the live
/// publisher. Invalid engineering or aliasing preserves the output. The graph may be released
/// after projection. The application selects the corresponding model DataSet and timing policy.
/// # Safety
/// Live immutable graph and disjoint writable aligned result. Serialize with graph destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_project_goose_frame(
    graph: *const OpenIec61850SclEngineering,
    selection: OpenIec61850SclGooseFrameSelection,
    out: *mut OpenIec61850GooseFramePlan,
) -> i32 {
    boundary(|| {
        let regions = [
            region(graph, 1).ok_or(ARGUMENT)?,
            region(out, 1).ok_or(ARGUMENT)?,
        ];
        if !separate(&regions) {
            return Err(ARGUMENT);
        }
        let graph = unsafe { crate::scl_engineering::view(graph)? };
        let endpoint =
            (selection.communication_index != usize::MAX).then_some(selection.communication_index);
        let info = project_scl_goose_control(graph.document(), selection.control_index, endpoint)
            .map_err(|_| ARGUMENT)?;
        let mut plan = OpenIec61850GooseFramePlan {
            destination: info.destination.octets(),
            source: selection.source,
            app_id: info.app_id,
            configuration_revision: info.revision,
            has_vlan: u8::from(info.vlan.is_some()),
            vlan_priority: info.vlan.map_or(0, |tag| tag.priority.get()),
            vlan_drop_eligible: info.vlan.map_or(0, |tag| u8::from(tag.drop_eligible)),
            vlan_id: info.vlan.map_or(0, |tag| tag.vlan_id.get()),
            has_goose_id: 1,
            reference_lengths: [0; 3],
            control_block_reference: [0; 256],
            data_set: [0; 256],
            goose_id: [0; 256],
        };
        for ((source, buffer), length) in [
            (info.reference.as_bytes(), &mut plan.control_block_reference),
            (info.data_set.as_bytes(), &mut plan.data_set),
            (info.identifier.as_bytes(), &mut plan.goose_id),
        ]
        .into_iter()
        .zip(&mut plan.reference_lengths)
        {
            buffer
                .get_mut(..source.len())
                .ok_or(RESOURCE)?
                .copy_from_slice(source);
            *length = u16::try_from(source.len()).map_err(|_| RESOURCE)?;
        }
        plan.frame()?;
        unsafe { out.write(plan) };
        Ok(())
    })
}
