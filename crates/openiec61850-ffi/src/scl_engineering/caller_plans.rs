//! Copied native offline artifacts from the original caller-plan exporters.
use super::{
    ARGUMENT, MALFORMED, OpenIec61850SclEngineering, OpenIec61850SclEngineeringModelSelection,
    SMALL, boundary, prepare_model, region, separate, view,
};
use crate::{
    OPENIEC61850_STATUS_INVALID_STATE as STATE, OPENIEC61850_STATUS_RESOURCE_LIMIT as LIMIT,
    OpenIec61850Bytes, OpenIec61850SclDataSetPlan, ranges_overlap,
};
use openiec61850_mms::{
    server::{control::ControlModel, control_service::ControlBindingRole},
    variable_access::ObjectName,
};
use openiec61850_scl::generator::GeneratorLimits;
use openiec61850_server::fixed_model::{
    CallerControlPlan, CallerControlPlanError, CallerControlPlanLimits, CallerDataSetPlan,
    CallerIedPlanError, CallerIedPlanLimits, StaticProcessError,
};
use std::{cell::Cell, ffi::c_void, mem, ptr, sync::Arc};
mod copy;
mod logs;
mod settings;
pub(crate) use settings::Setting;
pub use settings::*;
mod reports;
pub use logs::*;
pub use reports::*;
#[cfg(test)]
mod tests;
pub use copy::*;

/// Temporary per-process-row raw-write policy: return 0/1. Names are borrowed only for the
/// callback. Protected CO/ctlModel/report/log fields cannot receive raw write permission.
pub type OpenIec61850SclWritePermission =
    Option<unsafe extern "C" fn(*mut c_void, *const u8, usize, *const u8, usize) -> u8>;
/// Offline export policy; no callback/context is retained by any artifact.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclCallerPlanPolicy {
    /// Aggregate generated Rust source for IED plus child CO plans, 1..64 MiB.
    pub maximum_source_octets: usize,
    /// Temporary policy context, used only during construction.
    pub context: *mut c_void,
    /// NULL means every raw process row is read-only. A return above 1 rejects construction.
    pub writable: OpenIec61850SclWritePermission,
}
/// Copied complete-plan counts. Remaining services are explicit unsupported startup instances.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclCallerPlanInfo {
    /// Process initialization rows.
    pub variables: usize,
    /// Exact supported CO plans.
    pub controls: usize,
    /// Ordered static DataSet plans.
    pub data_sets: usize,
    /// Supported fresh report seeds in generated source.
    pub reports: usize,
    /// Supported fresh bound LCB seeds in generated source.
    pub log_controls: usize,
    /// Supported fresh journal seeds in generated source.
    pub journals: usize,
    /// Supported fresh SGCB seeds in generated source.
    pub setting_groups: usize,
    /// Unsupported report instances.
    pub remaining_reports: usize,
    /// Unsupported LCB instances.
    pub remaining_log_controls: usize,
    /// Unsupported journal instances.
    pub remaining_journals: usize,
    /// Unsupported SGCB instances.
    pub remaining_setting_groups: usize,
    /// Whole IED Rust source bytes, excluding child CO source copies.
    pub source_octets: usize,
}
/// Copied process-row lengths; names/values/schemas are read with caller_plan_copy.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclCallerSeedInfo {
    /// 0/1 explicit raw peer-write gate; no target permission is installed by export.
    pub writable: u8,
    /// Exact MMS domain bytes.
    pub domain_octets: usize,
    /// Exact MMS item bytes.
    pub item_octets: usize,
    /// Complete initial MMS Data BER bytes.
    pub value_octets: usize,
    /// Complete declared MMS TypeDescription BER bytes.
    pub type_octets: usize,
}
/// Copied CO declaration summary; numeric modes are explicit ABI values, not Rust discriminants.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclControlPlanInfo {
    /// 1=direct,2=SBO,3=direct enhanced,4=SBO enhanced.
    pub mode: u32,
    /// Original role/name/schema declarations, including CF.ctlModel.
    pub attributes: usize,
    /// Complete generated immutable Rust CO source bytes.
    pub source_octets: usize,
}
/// One original CO attribute; strings/schemas are copied separately.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclControlAttributeInfo {
    /// 1=Oper,2=ctlModel,3=SBO,4=SBOw,5=Cancel.
    pub role: u32,
    /// Exact domain bytes.
    pub domain_octets: usize,
    /// Exact item bytes.
    pub item_octets: usize,
    /// Complete declaration-derived TypeDescription BER bytes.
    pub type_octets: usize,
}
#[derive(Clone)]
struct Attribute {
    role: u32,
    domain: Vec<u8>,
    item: Vec<u8>,
    schema: Vec<u8>,
}
struct Seed {
    domain: Vec<u8>,
    item: Vec<u8>,
    value: Vec<u8>,
    schema: Vec<u8>,
    writable: u8,
}
/// Immutable detached CO artifact; no runtime bindings, values, permissions or session state.
#[derive(Clone)]
pub struct OpenIec61850SclControlPlan {
    origin: Arc<()>,
    reference: Vec<u8>,
    source: Vec<u8>,
    mode: u32,
    limits: openiec61850_mms::server::control_service::ControlBindingPlanLimits,
    attributes: Vec<Attribute>,
}
/// Immutable detached startup artifact from the shared caller IED exporter. Contains no target
/// owners or driver state. Building allocates offline; generated target uses the existing runtime.
pub struct OpenIec61850SclCallerPlan {
    origin: Arc<()>,
    startup_origin: Arc<()>,
    info: OpenIec61850SclCallerPlanInfo,
    source: Vec<u8>,
    seeds: Vec<Seed>,
    controls: Vec<OpenIec61850SclControlPlan>,
    data_sets: Vec<CallerDataSetPlan>,
    reports: Vec<reports::Report>,
    logs: Vec<logs::Log>,
    journals: Vec<logs::Journal>,
    settings: Vec<settings::Setting>,
}
fn source_failure(failure: &StaticProcessError) -> i32 {
    if matches!(failure, StaticProcessError::OutputLimit(_)) {
        LIMIT
    } else {
        MALFORMED
    }
}
fn control(
    plan: &CallerControlPlan,
    origin: Arc<()>,
    maximum: usize,
) -> Result<OpenIec61850SclControlPlan, i32> {
    let source = plan
        .generate_rust_source(GeneratorLimits {
            max_output_size: maximum,
        })
        .map_err(|failure| source_failure(&failure))?
        .into_bytes();
    let mode = match plan.mode() {
        ControlModel::Direct => 1,
        ControlModel::SelectBeforeOperate => 2,
        ControlModel::DirectEnhanced => 3,
        ControlModel::SelectBeforeOperateEnhanced => 4,
    };
    let attributes = plan
        .attributes()
        .map(|attribute| {
            let ObjectName::DomainSpecific { domain_id, item_id } = attribute.name else {
                return Err(MALFORMED);
            };
            let role = match attribute.role {
                ControlBindingRole::Operate => 1,
                ControlBindingRole::Model => 2,
                ControlBindingRole::Select => 3,
                ControlBindingRole::SelectWithValue => 4,
                ControlBindingRole::Cancel => 5,
            };
            Ok(Attribute {
                role,
                domain: domain_id.to_vec(),
                item: item_id.to_vec(),
                schema: attribute.encoded_type.to_vec(),
            })
        })
        .collect::<Result<_, i32>>()?;
    Ok(OpenIec61850SclControlPlan {
        origin,
        reference: plan.reference().as_bytes().to_vec(),
        source,
        mode,
        limits: plan.limits(),
        attributes,
    })
}
fn source_limit(maximum: usize) -> Result<(), i32> {
    if maximum == 0 || maximum > 64 * 1024 * 1024 {
        Err(ARGUMENT)
    } else {
        Ok(())
    }
}
pub(crate) unsafe fn read_caller_plan<'a>(
    pointer: *const OpenIec61850SclCallerPlan,
) -> Result<&'a OpenIec61850SclCallerPlan, i32> {
    region(pointer, 1).ok_or(ARGUMENT)?;
    Ok(unsafe { &*pointer })
}
impl OpenIec61850SclCallerPlan {
    pub(crate) fn controls(&self) -> &[OpenIec61850SclControlPlan] {
        &self.controls
    }
    pub(crate) fn summary(&self) -> OpenIec61850SclCallerPlanInfo {
        self.info
    }
    pub(crate) fn source_origin(&self) -> &Arc<()> {
        &self.origin
    }
    pub(crate) fn startup_origin(&self) -> &Arc<()> {
        &self.startup_origin
    }
    pub(crate) fn data_sets(&self) -> &[CallerDataSetPlan] {
        &self.data_sets
    }
    pub(crate) fn seeds(
        &self,
    ) -> impl ExactSizeIterator<Item = openiec61850_mms::server::CallerMmsVariableSeed<'_>> {
        self.seeds
            .iter()
            .map(|seed| openiec61850_mms::server::CallerMmsVariableSeed {
                name: ObjectName::DomainSpecific {
                    domain_id: &seed.domain,
                    item_id: &seed.item,
                },
                encoded_value: &seed.value,
                encoded_type: &seed.schema,
                writable: seed.writable != 0,
            })
    }
    pub(crate) fn overlaps_storage(&self, address: *const u8, length: usize) -> bool {
        copy::plan_overlaps(self, address, length)
    }
    pub(crate) fn validate_controls(
        &self,
        model: &openiec61850_mms::server::CallerMmsModel<'_, '_, '_, '_>,
        scratch: &mut [u8],
    ) -> Result<(), i32> {
        use openiec61850_mms::server::control_service::{
            ControlBindingPlan, ControlBindingPlanAttribute as A, ControlBindingPlanError as E,
            ControlServiceError,
        };
        for control in &self.controls {
            let mut rows = [A {
                role: ControlBindingRole::Operate,
                name: ObjectName::VmdSpecific(b""),
                encoded_type: &[],
            }; 4];
            if control.attributes.len() > rows.len() {
                return Err(STATE);
            }
            for (row, attribute) in rows.iter_mut().zip(&control.attributes) {
                let role = match attribute.role {
                    1 => ControlBindingRole::Operate,
                    2 => ControlBindingRole::Model,
                    3 => ControlBindingRole::Select,
                    4 => ControlBindingRole::SelectWithValue,
                    5 => ControlBindingRole::Cancel,
                    _ => return Err(STATE),
                };
                *row = A {
                    role,
                    name: ObjectName::DomainSpecific {
                        domain_id: &attribute.domain,
                        item_id: &attribute.item,
                    },
                    encoded_type: &attribute.schema,
                };
            }
            let mode = match control.mode {
                1 => ControlModel::Direct,
                2 => ControlModel::SelectBeforeOperate,
                3 => ControlModel::DirectEnhanced,
                4 => ControlModel::SelectBeforeOperateEnhanced,
                _ => return Err(STATE),
            };
            let plan =
                ControlBindingPlan::attach(&rows[..control.attributes.len()], mode, control.limits)
                    .map_err(|_| STATE)?;
            plan.bind(model, scratch).map_err(|failure| match failure {
                E::Limits | E::Endpoint(ControlServiceError::Capacity { .. }) => LIMIT,
                _ => STATE,
            })?;
        }
        Ok(())
    }
}
impl OpenIec61850SclControlPlan {
    pub(crate) fn overlaps_storage(&self, address: *const u8, length: usize) -> bool {
        copy::control_overlaps(self, address, length)
    }
    pub(crate) fn binding<'name>(
        &self,
        model: &openiec61850_mms::server::CallerMmsModel<'_, 'name, '_, '_>,
        references: &'name mut [u8],
    ) -> Result<openiec61850_mms::server::control_service::ControlBinding<'name>, i32> {
        self.with_plan(|plan| plan.bind(model, references))
    }
    pub(crate) fn install<'name, 'memory>(
        &self,
        model: &openiec61850_mms::server::CallerMmsModel<'_, 'name, '_, '_>,
        references: &'name mut [u8],
        mut installation: openiec61850_mms::server::control_service::ControlPlanInstallation<
            'memory,
        >,
    ) -> Result<
        openiec61850_mms::server::control_service::CallerMmsControlService<'name, 'memory>,
        i32,
    > {
        installation.policy.model = self.mode()?;
        self.with_plan(|plan| plan.install(model, references, installation))
    }
    fn mode(&self) -> Result<ControlModel, i32> {
        Ok(match self.mode {
            1 => ControlModel::Direct,
            2 => ControlModel::SelectBeforeOperate,
            3 => ControlModel::DirectEnhanced,
            4 => ControlModel::SelectBeforeOperateEnhanced,
            _ => return Err(STATE),
        })
    }
    fn with_plan<T>(
        &self,
        action: impl FnOnce(
            openiec61850_mms::server::control_service::ControlBindingPlan<'_>,
        ) -> Result<
            T,
            openiec61850_mms::server::control_service::ControlBindingPlanError,
        >,
    ) -> Result<T, i32> {
        use openiec61850_mms::server::control_service::{
            ControlBindingPlan, ControlBindingPlanAttribute as A, ControlBindingPlanError as E,
            ControlServiceError,
        };
        let mut rows = [A {
            role: ControlBindingRole::Operate,
            name: ObjectName::VmdSpecific(b""),
            encoded_type: &[],
        }; 4];
        if self.attributes.len() > rows.len() {
            return Err(STATE);
        }
        for (row, attribute) in rows.iter_mut().zip(&self.attributes) {
            *row = A {
                role: match attribute.role {
                    1 => ControlBindingRole::Operate,
                    2 => ControlBindingRole::Model,
                    3 => ControlBindingRole::Select,
                    4 => ControlBindingRole::SelectWithValue,
                    5 => ControlBindingRole::Cancel,
                    _ => return Err(STATE),
                },
                name: ObjectName::DomainSpecific {
                    domain_id: &attribute.domain,
                    item_id: &attribute.item,
                },
                encoded_type: &attribute.schema,
            };
        }
        let plan =
            ControlBindingPlan::attach(&rows[..self.attributes.len()], self.mode()?, self.limits)
                .map_err(|_| STATE)?;
        action(plan).map_err(|failure| match failure {
            E::Limits | E::Endpoint(ControlServiceError::Capacity { .. }) => LIMIT,
            _ => STATE,
        })
    }
}
/// Export the complete shared caller IED plan from this exact graph, with default model/plan
/// quotas and an explicit aggregate generated-source bound. No target initialization or service
/// installation occurs. Generated Rust contains supported process/CO/DataSet/RCB/LCB/journal/SGCB
/// declarations and installers; inspect remaining counts for unsupported startup instances.
/// Graph and names can be freed after success. Policy is temporary; invalid returns reject.
/// Failure preserves out; no partial artifact is published. Construction allocates offline.
/// # Safety
/// Live immutable graph, readable selection spans and disjoint aligned writable out. Temporary
/// callback/context must be bounded, serialized, non-reentrant and non-unwinding. No concurrent
/// graph destruction; do not overwrite a live plan handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_caller_plan_create(
    graph: *const OpenIec61850SclEngineering,
    selection: OpenIec61850SclEngineeringModelSelection,
    policy: OpenIec61850SclCallerPlanPolicy,
    out: *mut *mut OpenIec61850SclCallerPlan,
) -> i32 {
    boundary(|| {
        source_limit(policy.maximum_source_octets)?;
        let (model, origin) = unsafe { prepare_model(graph, selection, out)? };
        let invalid = Cell::new(false);
        let result = model.caller_ied_plan(CallerIedPlanLimits::default(), |name| {
            let Some(callback) = policy.writable else {
                return false;
            };
            let ObjectName::DomainSpecific { domain_id, item_id } = name else {
                invalid.set(true);
                return false;
            };
            let permission = unsafe {
                callback(
                    policy.context,
                    domain_id.as_ptr(),
                    domain_id.len(),
                    item_id.as_ptr(),
                    item_id.len(),
                )
            };
            invalid.set(invalid.get() || permission > 1);
            permission == 1
        });
        if invalid.get() {
            return Err(ARGUMENT);
        }
        let plan = result.map_err(|failure| {
            if matches!(failure, CallerIedPlanError::Limits) {
                LIMIT
            } else {
                MALFORMED
            }
        })?;
        let source = plan
            .generate_rust_source(GeneratorLimits {
                max_output_size: policy.maximum_source_octets,
            })
            .map_err(|failure| source_failure(&failure))?
            .into_bytes();
        let remaining = plan.remaining_services();
        let info = OpenIec61850SclCallerPlanInfo {
            variables: plan.seeds().len(),
            controls: plan.controls().len(),
            data_sets: plan.data_sets().len(),
            reports: plan.report_count(),
            log_controls: plan.log_count(),
            journals: plan.journal_count(),
            setting_groups: plan.setting_group_count(),
            remaining_reports: remaining.reports,
            remaining_log_controls: remaining.log_controls,
            remaining_journals: remaining.journals,
            remaining_setting_groups: remaining.setting_groups,
            source_octets: source.len(),
        };
        let seeds = plan
            .seeds()
            .map(|seed| {
                let ObjectName::DomainSpecific { domain_id, item_id } = seed.name else {
                    return Err(MALFORMED);
                };
                Ok(Seed {
                    domain: domain_id.to_vec(),
                    item: item_id.to_vec(),
                    value: seed.encoded_value.to_vec(),
                    schema: seed.encoded_type.to_vec(),
                    writable: u8::from(seed.writable),
                })
            })
            .collect::<Result<_, i32>>()?;
        let mut remaining_source = policy.maximum_source_octets - source.len();
        let mut controls = Vec::new();
        for declaration in plan.controls() {
            let declaration = control(declaration, origin.graph.clone(), remaining_source)?;
            remaining_source -= declaration.source.len();
            controls.push(declaration);
        }
        let data_sets = plan.data_sets().to_vec();
        let reports = reports::export(&plan);
        let (logs, journals) = logs::export(&plan);
        let settings = settings::export(&plan);
        let artifact = OpenIec61850SclCallerPlan {
            origin: origin.graph,
            startup_origin: Arc::new(()),
            info,
            source,
            seeds,
            controls,
            data_sets,
            reports,
            logs,
            journals,
            settings,
        };
        unsafe {
            out.write(Box::into_raw(Box::new(artifact)));
        }
        Ok(())
    })
}
/// Export an exact CO declaration through the shared graph/model/control-plan constructor.
/// Reference is mapped domain/LN$CO$object$Oper, 1..1024 UTF-8 bytes. Source bound is 1..64 MiB.
/// Allocates offline; copies no process values, authority or command/session state. Output is
/// preserved on failure. Existing target control/schema gates remain authoritative.
/// # Safety
/// Live immutable graph, readable selection/reference spans, aligned writable out, all disjoint;
/// no concurrent destruction and no overwriting of a live plan handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_control_plan_create(
    graph: *const OpenIec61850SclEngineering,
    selection: OpenIec61850SclEngineeringModelSelection,
    reference: OpenIec61850Bytes,
    maximum_source_octets: usize,
    out: *mut *mut OpenIec61850SclControlPlan,
) -> i32 {
    boundary(|| {
        source_limit(maximum_source_octets)?;
        let regions = [
            region(reference.data, reference.length).ok_or(ARGUMENT)?,
            region(out, 1).ok_or(ARGUMENT)?,
        ];
        if !separate(&regions) || reference.length == 0 {
            return Err(ARGUMENT);
        }
        let reference = unsafe { crate::application::text(reference, 1024)? };
        let (model, origin) = unsafe { prepare_model(graph, selection, out)? };
        let plan = model
            .caller_control_plan(&reference, CallerControlPlanLimits::default())
            .map_err(|failure| {
                if matches!(failure, CallerControlPlanError::Limits) {
                    LIMIT
                } else {
                    MALFORMED
                }
            })?;
        let artifact = control(&plan, origin.graph, maximum_source_octets)?;
        unsafe {
            out.write(Box::into_raw(Box::new(artifact)));
        }
        Ok(())
    })
}
