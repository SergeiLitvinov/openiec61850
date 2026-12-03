//! Build a live server model and static data sets from one immutable SCL input.
use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use alloc::string::ToString;
use alloc::vec::Vec;
#[cfg(test)]
mod engineering_tests;
mod logs;
mod prepared;
mod settings;
use super::{SclModelError, SclServerSelection, fixed_model_from_instances};
use crate::{
    data_set::DataSetMember,
    fixed_model::{FixedMmsModel, FixedModelLimits, ReportEdition},
};
use openiec61850_mms::variable_access::{
    AccessResult, AlternateAccess, AlternateAccessStep, ObjectName, VariableSpecification,
};
use openiec61850_scl::{
    SourceSpan,
    engineering::{
        AccessPointIndex, EngineeringDocument, EngineeringError, EngineeringLimits, EngineeringWork,
    },
    instance_model::{self, InstanceLimits},
    model::DocumentKind,
    runtime::RuntimeLimits,
    type_model::TypeModelLimits,
    version::CompatibilityPolicy,
};
pub use prepared::PreparedSclModel;

/// Limits applied before a configured model becomes visible to the server.
#[derive(Clone, Copy, Debug, Default)]
pub struct SclBuildLimits {
    /// XML and engineering graph bounds.
    pub engineering: EngineeringLimits,
    /// Hierarchy bounds.
    pub runtime: RuntimeLimits,
    /// Template graph bounds.
    pub types: TypeModelLimits,
    /// Instance override bounds.
    pub instances: InstanceLimits,
    /// Live MMS model bounds.
    pub model: FixedModelLimits,
}
/// Model selection/identity and construction bounds for an already admitted engineering graph.
/// Exchange kind and compatibility policy come from the graph, never from a second profile.
#[derive(Clone, Copy, Debug)]
pub struct SclEngineeringBuildRequest<'a> {
    /// Explicit IED/AP selection.
    pub selection: SclServerSelection<'a>,
    /// Construction vendor, not an authentication claim.
    pub vendor: &'a [u8],
    /// Construction model identity.
    pub model: &'a [u8],
    /// Construction revision, not an IEC ConfRev.
    pub revision: &'a [u8],
    /// Instance/type/model limits; engineering parsing was already admitted by the graph.
    pub limits: SclBuildLimits,
}
impl SclEngineeringBuildRequest<'_> {
    /// Materialize the graph through the shared checked server constructor.
    /// # Errors
    /// Invalid selection, materialization, references or construction quotas.
    pub fn build(self, graph: &EngineeringDocument) -> Result<FixedMmsModel, SclBuildError> {
        self.build_with_report_edition(graph, None)
    }

    /// Select the hosted report schema before materializing any declared URCBs or BRCBs.
    /// Passing `None` uses the compatibility schema. The document edition is independent.
    /// # Errors
    /// Invalid selection, materialization, references or construction quotas.
    pub fn build_with_report_edition(
        self,
        graph: &EngineeringDocument,
        edition: Option<ReportEdition>,
    ) -> Result<FixedMmsModel, SclBuildError> {
        let instances = instance_model::generate(
            graph.original(),
            graph.kind,
            graph.compatibility_policy(),
            self.limits.runtime,
            self.limits.types,
            self.limits.instances,
        )
        .map_err(SclBuildError::Instance)?;
        build_with_instances(
            graph,
            &instances,
            self.selection,
            self.vendor,
            self.model,
            self.revision,
            &self.limits,
            None,
            edition,
        )
    }
}
/// Construction error; the caller never receives a partially configured server.
#[derive(Debug)]
pub enum SclBuildError {
    /// Engineering graph diagnostic with source span.
    Engineering(EngineeringError),
    /// Template or instance materialization failed.
    Instance(instance_model::InstanceError),
    /// Live model construction failed.
    Model(SclModelError),
    /// A data-set declaration cannot be resolved against the selected live model.
    Reference {
        /// Location of the invalid configuration element.
        span: SourceSpan,
        /// Validation failure without external source contents.
        detail: String,
    },
}
impl core::fmt::Display for SclBuildError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Engineering(e) => e.fmt(f),
            Self::Instance(e) => e.fmt(f),
            Self::Model(e) => e.fmt(f),
            Self::Reference { span, detail } => write!(
                f,
                "SCL runtime reference at {}..{}: {detail}",
                span.start, span.end
            ),
        }
    }
}
impl core::error::Error for SclBuildError {}
/// Parse types, overrides and engineering declarations from the same source, then attach
/// selected static data sets to the live MMS registry. Array and BDA selections are retained.
/// Control declarations remain available through EngineeringDocument; they are not implicitly
/// advertised as network services by this constructor.
/// # Errors
/// Invalid source, unsupported materialization, unresolved selected FCDA or resource limits.
#[allow(
    clippy::too_many_arguments,
    reason = "explicit SCL policy, identity and construction limits"
)]
#[allow(
    clippy::too_many_lines,
    reason = "SCL construction validates one isolated model before publication"
)]
pub fn fixed_model_from_document(
    input: &[u8],
    kind: DocumentKind,
    policy: CompatibilityPolicy,
    selection: SclServerSelection<'_>,
    vendor: &[u8],
    model: &[u8],
    revision: &[u8],
    limits: SclBuildLimits,
) -> Result<FixedMmsModel, SclBuildError> {
    let graph = EngineeringDocument::parse(input, kind, policy, limits.engineering)
        .map_err(SclBuildError::Engineering)?;
    fixed_model_from_engineering(&graph, selection, vendor, model, revision, limits)
}
/// Build the selected live model from an already admitted engineering graph.
/// A selected ServerAt alias uses the original Server's declarations and model identity.
/// Reuses that graph's data sets, reports, settings and logs without rebuilding its inventory.
/// Instance/type generation still parses its retained original bytes with its original policy.
/// Engineering parse limits have already been applied; remaining build limits are applied here.
/// Public Rust graph edits must remain coherent with the retained original type/instance source.
/// No listener, subscription or transport is created; no partial model is returned on error.
/// # Errors
/// Missing/ambiguous AP, invalid materialization, unresolved configuration or resource limits.
#[allow(
    clippy::too_many_lines,
    reason = "validate one isolated model before publication"
)]
pub fn fixed_model_from_engineering(
    graph: &EngineeringDocument,
    selection: SclServerSelection<'_>,
    vendor: &[u8],
    model: &[u8],
    revision: &[u8],
    limits: SclBuildLimits,
) -> Result<FixedMmsModel, SclBuildError> {
    SclEngineeringBuildRequest {
        selection,
        vendor,
        model,
        revision,
        limits,
    }
    .build(graph)
}
#[allow(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    reason = "validate and attach one isolated model before publication"
)]
fn build_with_instances(
    graph: &EngineeringDocument,
    instances: &instance_model::InstanceModel,
    selection: SclServerSelection<'_>,
    vendor: &[u8],
    model: &[u8],
    revision: &[u8],
    limits: &SclBuildLimits,
    access_points: Option<&AccessPointIndex>,
    report_edition: Option<ReportEdition>,
) -> Result<FixedMmsModel, SclBuildError> {
    let selected_ied = instances
        .runtime
        .ieds
        .iter()
        .find(|i| i.name == selection.ied_name)
        .ok_or(SclBuildError::Model(SclModelError::UnknownIed))?;
    if !selected_ied
        .access_points
        .iter()
        .any(|ap| ap.name == selection.access_point_name)
    {
        return Err(SclBuildError::Model(SclModelError::UnknownAccessPoint));
    }
    // One index pass and at most one visit per alias and its direct children.
    let work_limit = graph.nodes.len().saturating_mul(3).saturating_add(3);
    let mut cancelled = || false;
    let mut work = EngineeringWork::new(work_limit, &mut cancelled);
    let server = match access_points {
        Some(index) => graph.inspect_access_point_server_indexed(
            index,
            selection.ied_name,
            selection.access_point_name,
            &mut work,
        ),
        None => graph.inspect_access_point_server(
            selection.ied_name,
            selection.access_point_name,
            &mut work,
        ),
    }
    .map_err(SclBuildError::Engineering)?;
    let selection = if let Some(server) = server {
        SclServerSelection {
            access_point_name: server.owner_name,
            ..selection
        }
    } else {
        selection
    };
    let mut live =
        fixed_model_from_instances(instances, selection, vendor, model, revision, limits.model)
            .map_err(SclBuildError::Model)?;
    if let Some(edition) = report_edition {
        live.set_report_edition(edition)
            .map_err(|error| SclBuildError::Model(SclModelError::Fixed(error)))?;
    }
    let selected_ap = selected_ied
        .access_points
        .iter()
        .find(|a| a.name == selection.access_point_name)
        .ok_or(SclBuildError::Model(SclModelError::UnknownAccessPoint))?;
    for set in graph.data_sets.iter().filter(|set| {
        set.owner.ied == selection.ied_name && set.owner.access_point == selection.access_point_name
    }) {
        let mut members = Vec::new();
        for member in &set.members {
            let fail = |detail: String| SclBuildError::Reference {
                span: member.span,
                detail,
            };
            let device = selected_ap
                .logical_devices
                .iter()
                .find(|d| d.inst == member.logical_device)
                .ok_or_else(|| fail(format!("unknown logical device {}", member.logical_device)))?;
            let domain = device
                .ld_name
                .clone()
                .unwrap_or_else(|| format!("{}{}", selected_ied.name, device.inst));
            let object = member.data_object.replace('.', "$");
            let base = format!(
                "{}${}${object}",
                member.logical_node, member.functional_constraint
            );
            let parts: Vec<_> = member
                .data_attribute
                .as_deref()
                .unwrap_or("")
                .split('.')
                .filter(|part| !part.is_empty())
                .collect();
            let mut resolved = None;
            for count in (0..=parts.len()).rev() {
                let item = if count == 0 {
                    base.clone()
                } else {
                    format!("{base}${}", parts[..count].join("$"))
                };
                let mut steps: Vec<_> = parts[count..]
                    .iter()
                    .map(|part| AlternateAccessStep::Component(part.as_bytes()))
                    .collect();
                if let Some(index) = member.index {
                    let root = VariableSpecification {
                        name: ObjectName::DomainSpecific {
                            domain_id: domain.as_bytes(),
                            item_id: item.as_bytes(),
                        },
                        alternate_access: None,
                    };
                    if matches!(
                        live.read_local(&root),
                        AccessResult::Success(openiec61850_mms::data::Data::Array(_))
                    ) {
                        steps.insert(0, AlternateAccessStep::Index(index));
                    } else {
                        steps.push(AlternateAccessStep::Index(index));
                    }
                }
                let access = match steps.as_slice() {
                    [] => None,
                    [AlternateAccessStep::Component(name)] => {
                        Some(AlternateAccess::Component(name))
                    }
                    [AlternateAccessStep::Index(index)] => Some(AlternateAccess::Index(*index)),
                    _ => Some(AlternateAccess::Path(steps)),
                };
                let spec = VariableSpecification {
                    name: ObjectName::DomainSpecific {
                        domain_id: domain.as_bytes(),
                        item_id: item.as_bytes(),
                    },
                    alternate_access: access.clone(),
                };
                if matches!(live.read_local(&spec), AccessResult::Success(_)) {
                    resolved = Some(
                        DataSetMember::new(format!("{domain}/{item}"), access.as_ref())
                            .map_err(|e| fail(e.to_string()))?,
                    );
                    break;
                }
            }
            members.push(resolved.ok_or_else(|| fail(format!("unresolved FCDA {domain}/{base}")))?);
        }
        let reference = format!(
            "{}/{}${}",
            set.owner.domain(),
            set.owner.logical_node,
            set.name
        );
        live.data_sets_mut()
            .define_static_with_access(reference, members)
            .map_err(|e| SclBuildError::Reference {
                span: set.span,
                detail: e.to_string(),
            })?;
    }
    for control in graph.controls.iter().filter(|c| {
        c.owner.ied == selection.ied_name
            && c.owner.access_point == selection.access_point_name
            && c.kind == openiec61850_scl::engineering::ControlBlockKind::Report
    }) {
        use crate::reporting::{
            InclusionReason, ReportClass, ReportConfig, ReportLimits, TriggerOptions,
        };
        let node = graph
            .nodes
            .get(control.node)
            .ok_or_else(|| SclBuildError::Reference {
                span: SourceSpan { start: 0, end: 0 },
                detail: "ReportControl node is missing".into(),
            })?;
        let failure = |detail: String| SclBuildError::Reference {
            span: node.span,
            detail,
        };
        if node.opaque
            || node.name != "ReportControl"
            || graph.owner(control.node).as_ref() != Some(&control.owner)
        {
            return Err(failure(
                "ReportControl node or owner does not match its declaration".into(),
            ));
        }
        let edition_one = graph
            .nodes
            .first()
            .is_some_and(|root| root.attribute("version").is_none());
        let mut trigger_node = None;
        let mut options_node = None;
        let mut enabled_node = None;
        for &index in &node.children {
            let child = graph
                .nodes
                .get(index)
                .ok_or_else(|| failure("ReportControl child is missing".into()))?;
            if child.parent != Some(control.node) {
                return Err(failure(
                    "ReportControl child belongs to another node".into(),
                ));
            }
            if child.opaque {
                continue;
            }
            let slot = match child.name.as_str() {
                "TrgOps" => &mut trigger_node,
                "OptFields" => &mut options_node,
                "RptEnabled" => &mut enabled_node,
                _ => continue,
            };
            if slot.replace(child).is_some() {
                return Err(failure(format!("duplicate {} declaration", child.name)));
            }
        }
        let number = |key: &str, default: u32| -> Result<u32, SclBuildError> {
            node.unsigned_attribute(key)
                .map(|value| value.unwrap_or(default))
                .map_err(|_| failure(format!("invalid {key}")))
        };
        let set = control
            .data_set
            .as_ref()
            .ok_or_else(|| failure("ReportControl requires an attached data set".into()))?;
        let reference = format!(
            "{}/{}${set}",
            control.owner.domain(),
            control.owner.logical_node
        );
        let mut triggers = Vec::new();
        if let Some(child) = trigger_node {
            for (key, reason) in [
                ("dchg", InclusionReason::DataChange),
                ("qchg", InclusionReason::QualityChange),
                ("dupd", InclusionReason::DataUpdate),
                ("period", InclusionReason::Integrity),
                ("gi", InclusionReason::GeneralInterrogation),
            ] {
                let flag = child
                    .boolean_attribute(key)
                    .map_err(|_| failure(format!("invalid TrgOps/{key}")))?;
                if key == "gi" && edition_one && flag.is_some() {
                    return Err(failure("TrgOps/gi outside edition profile".into()));
                }
                if flag.unwrap_or(key == "gi" && !edition_one) {
                    triggers.push(reason);
                }
            }
        }
        let mut options = [0u8; 2];
        if let Some(child) = options_node {
            for (key, bit) in [
                ("seqNum", 1usize),
                ("timeStamp", 2),
                ("reasonCode", 3),
                ("dataSet", 4),
                ("dataRef", 5),
                ("bufOvfl", 6),
                ("entryID", 7),
                ("configRef", 8),
            ] {
                let flag = child
                    .boolean_attribute(key)
                    .map_err(|_| failure(format!("invalid OptFields/{key}")))?;
                if key == "bufOvfl" && edition_one && flag.is_some() {
                    return Err(failure("OptFields/bufOvfl outside edition profile".into()));
                }
                if flag.unwrap_or(key == "bufOvfl" && !edition_one && control.buffered) {
                    options[bit / 8] |= 0x80 >> (bit % 8);
                }
            }
        }
        let indexed = control
            .report_is_indexed(graph)
            .map_err(|_| failure("invalid indexed".into()))?;
        let configuration_revision = node
            .unsigned_attribute("confRev")
            .map_err(|_| failure("invalid confRev".into()))?
            .ok_or_else(|| failure("missing confRev".into()))?;
        let count = match enabled_node {
            Some(child) => child
                .unsigned_attribute("max")
                .map_err(|_| failure("invalid RptEnabled/max".into()))?
                .unwrap_or(1),
            None => 1,
        };
        if count == 0 || count > 16 || (!indexed && count != 1) {
            return Err(failure("report instance count limit".into()));
        }
        for index in 1..=count {
            let fc = if control.buffered { "BR" } else { "RP" };
            let suffix = if indexed {
                format!("{index:02}")
            } else {
                String::new()
            };
            let item = format!(
                "{}${fc}${}{suffix}",
                control.owner.logical_node, control.name
            );
            let domain = control.owner.domain();
            let config = ReportConfig {
                report_id: node
                    .attribute("rptID")
                    .filter(|v| !v.is_empty())
                    .map_or_else(|| format!("{domain}/{item}"), str::to_owned),
                data_set: reference.clone(),
                class: if control.buffered {
                    ReportClass::Buffered
                } else {
                    ReportClass::Unbuffered
                },
                configuration_revision,
                buffer_time: u64::from(number("bufTime", 0)?),
                integrity_period: {
                    let value = number("intgPd", 0)?;
                    (value != 0).then_some(u64::from(value))
                },
                triggers: TriggerOptions::from_reasons(triggers.iter().copied()),
            };
            live.add_report_control(
                domain.as_bytes(),
                item.as_bytes(),
                config,
                ReportLimits::default(),
            )
            .map_err(|e| failure(e.to_string()))?;
            live.configure_report_options(&format!("{domain}/{item}"), options)
                .map_err(|e| failure(e.to_string()))?;
        }
    }
    settings::attach(&mut live, graph, instances, selection, limits)?;
    logs::attach(&mut live, graph, selection)?;
    Ok(live)
}
