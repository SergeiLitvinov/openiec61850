//! Resolve declared journals within the selected IED/AccessPoint before LogControl binding.
//! Independently authored runtime profile; cross-edition/normative acceptance is pending.
use super::{EngineeringDocument, FixedMmsModel, SclBuildError, SclServerSelection};
use crate::logging::{LogLimits, LogStore};
use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
};
use openiec61850_mms::{
    journal::JournalLimits,
    variable_access::{ObjectName, VariableSpecification},
};

// Explicit compatibility identity for an omitted Log/@name. Edition acceptance remains
// provisional; an explicitly empty attribute is not silently rewritten to this name.
const UNNAMED_LOG: &str = "GeneralLog";
fn log_name(node: &openiec61850_scl::engineering::EngineeringNode) -> Result<&str, &'static str> {
    match node.attribute("name") {
        None => Ok(UNNAMED_LOG),
        Some("") => Err("empty Log/name is outside the selected runtime profile"),
        Some(name) => Ok(name),
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "Resolve all declared journal identities before binding producers in one construction pass"
)]
pub(super) fn attach(
    live: &mut FixedMmsModel,
    graph: &EngineeringDocument,
    selection: SclServerSelection<'_>,
) -> Result<(), SclBuildError> {
    let mut journals = BTreeMap::new();
    for (index, node) in graph
        .nodes
        .iter()
        .enumerate()
        .filter(|(_, node)| !node.opaque && node.name == "Log")
    {
        let Some(owner) = graph.owner(index) else {
            continue;
        };
        if owner.ied != selection.ied_name || owner.access_point != selection.access_point_name {
            continue;
        }
        let fail = |detail: String| SclBuildError::Reference {
            span: node.span,
            detail,
        };
        let name = log_name(node).map_err(|detail| fail(detail.into()))?;
        let reference = format!("{}/{}${name}", owner.domain(), owner.logical_node);
        let key = (owner.logical_device, owner.logical_node, name);
        if journals.contains_key(&key) {
            return Err(fail("duplicate scoped Log identity".into()));
        }
        live.add_journal(
            reference.clone(),
            reference.clone(),
            LogStore::new(LogLimits::default()).map_err(|e| fail(e.to_string()))?,
            JournalLimits::default(),
        )
        .map_err(|e| fail(e.to_string()))?;
        journals.insert(key, reference);
    }
    for control in graph.controls.iter().filter(|c| {
        c.owner.ied == selection.ied_name
            && c.owner.access_point == selection.access_point_name
            && c.kind == openiec61850_scl::engineering::ControlBlockKind::Log
    }) {
        let node = graph
            .nodes
            .get(control.node)
            .ok_or_else(|| SclBuildError::Reference {
                span: openiec61850_scl::SourceSpan { start: 0, end: 0 },
                detail: "LogControl node is missing".into(),
            })?;
        let fail = |detail: String| SclBuildError::Reference {
            span: node.span,
            detail,
        };
        if node.opaque
            || node.name != "LogControl"
            || graph.owner(control.node).as_ref() != Some(&control.owner)
        {
            return Err(fail(
                "LogControl node or owner does not match its declaration".into(),
            ));
        }
        let set = control.data_set.as_deref().unwrap_or("");
        let log = node
            .attribute("logName")
            .ok_or_else(|| fail("LogControl requires logName".into()))?;
        if graph
            .nodes
            .first()
            .is_some_and(|root| root.attribute("version").is_none())
        {
            for name in ["ldInst", "prefix", "lnClass", "lnInst", "bufTime"] {
                if node.attribute(name).is_some() {
                    return Err(fail(format!("LogControl/{name} outside edition profile")));
                }
            }
        }
        let target_ld = node
            .attribute("ldInst")
            .filter(|value| !value.is_empty())
            .unwrap_or(&control.owner.logical_device);
        let target_logical_node = format!(
            "{}{}{}",
            node.attribute("prefix").unwrap_or(""),
            node.attribute("lnClass").unwrap_or("LLN0"),
            node.attribute("lnInst").unwrap_or("")
        );
        let journal = if log.is_empty() {
            ""
        } else {
            journals
                .get(&(target_ld.into(), target_logical_node.clone(), log))
                .map(String::as_str)
                .ok_or_else(|| {
                    fail(format!(
                        "unresolved Log {target_ld}/{target_logical_node}${log}"
                    ))
                })?
        };
        let domain = control.owner.domain();
        let item = format!("{}$LG${}", control.owner.logical_node, control.name);
        let set = if set.is_empty() {
            String::new()
        } else {
            format!("{domain}/{}${set}", control.owner.logical_node)
        };
        let period = node
            .unsigned_attribute("intgPd")
            .map_err(|_| fail("invalid log intgPd".into()))?
            .unwrap_or(0);
        let mut triggers = 0u8;
        let mut has_trigger_options = false;
        for &index in &node.children {
            let child = graph
                .nodes
                .get(index)
                .ok_or_else(|| fail("LogControl child is missing".into()))?;
            if child.parent != Some(control.node) {
                return Err(fail("LogControl child belongs to another node".into()));
            }
            if child.opaque || child.name != "TrgOps" {
                continue;
            }
            if has_trigger_options {
                return Err(fail("duplicate log TrgOps declaration".into()));
            }
            has_trigger_options = true;
            for (key, mask) in [("dchg", 64), ("qchg", 32), ("dupd", 16), ("period", 8)] {
                if child
                    .boolean_attribute(key)
                    .map_err(|_| fail(format!("invalid log TrgOps/{key}")))?
                    .unwrap_or(false)
                {
                    triggers |= mask;
                }
            }
        }
        let include_reason = node
            .boolean_attribute("reasonCode")
            .map_err(|_| fail("invalid log reasonCode".into()))?
            .unwrap_or(true);
        live.add_log_control_with_reason(
            domain.as_bytes(),
            item.as_bytes(),
            &set,
            journal,
            period,
            triggers,
            include_reason,
        )
        .map_err(|e| fail(e.to_string()))?;
        if node
            .boolean_attribute("logEna")
            .map_err(|_| fail("invalid logEna".into()))?
            .unwrap_or(!log.is_empty() && !set.is_empty())
        {
            if log.is_empty() || set.is_empty() {
                return Err(fail("unbound LogControl cannot be enabled".into()));
            }
            let name = format!("{item}$LogEna");
            live.update_local(
                &VariableSpecification {
                    name: ObjectName::DomainSpecific {
                        domain_id: domain.as_bytes(),
                        item_id: name.as_bytes(),
                    },
                    alternate_access: None,
                },
                &openiec61850_mms::data::Data::Boolean(true),
            )
            .map_err(|e| fail(e.to_string()))?;
        }
    }
    Ok(())
}
