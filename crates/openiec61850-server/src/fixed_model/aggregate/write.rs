//! Atomic ordinary-FC aggregate writes over existing declarations; local provisional profile.
use super::Node;
use crate::fixed_model::{
    AlternateAccess, AlternateAccessStep, AssociationId, AuthorizationPolicy, AuthorizationSubject,
    AuthorizedService, BranchAccessPolicy, Data, FixedMmsModel, FixedModelError,
    OBJECT_ACCESS_DENIED, ObjectName, TYPE_INCONSISTENT, VariableSpecification, WriteResult,
    decode_data, encode_data, is_authorized_name, replace_selected_data, type_attributes,
};
use alloc::{collections::BTreeMap, vec::Vec};
use openiec61850_mms::variable_access::{AlternateAccessBranch, VariableAccessLimits};

pub(in crate::fixed_model) struct Target<'a> {
    pub(in crate::fixed_model) index: usize,
    pub(in crate::fixed_model) access: Option<AlternateAccess<'a>>,
}
enum Plan<'a> {
    Rejected(WriteResult),
    Ready {
        values: Vec<(usize, Vec<u8>)>,
        targets: Vec<Target<'a>>,
    },
}
impl FixedMmsModel {
    #[allow(
        clippy::option_option,
        reason = "Outer option identifies aggregate; inner option identifies valid selection"
    )]
    pub(in crate::fixed_model) fn aggregate_write_targets<'a>(
        &self,
        spec: &VariableSpecification<'a>,
    ) -> Option<Option<Vec<Target<'a>>>> {
        let tree = self.aggregate_tree(spec.name)?;
        Some(targets(&tree, spec.alternate_access.as_ref()))
    }
    fn physical_aggregate<'a>(&'a self, nodes: &[Node]) -> Result<Data<'a>, FixedModelError> {
        nodes
            .iter()
            .map(|node| match node.leaf {
                Some(index) => {
                    decode_data(&self.variables[index].encoded_value).map_err(FixedModelError::Data)
                }
                None => self.physical_aggregate(&node.children),
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Data::Structure)
    }
    fn prepare_aggregate_write<'a>(
        &self,
        spec: &VariableSpecification<'a>,
        value: &Data<'_>,
        remote: bool,
        permit: &impl Fn(usize) -> bool,
    ) -> Option<Result<Plan<'a>, FixedModelError>> {
        let tree = self.aggregate_tree(spec.name)?;
        let selected = targets(&tree, spec.alternate_access.as_ref());
        Some(self.prepare_selected_write(&tree, selected, spec, value, remote, permit))
    }

    fn prepare_selected_write<'a>(
        &self,
        tree: &[Node],
        selected: Option<Vec<Target<'a>>>,
        spec: &VariableSpecification<'a>,
        value: &Data<'_>,
        remote: bool,
        permit: &impl Fn(usize) -> bool,
    ) -> Result<Plan<'a>, FixedModelError> {
        let reject = |code| Ok(Plan::Rejected(WriteResult::Failure(code)));
        let ObjectName::DomainSpecific { item_id, .. } = spec.name else {
            unreachable!()
        };
        // Service-owned FCs cannot be mutated via a synthesized process structure.
        if !matches!(
            item_id.split(|b| *b == b'$').nth(1),
            Some(b"ST" | b"MX" | b"CF" | b"DC" | b"SP" | b"SV" | b"EX" | b"SR" | b"OR" | b"BL")
        ) || item_id.split(|b| *b == b'$').any(|part| part == b"SGCB")
        {
            return reject(OBJECT_ACCESS_DENIED);
        }
        if self.branch_access == BranchAccessPolicy::Disabled
            && matches!(spec.alternate_access, Some(AlternateAccess::Branches(_)))
        {
            return reject(TYPE_INCONSISTENT);
        }
        let Some(targets) = selected else {
            return reject(TYPE_INCONSISTENT);
        };
        if targets.iter().any(|target| {
            self.variables[target.index]
                .item
                .split(|b| *b == b'$')
                .any(|part| part == b"SGCB")
                || self.control_or_setting_owns(target.index)
                || self
                    .logs
                    .iter()
                    .any(|log| log.fields.contains(&target.index))
        }) {
            return reject(OBJECT_ACCESS_DENIED);
        }
        if targets
            .iter()
            .any(|target| !permit(target.index) || (remote && !self.remote_writable[target.index]))
        {
            return reject(OBJECT_ACCESS_DENIED);
        }
        let Some(kind) = self.aggregate_schema(tree) else {
            return reject(TYPE_INCONSISTENT);
        };
        encode_data(value, &mut Vec::new()).map_err(FixedModelError::Data)?;
        let mut current = self.physical_aggregate(tree)?;
        if !replace_selected_data(
            &mut current,
            spec.alternate_access.as_ref(),
            &type_attributes::schema(&kind),
            value,
        ) || !kind.accepts_value(&current)
        {
            return reject(TYPE_INCONSISTENT);
        }
        let mut values = Vec::new();
        flatten(tree, &current, &targets, &mut values)?;
        for (index, bytes) in &values {
            if let Some(rule) = &self.enum_rules[*index] {
                let value =
                    openiec61850_mms::data::decode_data(bytes).map_err(FixedModelError::Data)?;
                if !rule.accepts(&value) {
                    return reject(crate::fixed_model::OBJECT_VALUE_INVALID);
                }
            }
        }
        Ok(Plan::Ready { values, targets })
    }
    /// Stage values without events; the enclosing trusted batch performs one final admission.
    pub(in crate::fixed_model) fn write_aggregate_values(
        &mut self,
        spec: &VariableSpecification<'_>,
        value: &Data<'_>,
    ) -> Option<Result<WriteResult, FixedModelError>> {
        let plan = self.prepare_aggregate_write(spec, value, false, &|_| true)?;
        Some(plan.map(|plan| match plan {
            Plan::Rejected(result) => result,
            Plan::Ready { values, .. } => {
                for (index, bytes) in values {
                    self.variables[index].encoded_value = bytes;
                }
                WriteResult::Success
            }
        }))
    }
    pub(in crate::fixed_model) fn write_aggregate(
        &mut self,
        spec: &VariableSpecification<'_>,
        value: &Data<'_>,
        remote: bool,
        permit: &impl Fn(usize) -> bool,
    ) -> Option<Result<WriteResult, FixedModelError>> {
        let plan = self.prepare_aggregate_write(spec, value, remote, permit)?;
        Some(plan.and_then(|plan| self.commit_aggregate_write(plan)))
    }

    fn commit_aggregate_write(&mut self, plan: Plan<'_>) -> Result<WriteResult, FixedModelError> {
        let (values, targets) = match plan {
            Plan::Rejected(result) => return Ok(result),
            Plan::Ready { values, targets } => (values, targets),
        };
        let names: Vec<_> = targets
            .iter()
            .map(|target| {
                let variable = &self.variables[target.index];
                (
                    variable.domain.clone(),
                    variable.item.clone(),
                    target.access.clone(),
                )
            })
            .collect();
        let specs: Vec<_> = names
            .iter()
            .map(|(domain, item, access)| VariableSpecification {
                name: ObjectName::DomainSpecific {
                    domain_id: domain,
                    item_id: item,
                },
                alternate_access: access.clone(),
            })
            .collect();
        let previous: Vec<_> = values
            .into_iter()
            .map(|(index, bytes)| {
                (
                    index,
                    core::mem::replace(&mut self.variables[index].encoded_value, bytes),
                )
            })
            .collect();
        if let Err(error) = self.record_process_events(&specs) {
            for (index, bytes) in previous {
                self.variables[index].encoded_value = bytes;
            }
            return Err(error);
        }
        Ok(WriteResult::Success)
    }
    pub(in crate::fixed_model) fn write_remote_guarded<P: AuthorizationPolicy + ?Sized>(
        &mut self,
        spec: &VariableSpecification<'_>,
        value: &Data<'_>,
        owner: AssociationId,
        authorization: Option<(AuthorizationSubject<'_>, &P)>,
    ) -> Result<WriteResult, FixedModelError> {
        if let Some(AlternateAccess::Component(component)) = &spec.alternate_access
            && let ObjectName::DomainSpecific { domain_id, .. } = spec.name
            && let Some(report) = self
                .reports
                .iter()
                .find(|report| report.is_aggregate(spec.name))
        {
            let Some(item) = report.component_item(component) else {
                return Ok(WriteResult::Failure(
                    crate::fixed_model::OBJECT_NON_EXISTENT,
                ));
            };
            let item = item.to_vec();
            let name = ObjectName::DomainSpecific {
                domain_id,
                item_id: &item,
            };
            if authorization.is_some_and(|(subject, policy)| {
                !is_authorized_name(policy, subject, AuthorizedService::Write, name)
            }) {
                return Ok(WriteResult::Failure(OBJECT_ACCESS_DENIED));
            }
            return self.write_remote(
                &VariableSpecification {
                    name,
                    alternate_access: None,
                },
                value,
                owner,
            );
        }
        let Some(tree) = self.aggregate_tree(spec.name) else {
            return self.write_remote(spec, value, owner);
        };
        let Some(targets) = targets(&tree, spec.alternate_access.as_ref()) else {
            return Ok(WriteResult::Failure(TYPE_INCONSISTENT));
        };
        // Dispatch at most one complete command. Several callbacks may have
        // independent side effects that cannot be rolled back together.
        if let Some(variable) = self.selected_service_field(spec, &targets) {
            let domain = variable.domain.clone();
            let item = variable.item.clone();
            let leaf = VariableSpecification {
                name: ObjectName::DomainSpecific {
                    domain_id: &domain,
                    item_id: &item,
                },
                alternate_access: None,
            };
            if authorization.is_some_and(|(subject, policy)| {
                !is_authorized_name(policy, subject, AuthorizedService::Write, leaf.name)
            }) {
                return Ok(WriteResult::Failure(OBJECT_ACCESS_DENIED));
            }
            let value = if matches!(spec.alternate_access, Some(AlternateAccess::Branches(_))) {
                let Data::Structure(fields) = value else {
                    return Ok(WriteResult::Failure(TYPE_INCONSISTENT));
                };
                let [field] = fields.as_slice() else {
                    return Ok(WriteResult::Failure(TYPE_INCONSISTENT));
                };
                field
            } else {
                value
            };
            return self.write_remote(&leaf, value, owner);
        }
        let mut permitted = BTreeMap::new();
        if let Some((subject, policy)) = authorization {
            for target in &targets {
                permitted.entry(target.index).or_insert_with(|| {
                    let variable = &self.variables[target.index];
                    is_authorized_name(
                        policy,
                        subject,
                        AuthorizedService::Write,
                        ObjectName::DomainSpecific {
                            domain_id: &variable.domain,
                            item_id: &variable.item,
                        },
                    )
                });
            }
        }
        let plan =
            self.prepare_selected_write(&tree, Some(targets), spec, value, true, &|index| {
                authorization.is_none() || permitted.get(&index) == Some(&true)
            })?;
        self.commit_aggregate_write(plan)
    }

    pub(in crate::fixed_model) fn selected_service_field(
        &self,
        spec: &VariableSpecification<'_>,
        targets: &[Target<'_>],
    ) -> Option<&super::super::FixedVariable> {
        let [target] = targets else { return None };
        let ObjectName::DomainSpecific { item_id, .. } = spec.name else {
            return None;
        };
        if self.branch_access == BranchAccessPolicy::Disabled
            && matches!(spec.alternate_access, Some(AlternateAccess::Branches(_)))
        {
            return None;
        }
        let variable = &self.variables[target.index];
        (target.access.is_none()
            && (self.control_or_setting_owns(target.index)
                || self
                    .logs
                    .iter()
                    .any(|log| log.fields.contains(&target.index)))
            && selects_exact_leaf(item_id, &variable.item, spec.alternate_access.as_ref()))
        .then_some(variable)
    }
}
fn selects_exact_leaf(parent: &[u8], leaf: &[u8], access: Option<&AlternateAccess<'_>>) -> bool {
    let Some(suffix) = leaf
        .strip_prefix(parent)
        .and_then(|rest| rest.strip_prefix(b"$"))
    else {
        return false;
    };
    match access {
        Some(AlternateAccess::Component(name)) => suffix == *name,
        Some(AlternateAccess::Path(path)) => path_selects_leaf(suffix, path),
        Some(AlternateAccess::Branches(branches)) => match branches.as_slice() {
            [AlternateAccessBranch::Named { path, .. }] => path_selects_leaf(suffix, path),
            _ => false,
        },
        _ => false,
    }
}

fn path_selects_leaf(suffix: &[u8], path: &[AlternateAccessStep<'_>]) -> bool {
    suffix
        .split(|byte| *byte == b'$')
        .map(AlternateAccessStep::Component)
        .eq(path.iter().copied())
}

fn all_targets(nodes: &[Node], out: &mut Vec<Target<'_>>) -> Option<()> {
    for node in nodes {
        if let Some(index) = node.leaf {
            if out.len() >= VariableAccessLimits::default().max_items {
                return None;
            }
            out.push(Target {
                index,
                access: None,
            });
        } else {
            all_targets(&node.children, out)?;
        }
    }
    Some(())
}
fn path_targets<'a>(
    nodes: &[Node],
    path: &[AlternateAccessStep<'a>],
    out: &mut Vec<Target<'a>>,
) -> Option<()> {
    let Some((first, rest)) = path.split_first() else {
        return all_targets(nodes, out);
    };
    let AlternateAccessStep::Component(name) = first else {
        return None;
    };
    let node = nodes.iter().find(|node| node.name == *name)?;
    if let Some(index) = node.leaf {
        if out.len() >= VariableAccessLimits::default().max_items {
            return None;
        }
        out.push(Target {
            index,
            access: (!rest.is_empty()).then(|| AlternateAccess::Path(rest.to_vec())),
        });
        Some(())
    } else {
        path_targets(&node.children, rest, out)
    }
}
fn targets<'a>(nodes: &[Node], access: Option<&AlternateAccess<'a>>) -> Option<Vec<Target<'a>>> {
    let mut out = Vec::new();
    let limits = VariableAccessLimits::default();
    match access {
        Some(AlternateAccess::Path(path)) if path.len() > limits.max_alternate_access_depth => {
            return None;
        }
        Some(AlternateAccess::Branches(branches)) if branches.len() > limits.max_items => {
            return None;
        }
        _ => {}
    }
    match access {
        None => all_targets(nodes, &mut out)?,
        Some(AlternateAccess::Component(name)) => {
            path_targets(nodes, &[AlternateAccessStep::Component(name)], &mut out)?;
        }
        Some(AlternateAccess::Path(path)) => path_targets(nodes, path, &mut out)?,
        Some(AlternateAccess::Branches(branches)) => {
            for branch in branches {
                let (AlternateAccessBranch::Unnamed(path)
                | AlternateAccessBranch::Named { path, .. }) = branch;
                if path.len() > limits.max_alternate_access_depth {
                    return None;
                }
                path_targets(nodes, path, &mut out)?;
            }
        }
        _ => return None,
    }
    (!out.is_empty()).then_some(out)
}
fn flatten(
    nodes: &[Node],
    data: &Data<'_>,
    targets: &[Target<'_>],
    out: &mut Vec<(usize, Vec<u8>)>,
) -> Result<(), FixedModelError> {
    let Data::Structure(fields) = data else {
        return Err(FixedModelError::InvalidComponentSchema);
    };
    if nodes.len() != fields.len() {
        return Err(FixedModelError::InvalidComponentSchema);
    }
    for (node, value) in nodes.iter().zip(fields) {
        if let Some(index) = node.leaf {
            if targets.iter().any(|target| target.index == index) {
                let mut bytes = Vec::new();
                encode_data(value, &mut bytes).map_err(FixedModelError::Data)?;
                out.push((index, bytes));
            }
        } else {
            flatten(&node.children, value, targets, out)?;
        }
    }
    Ok(())
}
