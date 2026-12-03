//! Experimental ordered-Structure branch execution; ISO 9506-1/-2:2003 Ed.2.
//! Verification: PROVISIONAL, application opt-in only. This is a local contract,
//! not a normative interpretation. Report rebinding remains unsupported.
use super::{
    AlternateAccessStep, ComponentSchema, Data, encode_data, replace_data_path, same_data_shape,
    select_data_path,
};
use alloc::collections::BTreeSet;
#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;
use openiec61850_mms::data::DataLimits;
use openiec61850_mms::variable_access::AlternateAccessBranch;

pub(super) fn path<'a, 'b>(branch: &'b AlternateAccessBranch<'a>) -> &'b [AlternateAccessStep<'a>] {
    match branch {
        AlternateAccessBranch::Unnamed(path) | AlternateAccessBranch::Named { path, .. } => path,
    }
}

fn valid_names(branches: &[AlternateAccessBranch<'_>]) -> bool {
    let mut names = BTreeSet::new();
    !branches.is_empty()
        && branches.iter().all(|branch| match branch {
            AlternateAccessBranch::Unnamed(path) => !path.is_empty(),
            AlternateAccessBranch::Named {
                component_name,
                path,
            } => !path.is_empty() && names.insert(*component_name),
        })
}

/// Conservative pre-encoding budget: ten header octets for each container.
/// Scalar encoding is already bounded by the ordinary MMS Data limits.
struct Budget {
    values: usize,
    octets: usize,
}
impl Budget {
    fn new() -> Self {
        let limits = DataLimits::default();
        Self {
            values: limits.max_values - 1,
            octets: limits.max_encoded_size - 10,
        }
    }
    fn charge(&mut self, value: &Data<'_>, depth: usize) -> Option<()> {
        if depth > DataLimits::default().max_depth {
            return None;
        }
        self.values = self.values.checked_sub(1)?;
        let size = match value {
            Data::Array(values) | Data::Structure(values) => {
                for value in values {
                    self.charge(value, depth + 1)?;
                }
                10
            }
            _ => {
                let mut encoded = Vec::new();
                encode_data(value, &mut encoded).ok()?;
                encoded.len()
            }
        };
        self.octets = self.octets.checked_sub(size)?;
        Some(())
    }
}

pub(super) fn select<'a>(
    value: &Data<'a>,
    branches: &[AlternateAccessBranch<'_>],
    schema: &[ComponentSchema],
) -> Option<Data<'a>> {
    if !valid_names(branches) {
        return None;
    }
    let mut budget = Budget::new();
    let mut results = Vec::new();
    for branch in branches {
        // Each temporary is bounded by the decoded source; completed projections
        // are charged before accumulation to prevent repeated-branch amplification.
        let selected = select_data_path(value.clone(), path(branch), schema)?;
        budget.charge(&selected, 1)?;
        results.push(selected);
    }
    Some(Data::Structure(results))
}

pub(super) fn replace<'a>(
    current: &mut Data<'a>,
    branches: &[AlternateAccessBranch<'_>],
    schema: &[ComponentSchema],
    proposed: &Data<'a>,
) -> bool {
    let Data::Structure(values) = proposed else {
        return false;
    };
    if values.len() != branches.len() {
        return false;
    }
    let Some(selected) = select(current, branches, schema) else {
        return false;
    };
    if !same_data_shape(&selected, proposed) {
        return false;
    }
    let mut targets = BTreeSet::new();
    for branch in branches {
        if !claim_targets(current, path(branch), schema, &mut Vec::new(), &mut targets) {
            return false;
        }
    }
    let mut candidate = current.clone();
    for (branch, value) in branches.iter().zip(values) {
        if !replace_data_path(&mut candidate, path(branch), schema, value) {
            return false;
        }
    }
    *current = candidate;
    true
}

fn claim(target: &[usize], claimed: &mut BTreeSet<Vec<usize>>) -> bool {
    if claimed.len() >= DataLimits::default().max_values {
        return false;
    }
    // Lexicographic neighbours identify duplicate, ancestor and descendant claims.
    if claimed
        .range(..=target.to_vec())
        .next_back()
        .is_some_and(|previous| target.starts_with(previous))
        || claimed
            .range(target.to_vec()..)
            .next()
            .is_some_and(|next| next.starts_with(target))
    {
        return false;
    }
    claimed.insert(target.to_vec());
    true
}

fn claim_targets(
    value: &Data<'_>,
    steps: &[AlternateAccessStep<'_>],
    schema: &[ComponentSchema],
    location: &mut Vec<usize>,
    claimed: &mut BTreeSet<Vec<usize>>,
) -> bool {
    let Some((step, remainder)) = steps.split_first() else {
        return claim(location, claimed);
    };
    match (step, value) {
        (AlternateAccessStep::Component(name), Data::Structure(values)) => {
            let Some(index) = schema.iter().position(|entry| entry.name == *name) else {
                return false;
            };
            let Some(value) = values.get(index) else {
                return false;
            };
            location.push(index);
            let success =
                claim_targets(value, remainder, &schema[index].children, location, claimed);
            location.pop();
            success
        }
        (AlternateAccessStep::Index(index), Data::Array(values)) => {
            let Ok(index) = usize::try_from(*index) else {
                return false;
            };
            let Some(value) = values.get(index) else {
                return false;
            };
            location.push(index);
            let success = claim_targets(value, remainder, schema, location, claimed);
            location.pop();
            success
        }
        (
            AlternateAccessStep::IndexRange {
                low_index,
                number_of_elements,
            },
            Data::Array(values),
        ) => {
            let Ok(start) = usize::try_from(*low_index) else {
                return false;
            };
            let Some(end) = usize::try_from(*number_of_elements)
                .ok()
                .and_then(|count| start.checked_add(count))
            else {
                return false;
            };
            let Some(selected) = values.get(start..end) else {
                return false;
            };
            claim_elements(selected, start, remainder, schema, location, claimed)
        }
        (AlternateAccessStep::AllElements, Data::Array(values)) => {
            claim_elements(values, 0, remainder, schema, location, claimed)
        }
        _ => false,
    }
}

fn claim_elements(
    values: &[Data<'_>],
    start: usize,
    remainder: &[AlternateAccessStep<'_>],
    schema: &[ComponentSchema],
    location: &mut Vec<usize>,
    claimed: &mut BTreeSet<Vec<usize>>,
) -> bool {
    for (offset, value) in values.iter().enumerate() {
        location.push(start + offset); // Checked source slice bounds keep this within usize.
        let success = claim_targets(value, remainder, schema, location, claimed);
        location.pop();
        if !success {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unnamed(path: Vec<AlternateAccessStep<'static>>) -> AlternateAccessBranch<'static> {
        AlternateAccessBranch::Unnamed(path)
    }

    #[test]
    fn mixed_branches_preserve_order_ranges_and_atomic_writes() {
        let mut value = Data::Array(vec![Data::Integer(1), Data::Integer(2), Data::Integer(3)]);
        let branches = [
            unnamed(vec![AlternateAccessStep::Index(2)]),
            AlternateAccessBranch::Named {
                component_name: b"first_two",
                path: vec![AlternateAccessStep::IndexRange {
                    low_index: 0,
                    number_of_elements: 2,
                }],
            },
        ];
        assert_eq!(
            select(&value, &branches, &[]),
            Some(Data::Structure(vec![
                Data::Integer(3),
                Data::Array(vec![Data::Integer(1), Data::Integer(2)])
            ]))
        );
        let proposed = Data::Structure(vec![
            Data::Integer(9),
            Data::Array(vec![Data::Integer(7), Data::Integer(8)]),
        ]);
        assert!(replace(&mut value, &branches, &[], &proposed));
        assert_eq!(
            value,
            Data::Array(vec![Data::Integer(7), Data::Integer(8), Data::Integer(9)])
        );
    }

    #[test]
    fn overlapping_indices_ranges_and_whole_values_fail_in_both_orders() {
        for pair in [
            [
                vec![AlternateAccessStep::Index(1)],
                vec![AlternateAccessStep::Index(1)],
            ],
            [
                vec![AlternateAccessStep::IndexRange {
                    low_index: 0,
                    number_of_elements: 2,
                }],
                vec![AlternateAccessStep::Index(1)],
            ],
            [
                vec![AlternateAccessStep::AllElements],
                vec![AlternateAccessStep::Index(0)],
            ],
        ] {
            for reverse in [false, true] {
                let mut branches = pair.clone().map(unnamed);
                if reverse {
                    branches.reverse();
                }
                let mut value = Data::Array(vec![Data::Integer(1), Data::Integer(2)]);
                let original = value.clone();
                let proposed = select(&value, &branches, &[]).unwrap();
                assert!(!replace(&mut value, &branches, &[], &proposed));
                assert_eq!(value, original);
            }
        }
    }

    #[test]
    fn nested_component_targets_can_be_disjoint_or_ancestor_overlapping() {
        let schema = vec![
            ComponentSchema {
                name: b"x".to_vec(),
                children: vec![],
            },
            ComponentSchema {
                name: b"y".to_vec(),
                children: vec![],
            },
        ];
        let original = Data::Array(vec![Data::Structure(vec![
            Data::Integer(1),
            Data::Integer(2),
        ])]);
        let mut value = original.clone();
        let branches = [
            unnamed(vec![
                AlternateAccessStep::AllElements,
                AlternateAccessStep::Component(b"x"),
            ]),
            unnamed(vec![
                AlternateAccessStep::IndexRange {
                    low_index: 0,
                    number_of_elements: 1,
                },
                AlternateAccessStep::Component(b"y"),
            ]),
        ];
        assert!(replace(
            &mut value,
            &branches,
            &schema,
            &Data::Structure(vec![
                Data::Array(vec![Data::Integer(8)]),
                Data::Array(vec![Data::Integer(9)])
            ])
        ));
        assert_eq!(
            value,
            Data::Array(vec![Data::Structure(vec![
                Data::Integer(8),
                Data::Integer(9)
            ])])
        );
        for reverse in [false, true] {
            let mut branches = [
                unnamed(vec![AlternateAccessStep::Index(0)]),
                unnamed(vec![
                    AlternateAccessStep::Index(0),
                    AlternateAccessStep::Component(b"x"),
                ]),
            ];
            if reverse {
                branches.reverse();
            }
            let before = value.clone();
            let proposed = select(&value, &branches, &schema).unwrap();
            assert!(!replace(&mut value, &branches, &schema, &proposed));
            assert_eq!(value, before);
        }
    }

    #[test]
    fn invalid_branch_late_shape_failure_and_duplicate_labels_do_not_mutate() {
        let original = Data::Array(vec![Data::Integer(1), Data::Integer(2)]);
        let valid = [
            unnamed(vec![AlternateAccessStep::Index(0)]),
            unnamed(vec![AlternateAccessStep::Index(1)]),
        ];
        for proposed in [
            Data::Integer(8),
            Data::Structure(vec![Data::Integer(8)]),
            Data::Structure(vec![Data::Integer(8), Data::Boolean(true)]),
        ] {
            let mut value = original.clone();
            assert!(!replace(&mut value, &valid, &[], &proposed));
            assert_eq!(value, original);
        }
        for branches in [
            vec![
                unnamed(vec![AlternateAccessStep::Index(0)]),
                unnamed(vec![AlternateAccessStep::Index(99)]),
            ],
            vec![unnamed(vec![AlternateAccessStep::Component(b"missing")])],
            vec![
                AlternateAccessBranch::Named {
                    component_name: b"duplicate",
                    path: vec![AlternateAccessStep::Index(0)],
                },
                AlternateAccessBranch::Named {
                    component_name: b"duplicate",
                    path: vec![AlternateAccessStep::Index(1)],
                },
            ],
        ] {
            let mut value = original.clone();
            assert!(select(&value, &branches, &[]).is_none());
            assert!(!replace(
                &mut value,
                &branches,
                &[],
                &Data::Structure(vec![Data::Integer(8), Data::Integer(9)])
            ));
            assert_eq!(value, original);
        }
    }

    #[test]
    fn expanded_projection_budgets_limit_values_depth_and_octets() {
        let branches = [
            unnamed(vec![AlternateAccessStep::AllElements]),
            unnamed(vec![AlternateAccessStep::AllElements]),
        ];
        assert!(select(&Data::Array(vec![Data::Integer(1); 2046]), &branches, &[]).is_some());
        assert!(select(&Data::Array(vec![Data::Integer(1); 2047]), &branches, &[]).is_none());
        let mut nested = Data::Integer(1);
        for _ in 0..DataLimits::default().max_depth {
            nested = Data::Array(vec![nested]);
        }
        // Input is legal at depth 32; the new result Structure would make it 33.
        encode_data(&nested, &mut Vec::new()).unwrap();
        assert!(select(&nested, &branches, &[]).is_none());
        let payload = vec![0; DataLimits::default().max_value_octets];
        let source = Data::Array(vec![Data::OctetString(&payload)]);
        let repeated = vec![unnamed(vec![AlternateAccessStep::Index(0)]); 17];
        assert!(select(&source, &repeated, &[]).is_none());
    }

    #[test]
    fn ordered_structure_has_a_fixed_local_data_vector() {
        let source = Data::Array(vec![Data::Integer(1), Data::Integer(2), Data::Integer(3)]);
        let selected = select(
            &source,
            &[
                unnamed(vec![AlternateAccessStep::Index(2)]),
                unnamed(vec![AlternateAccessStep::Index(0)]),
            ],
            &[],
        )
        .unwrap();
        let mut encoded = Vec::new();
        encode_data(&selected, &mut encoded).unwrap();
        // Project-authored vector for the explicit experimental contract.
        assert_eq!(encoded, [0xa2, 6, 0x85, 1, 3, 0x85, 1, 1]);
    }
}
