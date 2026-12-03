//! Compare exact logical FCDA paths without guessing an array ancestor or branch.
use super::Member;
use crate::variable_access::{
    AlternateAccess, AlternateAccessStep, ObjectName, VariableSpecification,
};
pub(super) fn representation_reason(
    actual: &VariableSpecification<'_>,
) -> Option<crate::ied::scl_values::ProjectionReason> {
    use crate::ied::scl_values::ProjectionReason as R;
    if !matches!(actual.name, ObjectName::DomainSpecific { .. }) {
        return Some(R::Unsupported);
    }
    match &actual.alternate_access {
        None | Some(AlternateAccess::Component(_) | AlternateAccess::Index(_)) => None,
        Some(AlternateAccess::Path(steps)) if steps.len() > 64 => Some(R::Quota),
        Some(AlternateAccess::Path(steps))
            if steps.iter().all(|step| {
                matches!(
                    step,
                    AlternateAccessStep::Component(_) | AlternateAccessStep::Index(_)
                )
            }) =>
        {
            None
        }
        _ => Some(R::Unsupported),
    }
}
pub(super) fn matches(actual: &VariableSpecification<'_>, expected: &Member) -> bool {
    let ObjectName::DomainSpecific { domain_id, item_id } = actual.name else {
        return false;
    };
    if domain_id != expected.domain.as_bytes() || item_id.is_empty() {
        return false;
    }
    let Some(mut suffix) = expected.item.as_bytes().strip_prefix(item_id) else {
        return false;
    };
    let mut index = None;
    let mut component = expected.component_after_index.as_deref().map(str::as_bytes);
    let mut apply = |step: AlternateAccessStep<'_>| -> bool {
        match step {
            AlternateAccessStep::Component(name)
                if index.is_none() && !name.is_empty() && !name.contains(&b'$') =>
            {
                let Some(rest) = suffix
                    .strip_prefix(b"$")
                    .and_then(|rest| rest.strip_prefix(name))
                else {
                    return false;
                };
                if !rest.is_empty() && !rest.starts_with(b"$") {
                    return false;
                }
                suffix = rest;
                true
            }
            AlternateAccessStep::Index(value) if index.is_none() && suffix.is_empty() => {
                index = Some(value);
                true
            }
            AlternateAccessStep::Component(name)
                if index.is_some() && !name.is_empty() && !name.contains(&b'$') =>
            {
                let Some(rest) = component.and_then(|path| path.strip_prefix(name)) else {
                    return false;
                };
                if rest.is_empty() {
                    component = None;
                } else if let Some(next) = rest.strip_prefix(b"$") {
                    component = Some(next);
                } else {
                    return false;
                }
                true
            }
            _ => false,
        }
    };
    let admitted = match &actual.alternate_access {
        None => true,
        Some(AlternateAccess::Component(name)) => apply(AlternateAccessStep::Component(name)),
        Some(AlternateAccess::Index(value)) => apply(AlternateAccessStep::Index(*value)),
        Some(AlternateAccess::Path(steps)) if steps.len() <= 64 => {
            steps.iter().copied().all(&mut apply)
        }
        _ => false,
    };
    admitted && suffix.is_empty() && index == expected.index && component.is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use AlternateAccessStep::{Component, Index};
    use alloc::vec;

    #[test]
    fn compares_index_and_subsequent_component_boundaries() {
        let expected = Member {
            domain: "testComplexArray".into(),
            item: "MHAI1$MX$HA$phsAHar".into(),
            index: Some(11),
            component_after_index: Some("cVal$mag$f".into()),
        };
        let check = |path| {
            matches(
                &VariableSpecification {
                    name: ObjectName::DomainSpecific {
                        domain_id: expected.domain.as_bytes(),
                        item_id: expected.item.as_bytes(),
                    },
                    alternate_access: Some(AlternateAccess::Path(path)),
                },
                &expected,
            )
        };
        assert!(check(vec![
            Index(11),
            Component(b"cVal"),
            Component(b"mag"),
            Component(b"f")
        ]));
        for path in [
            vec![
                Index(10),
                Component(b"cVal"),
                Component(b"mag"),
                Component(b"f"),
            ],
            vec![Index(11), Component(b"cVal$mag$f")],
            vec![Index(11), Component(b"cVal"), Component(b"mag")],
            vec![
                Component(b"cVal"),
                Index(11),
                Component(b"mag"),
                Component(b"f"),
            ],
        ] {
            assert!(!check(path));
        }
    }
}
