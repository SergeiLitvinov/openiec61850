//! Copy an admitted directory once; subsequent type requests never reparse the full list.
use crate::ied::scl_values::{
    ProjectionDiagnostic as D, ProjectionReason as R, ProjectionStage as S,
};
use crate::{
    client::DataSetAttributes,
    variable_access::{
        AlternateAccess, AlternateAccessStep, ObjectName, type_description::TypeDescription,
    },
};
use alloc::vec::Vec;
fn fail(reason: R, message: &'static str) -> D {
    D::new(S::MemberType, reason, message)
}
type SelectedTypeShape<'a> = (&'a TypeDescription, Vec<(usize, u32)>);

enum Step {
    Component(Vec<u8>),
    Index(u32),
}
pub(crate) struct Column {
    domain: Vec<u8>,
    item: Vec<u8>,
    steps: Vec<Step>,
}
pub(crate) fn capture(directory: &DataSetAttributes) -> Result<Vec<Column>, D> {
    directory
        .as_borrowed()
        .variables
        .into_iter()
        .enumerate()
        .map(|(index, member)| {
            let ObjectName::DomainSpecific { domain_id, item_id } = member.name else {
                return Err(fail(R::Unsupported, "SCL projection column scope").at_member(index));
            };
            let convert = |(selection, step): (usize, AlternateAccessStep<'_>)| match step {
                AlternateAccessStep::Component(name) => Ok(Step::Component(name.to_vec())),
                AlternateAccessStep::Index(index) => Ok(Step::Index(index)),
                _ => Err(fail(R::Unsupported, "unsupported SCL selected type access")
                    .at_member(index)
                    .at_selection(selection)),
            };
            let steps = match member.alternate_access {
                None => Vec::new(),
                Some(AlternateAccess::Component(name)) => {
                    alloc::vec![convert((0, AlternateAccessStep::Component(name)))?]
                }
                Some(AlternateAccess::Index(index)) => {
                    alloc::vec![convert((0, AlternateAccessStep::Index(index)))?]
                }
                Some(AlternateAccess::Path(steps)) if steps.len() <= 64 => steps
                    .into_iter()
                    .enumerate()
                    .map(convert)
                    .collect::<Result<Vec<_>, _>>()?,
                _ => {
                    return Err(fail(R::Unsupported, "unsupported SCL selected type access")
                        .at_member(index));
                }
            };
            Ok(Column {
                domain: domain_id.to_vec(),
                item: item_id.to_vec(),
                steps,
            })
        })
        .collect()
}
impl Column {
    pub(crate) fn name(&self) -> ObjectName<'_> {
        ObjectName::DomainSpecific {
            domain_id: &self.domain,
            item_id: &self.item,
        }
    }
    pub(crate) fn selected_type_shape<'a>(
        &self,
        root: &'a TypeDescription,
    ) -> Result<SelectedTypeShape<'a>, D> {
        let mut kind = root;
        let mut indexed_counts = Vec::new();
        for (selection, step) in self.steps.iter().enumerate() {
            kind = match (kind, step) {
                (TypeDescription::Structure(fields), Step::Component(name)) => {
                    let mut matching = fields
                        .iter()
                        .filter(|field| field.name.as_ref() == Some(name));
                    let field = matching.next().ok_or_else(|| {
                        fail(R::ComponentMissing, "SCL selected type component")
                            .at_selection(selection)
                            .names(name, &[])
                    })?;
                    if matching.next().is_some() {
                        return Err(fail(
                            R::ComponentAmbiguous,
                            "SCL selected type ambiguous component",
                        )
                        .at_selection(selection)
                        .names(name, &[]));
                    }
                    &field.description
                }
                (TypeDescription::Array { count, element }, Step::Index(index))
                    if index < count =>
                {
                    indexed_counts.push((selection, *count));
                    element
                }
                (TypeDescription::Array { count, .. }, Step::Index(_)) => {
                    let mut diagnostic = fail(R::ArrayCardinality, "SCL selected type shape/index")
                        .at_selection(selection);
                    diagnostic.detail.observed_count = Some(*count as usize);
                    return Err(diagnostic);
                }
                _ => {
                    return Err(fail(R::SchemaMismatch, "SCL selected type shape/index")
                        .at_selection(selection));
                }
            }
        }
        Ok((kind, indexed_counts))
    }
}
