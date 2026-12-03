//! FCDA syntax/choices compose the same declaration path engine used by the original C inspector.
use super::{
    EngineeringError, EngineeringWork, InspectionNodeId, InspectionTypeView,
    InstanceArraySelection, InstancePage, error,
};
use crate::engineering::{FcdaComponents, FcdaComponentsError as E};
type Parsed<'a> = (usize, FcdaComponents<'a>);
impl<'a> InspectionTypeView<'a> {
    pub(super) fn path(
        &self,
        logical_node: InspectionNodeId<'_>,
        declaration: usize,
        choices: &[InstanceArraySelection],
        page: &mut InstancePage<'a>,
        work: &mut EngineeringWork<'_>,
    ) -> Result<Option<Parsed<'a>>, EngineeringError> {
        let node = &self.document.nodes[declaration];
        let ln = self.document.node(logical_node)?;
        let Some(type_id) = ln.attribute("lnType").filter(|value| !value.is_empty()) else {
            page.path_diagnostic = 6;
            return Ok(None);
        };
        let mut start = None;
        for (index, row) in self.data.rows.iter().enumerate() {
            work.checkpoint(
                node.opening,
                row.fields[0].len().saturating_add(type_id.len()),
            )?;
            if row.node.kind == 1 && row.fields[0] == type_id && start.replace(index).is_some() {
                page.path_diagnostic = 7;
                return Ok(None);
            }
        }
        let Some(start) = start else {
            page.path_diagnostic = 6;
            return Ok(None);
        };
        let class = if ln.name == "LN0" {
            "LLN0"
        } else {
            ln.attribute("lnClass").unwrap_or("")
        };
        if self.data.rows[start].fields[1] != class {
            page.path_diagnostic = 10;
            return Ok(None);
        }
        match node.fcda_components(
            choices
                .iter()
                .map(|choice| (choice.component, choice.index)),
            work,
        ) {
            Ok(path) => Ok(Some((start, path))),
            Err(E::Component(component)) => {
                page.path_diagnostic = 10;
                page.failed_component = component;
                Ok(None)
            }
            Err(E::Index(component)) => {
                page.path_diagnostic = 3;
                page.failed_component = component;
                Ok(None)
            }
            Err(E::Choice(_)) => Err(error(
                node.opening,
                "SCL_ARGUMENT",
                "invalid intermediate array choice",
            )),
            Err(E::Operation(error)) => Err(error),
        }
    }
}
