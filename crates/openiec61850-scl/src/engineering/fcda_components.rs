//! Shared parsing of original FCDA paths and their explicit intermediate selectors.
use super::{EngineeringError, EngineeringNode, EngineeringWork, error};

/// Bounded FCDA components borrowed from the original declaration.
pub struct FcdaComponents<'a> {
    path: [(&'a str, u32, u32); 64],
    count: usize,
    do_count: usize,
}

impl<'a> FcdaComponents<'a> {
    /// Exact member names, index values and index-presence flags.
    pub fn path(&self) -> &[(&'a str, u32, u32)] {
        &self.path[..self.count]
    }

    /// Number of components contributed by doName.
    pub const fn object_count(&self) -> usize {
        self.do_count
    }
}

/// Failure to parse the path or apply its selectors.
pub enum FcdaComponentsError {
    /// Missing or empty dotted component.
    Component(usize),
    /// Duplicate, terminal or out-of-range caller selection.
    Choice(usize),
    /// Invalid original terminal ix.
    Index(usize),
    /// Work, cancellation or input-size refusal.
    Operation(EngineeringError),
}

impl EngineeringNode {
    /// Parse doName/daName, apply intermediate choices and read the original terminal ix.
    ///
    /// # Errors
    /// Invalid components or selectors, cancellation, or the component/name/work limit.
    pub fn fcda_components(
        &self,
        choices: impl ExactSizeIterator<Item = (usize, u32)>,
        work: &mut EngineeringWork<'_>,
    ) -> Result<FcdaComponents<'_>, FcdaComponentsError> {
        use FcdaComponentsError as E;
        let mut path = [("", 0, 0); 64];
        let mut count = 0;
        let mut do_count = 0;
        let mut bytes = 0usize;
        for (object, field) in [
            (true, Some(self.attribute("doName").unwrap_or(""))),
            (false, self.attribute("daName")),
        ] {
            if let Some(field) = field {
                work.checkpoint(self.opening, field.len())
                    .map_err(E::Operation)?;
                for part in field.split('.') {
                    if part.is_empty() {
                        return Err(E::Component(count));
                    }
                    bytes = bytes.saturating_add(part.len());
                    if count == path.len() || bytes > 4096 {
                        return Err(E::Operation(error(
                            self.opening,
                            "SCL_LIMIT",
                            "FCDA path quota",
                        )));
                    }
                    path[count].0 = part;
                    count += 1;
                }
                if object {
                    do_count = count;
                }
            }
        }
        if choices.len() > path.len() {
            return Err(E::Operation(error(
                self.opening,
                "SCL_LIMIT",
                "FCDA array choices",
            )));
        }
        for (component, index) in choices {
            work.checkpoint(self.opening, 1).map_err(E::Operation)?;
            if component >= count - 1 || path[component].2 != 0 {
                return Err(E::Choice(component));
            }
            path[component].1 = index;
            path[component].2 = 1;
        }
        if let Some(index) = self.attribute("ix") {
            path[count - 1].1 =
                crate::lexical::unsigned_int_attribute(index).map_err(|_| E::Index(count - 1))?;
            path[count - 1].2 = 1;
        }
        Ok(FcdaComponents {
            path,
            count,
            do_count,
        })
    }
}
