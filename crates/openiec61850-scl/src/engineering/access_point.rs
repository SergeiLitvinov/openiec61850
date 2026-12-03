//! One declaration index shared by inspection and strict source/publisher admission.
use super::{
    EngineeringDocument, EngineeringError, EngineeringWork, SourceSpan, checkpoint, error,
};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::{String, ToString},
};
/// Access-point declaration lookup refusal; no first-match fallback is permitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessPointLookupError {
    /// No direct IED/AccessPoint declaration has the requested identity.
    Missing,
    /// More than one declaration has the requested IED/access-point identity.
    Ambiguous,
}
impl core::fmt::Display for AccessPointLookupError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Missing => "missing access point",
            Self::Ambiguous => "ambiguous access point",
        })
    }
}
impl core::error::Error for AccessPointLookupError {}

/// Server selection resolved against one original engineering graph.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccessPointServer<'a> {
    /// Requested AccessPoint node, which can be a ServerAt alias.
    pub selected_access_point: usize,
    /// AccessPoint node that directly declares the Server.
    pub owner_access_point: usize,
    /// Original name of the AccessPoint that declares the Server.
    pub owner_name: &'a str,
    /// Original Server node.
    pub server: usize,
}
/// Immutable original-node index. Its IDs belong only to the graph used to build it.
#[derive(Clone, Debug, Default)]
pub struct AccessPointIndex {
    entries: BTreeMap<String, BTreeMap<String, Option<usize>>>,
}
impl AccessPointIndex {
    /// Find a unique original access-point element without allocation or source inference.
    /// # Errors
    /// Missing or ambiguous IED/access-point declaration.
    pub fn resolve(&self, ied: &str, access_point: &str) -> Result<usize, AccessPointLookupError> {
        match self
            .entries
            .get(ied)
            .and_then(|points| points.get(access_point))
        {
            Some(Some(node)) => Ok(*node),
            Some(None) => Err(AccessPointLookupError::Ambiguous),
            None => Err(AccessPointLookupError::Missing),
        }
    }
}
impl EngineeringDocument {
    /// Resolve a server declaration through same-IED `ServerAt` aliases.
    /// Returns the original Server node index, or `None` for a direct access point
    /// with no server. The alias does not change the server's owning access point.
    ///
    /// # Errors
    /// Missing or ambiguous access points, conflicting declarations, dangling
    /// aliases, cycles, work limits or cancellation.
    pub fn resolve_access_point_server(
        &self,
        ied: &str,
        access_point: &str,
        work: &mut EngineeringWork<'_>,
    ) -> Result<Option<usize>, EngineeringError> {
        self.inspect_access_point_server(ied, access_point, work)
            .map(|selection| selection.map(|selection| selection.server))
    }

    /// Inspect both the requested access point and the original server owner.
    /// Returns `None` for a direct access point with no server.
    ///
    /// # Errors
    /// The same reference, configuration, quota and cancellation failures as
    /// [Self::resolve_access_point_server].
    pub fn inspect_access_point_server(
        &self,
        ied: &str,
        access_point: &str,
        work: &mut EngineeringWork<'_>,
    ) -> Result<Option<AccessPointServer<'_>>, EngineeringError> {
        let index = self.index_access_points(|span| work.checkpoint(span, 1))?;
        self.inspect_access_point_server_indexed(&index, ied, access_point, work)
    }

    /// Inspect a server using an index built from this unchanged graph.
    /// Reuse the index for a series of queries to avoid scanning all declarations each time.
    ///
    /// # Errors
    /// The same reference, configuration, quota and cancellation failures as
    /// [Self::inspect_access_point_server].
    pub fn inspect_access_point_server_indexed(
        &self,
        index: &AccessPointIndex,
        ied: &str,
        access_point: &str,
        work: &mut EngineeringWork<'_>,
    ) -> Result<Option<AccessPointServer<'_>>, EngineeringError> {
        let mut name = access_point;
        let mut origin = SourceSpan { start: 0, end: 0 };
        let mut visited = BTreeSet::new();
        let mut selected_access_point = None;
        loop {
            work.checkpoint(origin, 1)?;
            let point_index = index
                .resolve(ied, name)
                .map_err(|issue| error(origin, "SCL_REFERENCE", issue.to_string()))?;
            let point = self
                .nodes
                .get(point_index)
                .filter(|node| {
                    !node.opaque
                        && node.name == "AccessPoint"
                        && node.attribute("name") == Some(name)
                })
                .filter(|node| {
                    node.parent
                        .and_then(|parent| self.nodes.get(parent))
                        .is_some_and(|owner| {
                            !owner.opaque
                                && owner.name == "IED"
                                && owner.parent == Some(0)
                                && owner.attribute("name") == Some(ied)
                        })
                })
                .ok_or_else(|| {
                    error(
                        origin,
                        "SCL_REFERENCE",
                        "AccessPoint index does not match the graph",
                    )
                })?;
            let selected_access_point = *selected_access_point.get_or_insert(point_index);
            if !visited.insert(point_index) {
                return Err(error(origin, "SCL_REFERENCE", "cyclic ServerAt reference"));
            }
            let mut selected = None;
            let mut client = false;
            for &child in &point.children {
                let node = self
                    .nodes
                    .get(child)
                    .filter(|node| node.parent == Some(point_index))
                    .ok_or_else(|| {
                        error(point.opening, "SCL_OWNER", "invalid AccessPoint child")
                    })?;
                work.checkpoint(node.span, 1)?;
                if node.opaque {
                    continue;
                }
                match node.name.as_str() {
                    "LN" => client = true,
                    "Server" | "ServerAt" if selected.is_some() => {
                        return Err(error(node.opening, "SCL_DUPLICATE", "Server or ServerAt"));
                    }
                    "Server" | "ServerAt" => selected = Some(child),
                    _ => {}
                }
            }
            let Some(selected) = selected else {
                return if visited.len() == 1 {
                    Ok(None)
                } else {
                    Err(error(
                        origin,
                        "SCL_REFERENCE",
                        "ServerAt target has no server",
                    ))
                };
            };
            let node = &self.nodes[selected];
            if client && node.name == "ServerAt" {
                return Err(error(
                    node.opening,
                    "SCL_OWNER",
                    "server declaration conflicts with client LN",
                ));
            }
            if node.name == "Server" {
                return Ok(Some(AccessPointServer {
                    selected_access_point,
                    owner_access_point: point_index,
                    owner_name: Self::required(point, "name")?,
                    server: selected,
                }));
            }
            name = Self::required(node, "apName")?;
            origin = node.opening;
        }
    }

    /// Index direct nonopaque IED/AccessPoint declarations once. Duplicate identities stay
    /// explicitly ambiguous. No server, endpoint, domain or alias target is synthesized.
    pub fn access_point_index(&self) -> AccessPointIndex {
        self.index_access_points(|_| Ok::<(), core::convert::Infallible>(()))
            .unwrap_or_else(|never| match never {})
    }
    /// Build the same declaration index with per-element cancellation and atomic publication.
    /// # Errors
    /// SCL_CANCELLED with the current original declaration span.
    pub fn access_point_index_cancellable(
        &self,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<AccessPointIndex, EngineeringError> {
        self.index_access_points(|span| checkpoint(span, cancelled))
    }
    pub(super) fn index_access_points<E>(
        &self,
        mut check: impl FnMut(SourceSpan) -> Result<(), E>,
    ) -> Result<AccessPointIndex, E> {
        check(SourceSpan { start: 0, end: 0 })?;
        let mut result = AccessPointIndex::default();
        for (index, node) in self.nodes.iter().enumerate() {
            check(node.span)?;
            if node.opaque || node.name != "AccessPoint" {
                continue;
            }
            let Some((ied, name)) = node
                .parent
                .and_then(|p| self.nodes.get(p))
                .filter(|p| !p.opaque && p.name == "IED" && p.parent == Some(0))
                .and_then(|p| p.attribute("name").zip(node.attribute("name")))
            else {
                continue;
            };
            result
                .entries
                .entry(ied.into())
                .or_default()
                .entry(name.into())
                .and_modify(|value| *value = None)
                .or_insert(Some(index));
        }
        check(SourceSpan { start: 0, end: 0 })?;
        Ok(result)
    }
}
