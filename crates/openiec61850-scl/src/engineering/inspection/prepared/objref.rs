//! Explicit authored declaration-reference profile, independent of lexical/wire/runtime admission.
use super::super::InspectionNodeId;
use super::{EngineeringError, EngineeringWork, InspectionTypeView, error};
use crate::{SourceSpan, type_model::navigation};
use alloc::vec::Vec;

/// Supported engineering grammar, not an exhaustive normative ObjRef validator.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjRefProfile {
    /// Exact LD or LD/LN[.member[(unsigned-index)]...]. ASCII identifiers use letters/digits/_;
    /// a leading digit is permitted. LD uses explicit ldName, otherwise exact IED name + LD inst.
    /// Empty is reported separately without claiming normative validity. No FC is invented.
    /// DataSet/control references, relative references and alternative syntaxes are unsupported.
    DeclaredDataV1 = 0,
}
/// One borrowed reference in a batch; its scope never selects the first matching AP implicitly.
#[derive(Clone, Copy, Debug)]
pub struct ObjRefRequest<'d, 's> {
    /// Exact decoded lexical reference; not XML, BER or a normalized application path.
    pub lexical: &'s str,
    /// Optional original AccessPoint to constrain lookup; None searches every declared AP.
    pub access_point: Option<InspectionNodeId<'d>>,
}
/// Engineering resolution outcome, separate from lexical conformance and runtime authority.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjRefState {
    /// One original declaration in the explicit profile.
    Resolved = 0,
    /// Empty input, with no normative validity or target claim.
    Empty = 1,
    /// Known LD/LN scope lacks the requested declared target.
    Missing = 2,
    /// Original hierarchy/template/member identity is not unique.
    Ambiguous = 3,
    /// No LD model is available for the exact name; external existence is unknown.
    ExternalUnavailable = 4,
    /// Representation/target form is outside the selected profile.
    Unsupported = 5,
    /// Malformed supported syntax, whitespace/control/non-ASCII, or index overflow.
    InvalidSyntax = 6,
    /// Incomplete source/type evidence prevents resolution.
    Unavailable = 7,
    /// Index on scalar, bounds violation or missing intermediate array selection.
    InvalidIndex = 8,
}
/// Qualified reason for a result; shared path diagnostics retain finer declaration failures.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjRefReason {
    /// No refusal, including separately reported empty input.
    None = 0,
    /// Lexical representation is outside/malformed for this explicit grammar.
    Syntax = 1,
    /// Exact logical-device scope unavailable or ambiguous.
    LogicalDevice = 2,
    /// Exact logical-node scope unavailable or ambiguous.
    LogicalNode = 3,
    /// Original template/path inspection refused; see path_diagnostic/failed_component.
    Declaration = 4,
    /// Containing IED/AP identity is incomplete or duplicated.
    Hierarchy = 5,
}
/// Original candidate/target evidence; never a synthesized instance or selected runtime value.
#[derive(Clone, Copy, Debug)]
pub struct ObjRefTarget<'a> {
    /// Original target LD/LN/DO/SDO/DA/BDA (or qualified hierarchy candidate on ambiguity).
    pub node: InspectionNodeId<'a>,
    /// Original logical device containing the target.
    pub logical_device: InspectionNodeId<'a>,
    /// Original LN/LN0 when applicable.
    pub logical_node: Option<InspectionNodeId<'a>>,
    /// Original unique referenced LNodeType/DOType/DAType/EnumType when applicable.
    pub referenced_type: Option<InspectionNodeId<'a>>,
    /// Original DA declaring inherited FC; absent for LD/LN/DO/SDO. No guessed FC.
    pub fc_source: Option<InspectionNodeId<'a>>,
    /// 1 LD,2 LN,5 DO,6 SDO,7 DA,8 BDA.
    pub kind: u32,
    /// Zero scalar, otherwise declared cardinality without expansion.
    pub count: u32,
    /// Explicit terminal element selection; None includes an entire declared array scope.
    pub index: Option<u32>,
}
/// Complete bounded result. All IDs borrow the prepared immutable original document.
#[derive(Debug)]
pub struct ObjRefResult<'a> {
    /// Engineering outcome only; successful inspection never grants runtime/source authority.
    pub state: ObjRefState,
    /// Qualified local reason, not a normative clause identifier.
    pub reason: ObjRefReason,
    /// Existing shared path diagnostic 0..11.
    pub path_diagnostic: u32,
    /// Zero-based member component or usize::MAX when not applicable.
    pub failed_component: usize,
    /// Complete original candidates. Only Resolved means a unique target; on a path refusal
    /// hierarchy evidence is retained, not mislabeled as a resolved terminal declaration.
    pub targets: Vec<ObjRefTarget<'a>>,
}
impl ObjRefResult<'_> {
    fn empty(state: ObjRefState, reason: ObjRefReason) -> Self {
        Self {
            state,
            reason,
            path_diagnostic: 0,
            failed_component: usize::MAX,
            targets: Vec::new(),
        }
    }
}
pub(super) type Parts<'a> = (&'a str, Option<&'a str>, Vec<(&'a str, u32, u32)>);
pub(super) fn parse(value: &str) -> Result<Parts<'_>, ObjRefState> {
    if value.is_empty() {
        return Err(ObjRefState::Empty);
    }
    if !value.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(ObjRefState::InvalidSyntax);
    }
    if value.bytes().any(|b| b"$[]{}:@\\+-".contains(&b)) {
        return Err(ObjRefState::Unsupported);
    }
    let (ld, rest) = value
        .split_once('/')
        .map_or((value, None), |(ld, tail)| (ld, Some(tail)));
    let ident = |name: &str| {
        !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    };
    if !ident(ld) {
        return Err(ObjRefState::InvalidSyntax);
    }
    let Some(rest) = rest else {
        return Ok((ld, None, Vec::new()));
    };
    let mut components = rest.split('.');
    let ln = components.next().ok_or(ObjRefState::InvalidSyntax)?;
    if !ident(ln) {
        return Err(ObjRefState::InvalidSyntax);
    }
    let mut path = Vec::new();
    for part in components {
        let (name, index, present) = if let Some((name, tail)) = part.split_once('(') {
            let number = tail.strip_suffix(')').ok_or(ObjRefState::InvalidSyntax)?;
            if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ObjRefState::InvalidSyntax);
            }
            (
                name,
                number
                    .parse::<u32>()
                    .map_err(|_| ObjRefState::InvalidSyntax)?,
                1,
            )
        } else {
            (part, 0, 0)
        };
        if !ident(name) {
            return Err(ObjRefState::InvalidSyntax);
        }
        path.push((name, index, present));
    }
    Ok((ld, Some(ln), path))
}
impl<'a> InspectionTypeView<'a> {
    /// Resolve one exact original declaration reference without reparsing XML or inventing FC.
    /// See DeclaredDataV1 for the intentionally bounded grammar and naming/scope policy.
    /// Missing instance overrides do not affect declared-target existence. Arrays are not expanded.
    /// # Errors
    /// Foreign/invalid AP scope (SCL_ARGUMENT), quota/cancel/deadline (no partial result).
    pub fn resolve_objref_with_work(
        &self,
        profile: ObjRefProfile,
        request: ObjRefRequest<'_, '_>,
        work: &mut EngineeringWork<'_>,
    ) -> Result<ObjRefResult<'a>, EngineeringError> {
        let mut result = self.resolve_objrefs_with_work(profile, &[request], work)?;
        result.pop().ok_or_else(|| {
            error(
                SourceSpan { start: 0, end: 0 },
                "SCL_MODEL",
                "missing ObjRef result",
            )
        })
    }
    /// Resolve a bounded batch with common work/cancellation and aggregate logical result budgets.
    /// Input strings, path staging, result rows and candidate records count against query limits.
    /// All scopes are validated even for empty/unsupported lexical values. No partial positive cache.
    /// # Errors
    /// Foreign/invalid AP scope (SCL_ARGUMENT), quota/cancel/deadline; no partial batch is returned.
    pub fn resolve_objrefs_with_work(
        &self,
        _profile: ObjRefProfile,
        requests: &[ObjRefRequest<'_, '_>],
        work: &mut EngineeringWork<'_>,
    ) -> Result<Vec<ObjRefResult<'a>>, EngineeringError> {
        let span = SourceSpan { start: 0, end: 0 };
        let mut records = requests.len();
        let mut bytes = requests
            .len()
            .saturating_mul(core::mem::size_of::<ObjRefResult<'_>>());
        self.objref_quota(records, bytes, work)?;
        let mut results = Vec::new();
        for request in requests {
            let ap = request
                .access_point
                .map(|id| self.document.index(id))
                .transpose()?;
            if ap.is_some_and(|id| {
                self.document.nodes[id].opaque || self.document.nodes[id].name != "AccessPoint"
            }) {
                return Err(error(span, "SCL_ARGUMENT", "ObjRef AP scope"));
            }
            bytes = bytes.saturating_add(request.lexical.len());
            // At most 64 original member components; reject quota before parser staging allocation.
            if request.lexical.len() > 4096 {
                return Err(error(span, "SCL_LIMIT", "ObjRef path quota"));
            }
            work.checkpoint(span, request.lexical.len())?;
            let components = request.lexical.bytes().filter(|b| *b == b'.').count();
            if components > 64 {
                return Err(error(span, "SCL_LIMIT", "ObjRef path quota"));
            }
            self.objref_quota(
                records.saturating_add(components),
                bytes.saturating_add(components.saturating_mul(core::mem::size_of::<(
                    &str,
                    u32,
                    u32,
                )>())),
                work,
            )?;
            work.checkpoint(span, request.lexical.len())?;
            let parsed = match parse(request.lexical) {
                Ok(parsed) => parsed,
                Err(state) => {
                    results.push(ObjRefResult::empty(
                        state,
                        if state == ObjRefState::Empty {
                            ObjRefReason::None
                        } else {
                            ObjRefReason::Syntax
                        },
                    ));
                    continue;
                }
            };
            let result = self.objref_target(
                parsed,
                ap,
                records.saturating_add(components),
                bytes.saturating_add(components.saturating_mul(core::mem::size_of::<(
                    &str,
                    u32,
                    u32,
                )>())),
                work,
            )?;
            records = records.saturating_add(result.targets.len());
            bytes = bytes.saturating_add(
                result
                    .targets
                    .len()
                    .saturating_mul(core::mem::size_of::<ObjRefTarget<'_>>()),
            );
            self.objref_quota(records, bytes, work)?;
            results.push(result);
        }
        work.checkpoint(span, 1)?;
        Ok(results)
    }
    fn objref_quota(
        &self,
        records: usize,
        bytes: usize,
        work: &mut EngineeringWork<'_>,
    ) -> Result<(), EngineeringError> {
        let span = SourceSpan { start: 0, end: 0 };
        if records > self.data.limits.max_query_records || bytes > self.data.limits.max_query_bytes
        {
            return Err(error(span, "SCL_LIMIT", "ObjRef query quota"));
        }
        work.checkpoint(span, 1)
    }
    fn original(&self, index: usize) -> Result<InspectionNodeId<'a>, EngineeringError> {
        self.document.node_id(index).ok_or_else(|| {
            error(
                SourceSpan { start: 0, end: 0 },
                "SCL_MODEL",
                "original ObjRef node",
            )
        })
    }
    // Only exact core SCL hierarchy; Private/foreign names can never provide target identity.
    fn ancestor(&self, index: usize, name: &str) -> Option<usize> {
        let mut parent = self.document.nodes.get(index)?.parent;
        for _ in 0..6 {
            let id = parent?;
            let node = self.document.nodes.get(id)?;
            if node.opaque {
                return None;
            }
            if node.name == name {
                return Some(id);
            }
            parent = node.parent;
        }
        None
    }
    fn objref_target(
        &self,
        (device_name, logical_name, path): Parts<'_>,
        ap: Option<usize>,
        base_records: usize,
        base_bytes: usize,
        work: &mut EngineeringWork<'_>,
    ) -> Result<ObjRefResult<'a>, EngineeringError> {
        let mut result = ObjRefResult::empty(
            ObjRefState::ExternalUnavailable,
            ObjRefReason::LogicalDevice,
        );
        for (ld, node) in self.document.nodes.iter().enumerate() {
            work.checkpoint(
                node.opening,
                device_name
                    .len()
                    .saturating_add(node.opening.end - node.opening.start),
            )?;
            if node.opaque || node.name != "LDevice" {
                continue;
            }
            let Some(point) = self.ancestor(ld, "AccessPoint") else {
                continue;
            };
            if ap.is_some_and(|selected| selected != point) {
                continue;
            }
            let Some(ied) = self.ancestor(point, "IED") else {
                continue;
            };
            if !node.parent.is_some_and(|server| {
                self.document.nodes[server].name == "Server"
                    && self.document.nodes[server].parent == Some(point)
            }) || self.document.nodes[point].parent != Some(ied)
                || self.document.nodes[ied]
                    .parent
                    .is_none_or(|root| self.document.nodes[root].name != "SCL")
            {
                continue;
            }
            // LDName is authoritative when explicitly present. Never fall back to concatenation.
            let matches = if let Some(explicit) = node.attribute("ldName") {
                explicit == device_name
            } else if let (Some(ied), Some(inst)) = (
                self.document.nodes[ied].attribute("name"),
                node.attribute("inst"),
            ) {
                device_name
                    .strip_prefix(ied)
                    .is_some_and(|tail| tail == inst)
            } else {
                false
            };
            if !matches {
                continue;
            }
            self.objref_quota(
                base_records
                    .saturating_add(result.targets.len())
                    .saturating_add(1),
                base_bytes.saturating_add(
                    result
                        .targets
                        .len()
                        .saturating_add(1)
                        .saturating_mul(core::mem::size_of::<ObjRefTarget<'_>>()),
                ),
                work,
            )?;
            result.targets.push(ObjRefTarget {
                node: self.original(ld)?,
                logical_device: self.original(ld)?,
                logical_node: None,
                referenced_type: None,
                fc_source: None,
                kind: 1,
                count: 0,
                index: None,
            });
        }
        if result.targets.is_empty() {
            return Ok(result);
        }
        if result.targets.len() != 1 {
            result.state = ObjRefState::Ambiguous;
            return Ok(result);
        }
        self.objref_node(result, logical_name, &path, base_records, base_bytes, work)
    }
    fn objref_node(
        &self,
        mut result: ObjRefResult<'a>,
        logical_name: Option<&str>,
        path: &[(&str, u32, u32)],
        base_records: usize,
        base_bytes: usize,
        work: &mut EngineeringWork<'_>,
    ) -> Result<ObjRefResult<'a>, EngineeringError> {
        let ld = result.targets[0].logical_device.index();
        if let Some(state) = self.objref_hierarchy(ld, work)? {
            result.state = state;
            result.reason = ObjRefReason::Hierarchy;
            return Ok(result);
        }
        let Some(logical_name) = logical_name else {
            result.state = ObjRefState::Resolved;
            result.reason = ObjRefReason::None;
            return Ok(result);
        };
        result.targets.clear();
        result.state = ObjRefState::Missing;
        result.reason = ObjRefReason::LogicalNode;
        for &ln in &self.document.nodes[ld].children {
            let node = &self.document.nodes[ln];
            work.checkpoint(
                node.opening,
                logical_name
                    .len()
                    .saturating_add(node.opening.end - node.opening.start),
            )?;
            if node.opaque || !matches!(node.name.as_str(), "LN" | "LN0") {
                continue;
            }
            let matches = if node.name == "LN0" {
                logical_name == "LLN0"
            } else {
                match (
                    node.attribute("prefix").unwrap_or(""),
                    node.attribute("lnClass"),
                    node.attribute("inst"),
                ) {
                    (prefix, Some(class), Some(inst)) => {
                        logical_name
                            .strip_prefix(prefix)
                            .and_then(|tail| tail.strip_prefix(class))
                            == Some(inst)
                    }
                    _ => false,
                }
            };
            if matches {
                self.objref_quota(
                    base_records
                        .saturating_add(result.targets.len())
                        .saturating_add(1),
                    base_bytes.saturating_add(
                        result
                            .targets
                            .len()
                            .saturating_add(1)
                            .saturating_mul(core::mem::size_of::<ObjRefTarget<'_>>()),
                    ),
                    work,
                )?;
                result.targets.push(ObjRefTarget {
                    node: self.original(ln)?,
                    logical_device: self.original(ld)?,
                    logical_node: Some(self.original(ln)?),
                    referenced_type: None,
                    fc_source: None,
                    kind: 2,
                    count: 0,
                    index: None,
                });
            }
        }
        if result.targets.is_empty() {
            return Ok(result);
        }
        if result.targets.len() != 1 {
            result.state = ObjRefState::Ambiguous;
            return Ok(result);
        }
        self.objref_declaration(result, path, work)
    }
    fn objref_hierarchy(
        &self,
        ld: usize,
        work: &mut EngineeringWork<'_>,
    ) -> Result<Option<ObjRefState>, EngineeringError> {
        // Duplicate containing IED/AP identities must not disappear through a unique target LD.
        let point = self.ancestor(ld, "AccessPoint");
        let ied = point.and_then(|point| self.ancestor(point, "IED"));
        for owner in [point, ied].into_iter().flatten() {
            let source = &self.document.nodes[owner];
            let Some(name) = source.attribute("name").filter(|name| !name.is_empty()) else {
                return Ok(Some(ObjRefState::Unavailable));
            };
            let mut matches = 0;
            for node in &self.document.nodes {
                work.checkpoint(
                    source.opening,
                    name.len()
                        .saturating_add(node.opening.end - node.opening.start),
                )?;
                if !node.opaque
                    && node.name == source.name
                    && node.parent == source.parent
                    && node.attribute("name") == Some(name)
                {
                    matches += 1;
                }
            }
            if matches != 1 {
                return Ok(Some(ObjRefState::Ambiguous));
            }
        }
        Ok(None)
    }
    fn objref_declaration(
        &self,
        mut result: ObjRefResult<'a>,
        path: &[(&str, u32, u32)],
        work: &mut EngineeringWork<'_>,
    ) -> Result<ObjRefResult<'a>, EngineeringError> {
        let ln = result.targets[0].node.index();
        let source = &self.document.nodes[ln];
        let Some(type_id) = source.attribute("lnType").filter(|id| !id.is_empty()) else {
            result.state = ObjRefState::Unavailable;
            result.reason = ObjRefReason::Declaration;
            result.path_diagnostic = 6;
            return Ok(result);
        };
        let mut start = None;
        for (index, row) in self.data.rows.iter().enumerate() {
            work.checkpoint(
                source.opening,
                type_id.len().saturating_add(row.fields[0].len()),
            )?;
            if row.node.kind == 1 && row.fields[0] == type_id && start.replace(index).is_some() {
                result.state = ObjRefState::Ambiguous;
                result.reason = ObjRefReason::Declaration;
                result.path_diagnostic = 7;
                return Ok(result);
            }
        }
        let Some(start) = start else {
            result.state = ObjRefState::Unavailable;
            result.reason = ObjRefReason::Declaration;
            result.path_diagnostic = 6;
            return Ok(result);
        };
        let class = if source.name == "LN0" {
            "LLN0"
        } else {
            source.attribute("lnClass").unwrap_or("")
        };
        if self.data.rows[start].fields[1] != class || self.data.rows[start].issue != 0 {
            result.state = ObjRefState::Unavailable;
            result.reason = ObjRefReason::Declaration;
            result.path_diagnostic = 10;
            return Ok(result);
        }
        result.targets[0].referenced_type = Some(self.original(self.data.originals[start])?);
        if path.is_empty() {
            result.state = ObjRefState::Resolved;
            result.reason = ObjRefReason::None;
            return Ok(result);
        }
        let resolved =
            navigation::resolve_traced(self.data, start, path, &mut [], &mut || work.poll());
        if let Some(failure) = work.failure(source.opening) {
            return Err(failure);
        }
        result.path_diagnostic = resolved.diagnostic;
        result.failed_component = resolved.failed_component;
        result.state = match resolved.diagnostic {
            0 => ObjRefState::Resolved,
            1 => ObjRefState::Missing,
            2..=4 => ObjRefState::InvalidIndex,
            7 => ObjRefState::Ambiguous,
            5 | 8 => ObjRefState::Unsupported,
            11 => {
                return Err(error(
                    source.opening,
                    "SCL_LIMIT",
                    "ObjRef declaration work",
                ));
            }
            _ => ObjRefState::Unavailable,
        };
        result.reason = if resolved.diagnostic == 0 {
            ObjRefReason::None
        } else {
            ObjRefReason::Declaration
        };
        if resolved.diagnostic == 0 {
            let row = &self.data.rows[resolved.node_index];
            let target = &mut result.targets[0];
            target.node = self.original(self.data.originals[resolved.node_index])?;
            target.kind = row.node.kind;
            target.count = row.node.count;
            target.index = (resolved.has_index == 1).then_some(resolved.index);
            target.referenced_type = self
                .data
                .originals
                .get(row.node.reference)
                .map(|index| self.original(*index))
                .transpose()?;
            target.fc_source = self
                .data
                .originals
                .get(resolved.fc_node_index)
                .map(|index| self.original(*index))
                .transpose()?;
        }
        Ok(result)
    }
}
