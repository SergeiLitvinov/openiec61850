//! Engineering inspection of SCL array declarations.
use super::{EngineeringDocument, EngineeringError, EngineeringNode, EngineeringWork, error};
use crate::lexical::{XML_WHITESPACE, unsigned_int_attribute};
use crate::version::{SCL_NAMESPACE, SclFingerprint};

/// Cardinality as declared in a data type template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArrayCount<'a> {
    /// Zero represents a scalar, including an omitted count.
    Fixed(u32),
    /// Attribute providing the effective count for the selected instance.
    Reference(&'a str),
}

/// Failure to inspect or resolve a declared count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArrayCountError {
    /// The node is outside the supported SCL declaration kinds.
    WrongNode,
    /// The count token does not match the selected schema profile.
    InvalidCount,
    /// Symbolic syntax has not been established for revision A.
    UnverifiedRevision,
    /// The instance resolver could not supply a value.
    Unresolved,
    /// The effective value exceeds the configured maximum.
    LimitExceeded,
}

impl ArrayCount<'_> {
    /// Resolve a reference in the caller's selected instance and enforce the same
    /// cardinality limit for literal and referenced values.
    ///
    /// # Errors
    /// Returns an unresolved reference or a cardinality limit failure.
    pub fn resolve(
        self,
        maximum: u32,
        lookup: impl FnOnce(&str) -> Option<u32>,
    ) -> Result<u32, ArrayCountError> {
        let count = match self {
            Self::Fixed(value) => value,
            Self::Reference(name) => lookup(name).ok_or(ArrayCountError::Unresolved)?,
        };
        if count > maximum {
            Err(ArrayCountError::LimitExceeded)
        } else {
            Ok(count)
        }
    }
}

impl EngineeringNode {
    /// Read count on a DA, BDA or SDO using the source document fingerprint.
    ///
    /// # Errors
    /// Returns an error for an opaque or unrelated node or an unsupported count.
    pub fn array_count(
        &self,
        fingerprint: SclFingerprint,
    ) -> Result<ArrayCount<'_>, ArrayCountError> {
        if self.opaque
            || self.namespace != SCL_NAMESPACE
            || !matches!(self.name.as_str(), "DA" | "BDA" | "SDO")
        {
            return Err(ArrayCountError::WrongNode);
        }
        parse_count(
            self.attribute("count").unwrap_or("0"),
            self.name == "SDO",
            fingerprint,
        )
    }
}

impl EngineeringDocument {
    fn unique_count_child(
        &self,
        parent: usize,
        accepts: impl Fn(&EngineeringNode) -> bool,
        work: &mut EngineeringWork<'_>,
    ) -> Result<Option<usize>, EngineeringError> {
        let mut found = None;
        for &index in &self.nodes[parent].children {
            let node = &self.nodes[index];
            work.checkpoint(node.opening, 1)?;
            if !node.opaque
                && node.namespace == SCL_NAMESPACE
                && accepts(node)
                && found.replace(index).is_some()
            {
                return Err(error(
                    node.opening,
                    "SCL_DUPLICATE",
                    "ambiguous array count binding",
                ));
            }
        }
        Ok(found)
    }

    /// Resolve a direct DA or SDO array bound for the selected DOI. Follows the
    /// owning LN's type and DO declaration, then reads the sibling scalar unsigned
    /// DA from the DOI override or its template default. Grouped counts are unsupported.
    ///
    /// # Errors
    /// Reports missing or ambiguous bindings, invalid values, or exceeded limits.
    pub fn doi_array_count(
        &self,
        doi: usize,
        member: &str,
        maximum: u32,
        work: &mut EngineeringWork<'_>,
    ) -> Result<u32, EngineeringError> {
        if self.nodes.get(doi).is_none_or(|n| n.name != "DOI") {
            return Err(error(
                crate::SourceSpan { start: 0, end: 0 },
                "SCL_REFERENCE",
                "expected DOI",
            ));
        }
        self.instance_array_count(doi, member, maximum, work)
    }

    /// Resolve a DA, SDO or BDA cardinality under a selected DOI or nested SDI.
    /// Each SDI selector is checked against its own parent's effective cardinality.
    ///
    /// # Errors
    /// Reports invalid or ambiguous selectors, missing bindings and quota failures.
    pub fn instance_array_count(
        &self,
        owner: usize,
        member: &str,
        maximum: u32,
        work: &mut EngineeringWork<'_>,
    ) -> Result<u32, EngineeringError> {
        let (template, revision) = self.instance_template(owner, maximum, work)?;
        let declaration = self.count_member(template, member, work)?;
        self.member_count(template, declaration, owner, revision, maximum, work)
    }

    #[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
    fn instance_template(
        &self,
        owner: usize,
        maximum: u32,
        work: &mut EngineeringWork<'_>,
    ) -> Result<(usize, SclFingerprint), EngineeringError> {
        let root = self.nodes.first().ok_or_else(|| {
            error(
                crate::SourceSpan { start: 0, end: 0 },
                "SCL_REFERENCE",
                "empty graph",
            )
        })?;
        let mut path = alloc::vec::Vec::new();
        let mut doi = owner;
        let instance = loop {
            let node = self
                .nodes
                .get(doi)
                .filter(|n| !n.opaque && n.namespace == SCL_NAMESPACE)
                .ok_or_else(|| error(root.opening, "SCL_REFERENCE", "expected DOI or SDI"))?;
            work.checkpoint(node.opening, 1)?;
            if node.name == "DOI" {
                break node;
            }
            if node.name != "SDI" {
                return Err(error(node.opening, "SCL_REFERENCE", "expected DOI or SDI"));
            }
            path.push(doi);
            doi = node
                .parent
                .filter(|p| *p < doi)
                .ok_or_else(|| error(node.opening, "SCL_REFERENCE", "missing SDI parent"))?;
        };
        let missing = || {
            error(
                instance.opening,
                "SCL_REFERENCE",
                "unresolved array count binding",
            )
        };
        let parent = instance.parent.ok_or_else(missing)?;
        let ln = self
            .nodes
            .get(parent)
            .filter(|n| matches!(n.name.as_str(), "LN" | "LN0"))
            .ok_or_else(missing)?;
        let object_name = instance.attribute("name").ok_or_else(missing)?;
        if instance.attribute("ix").is_some() {
            return Err(error(
                instance.opening,
                "SCL_ATTRIBUTE",
                "indexed DOI is unsupported",
            ));
        }
        self.unique_count_child(
            parent,
            |n| {
                n.name == "DOI"
                    && n.attribute("name") == Some(object_name)
                    && n.attribute("ix").is_none()
            },
            work,
        )?;
        let templates = self
            .unique_count_child(0, |n| n.name == "DataTypeTemplates", work)?
            .ok_or_else(missing)?;
        let named = |parent, tag: &str, key: &str, value: &str, work: &mut EngineeringWork<'_>| {
            self.unique_count_child(
                parent,
                |n| n.name == tag && n.attribute(key) == Some(value),
                work,
            )
        };
        let ln_type = named(
            templates,
            "LNodeType",
            "id",
            ln.attribute("lnType").ok_or_else(missing)?,
            work,
        )?
        .ok_or_else(missing)?;
        let object = named(ln_type, "DO", "name", object_name, work)?.ok_or_else(missing)?;
        let mut template = named(
            templates,
            "DOType",
            "id",
            self.nodes[object].attribute("type").ok_or_else(missing)?,
            work,
        )?
        .ok_or_else(missing)?;
        let revision = crate::version::fingerprint(
            root.attribute("version"),
            root.attribute("revision"),
            root.attribute("release"),
        )
        .map_err(|_| error(root.opening, "SCL_EDITION", "unknown SCL fingerprint"))?;
        let mut parent = doi;
        for child in path.into_iter().rev() {
            let node = &self.nodes[child];
            let name = node.attribute("name").ok_or_else(missing)?;
            let declaration = self.count_member(template, name, work)?;
            let bound =
                self.member_count(template, declaration, parent, revision, maximum, work)?;
            let ix = node
                .attribute("ix")
                .map(unsigned_int_attribute)
                .transpose()
                .map_err(|_| error(node.opening, "SCL_ATTRIBUTE", "invalid SDI index"))?;
            if !matches!((bound, ix), (0, None)) && ix.is_none_or(|i| i >= bound) {
                return Err(error(
                    node.opening,
                    "SCL_ATTRIBUTE",
                    "SDI index outside declared shape",
                ));
            }
            self.unique_count_child(
                parent,
                |n| {
                    n.name == "SDI"
                        && n.attribute("name") == Some(name)
                        && n.attribute("ix")
                            .map(unsigned_int_attribute)
                            .transpose()
                            .ok()
                            == Some(ix)
                },
                work,
            )?;
            let decl = &self.nodes[declaration];
            let kind = match decl.name.as_str() {
                "SDO" => "DOType",
                "DA" | "BDA" if decl.attribute("bType") == Some("Struct") => "DAType",
                _ => {
                    return Err(error(
                        node.opening,
                        "SCL_REFERENCE",
                        "SDI requires a structured member",
                    ));
                }
            };
            template = named(
                templates,
                kind,
                "id",
                decl.attribute("type").ok_or_else(missing)?,
                work,
            )?
            .ok_or_else(missing)?;
            parent = child;
        }
        Ok((template, revision))
    }

    fn count_member(
        &self,
        template: usize,
        name: &str,
        work: &mut EngineeringWork<'_>,
    ) -> Result<usize, EngineeringError> {
        let structure = self.nodes[template].name == "DAType";
        self.unique_count_child(
            template,
            |n| {
                n.attribute("name") == Some(name)
                    && if structure {
                        n.name == "BDA"
                    } else {
                        matches!(n.name.as_str(), "SDO" | "DA")
                    }
            },
            work,
        )?
        .ok_or_else(|| {
            error(
                self.nodes[template].opening,
                "SCL_REFERENCE",
                "missing array member",
            )
        })
    }

    fn member_count(
        &self,
        template: usize,
        declaration: usize,
        owner: usize,
        revision: SclFingerprint,
        maximum: u32,
        work: &mut EngineeringWork<'_>,
    ) -> Result<u32, EngineeringError> {
        let missing = || {
            error(
                self.nodes[declaration].opening,
                "SCL_REFERENCE",
                "unresolved array count binding",
            )
        };
        let decl = &self.nodes[declaration];
        let count = decl
            .array_count(revision)
            .map_err(|_| error(decl.opening, "SCL_ATTRIBUTE", "unsupported count"))?;
        let value = match count {
            ArrayCount::Fixed(n) => n,
            ArrayCount::Reference(name) => {
                let target = self.count_member(template, name, work)?;
                let scalar = &self.nodes[target];
                let invalid = || {
                    error(
                        scalar.opening,
                        "SCL_ATTRIBUTE",
                        "count requires a scalar unsigned integer",
                    )
                };
                if scalar.name == "SDO" || scalar.array_count(revision) != Ok(ArrayCount::Fixed(0))
                {
                    return Err(invalid());
                }
                let bound = scalar
                    .attribute("bType")
                    .and_then(crate::lexical::count_provider_limit)
                    .ok_or_else(invalid)?;
                let mut value = None;
                if let Some(dai) = self.unique_count_child(
                    owner,
                    |n| n.name == "DAI" && n.attribute("name") == Some(name),
                    work,
                )? {
                    if self.nodes[dai].attribute("ix").is_some() {
                        return Err(invalid());
                    }
                    value = self.unique_count_child(dai, |n| n.name == "Val", work)?;
                }
                let index = match value {
                    Some(i) => i,
                    None => self
                        .unique_count_child(target, |n| n.name == "Val", work)?
                        .ok_or_else(missing)?,
                };
                if self.nodes[index].attribute("sGroup").is_some() {
                    return Err(invalid());
                }
                let text = self.simple_text(index, crate::XmlLimits::default(), work)?;
                crate::lexical::count_provider_value(&text, bound).ok_or_else(|| {
                    error(
                        self.nodes[index].span,
                        "SCL_ATTRIBUTE",
                        "invalid count value",
                    )
                })?
            }
        };
        if value > maximum {
            return Err(error(decl.opening, "SCL_LIMIT", "array count"));
        }
        Ok(value)
    }
}

/// Validated declarations bound to their source document for per-instance lookup.
pub struct InstanceTypeView<'a> {
    document: &'a EngineeringDocument,
    types: crate::type_model::TypeModel,
    maximum: u32,
}

/// Original typed declaration together with its cardinality in the selected instance.
pub enum InstanceMember<'a> {
    /// DA or BDA, including its basic type, FC and template defaults.
    Attribute(&'a crate::type_model::DataAttribute, u32),
    /// Structured data object and its referenced DO type.
    Object(&'a crate::type_model::DataObjectReference, u32),
}
impl InstanceMember<'_> {
    /// Effective cardinality. Zero denotes a scalar.
    pub fn count(&self) -> u32 {
        match self {
            Self::Attribute(_, count) | Self::Object(_, count) => *count,
        }
    }
    /// Whether the selector addresses a scalar or one existing array element.
    pub fn accepts_index(&self, index: Option<u32>) -> bool {
        match index {
            None => self.count() == 0,
            Some(i) => i < self.count(),
        }
    }
}
impl EngineeringDocument {
    /// Prepare an instance-aware type view. Shared declarations are validated once;
    /// each lookup validates array bounds against the requested DOI or SDI.
    ///
    /// # Errors
    /// Invalid template graph, exceeded resource limits or cancellation.
    pub fn instance_types(
        &self,
        limits: crate::type_model::TypeModelLimits,
        work: &mut EngineeringWork<'_>,
    ) -> Result<InstanceTypeView<'_>, EngineeringError> {
        let (types, _) = crate::type_model::generate_validated_inner(
            &self.source,
            limits,
            crate::type_model::TypeProfile::Supported,
            crate::type_model::CountMode::Template,
            &mut || work.poll(),
        )
        .map_err(|e| {
            work.failure(e.span).unwrap_or_else(|| {
                error(
                    e.span,
                    if matches!(
                        e.kind,
                        crate::type_model::TypeModelErrorKind::ResourceLimit(..)
                    ) {
                        "SCL_LIMIT"
                    } else {
                        "SCL_TYPE"
                    },
                    alloc::format!("{e}"),
                )
            })
        })?;
        Ok(InstanceTypeView {
            document: self,
            types,
            maximum: limits.max_array_count,
        })
    }
}
impl InstanceTypeView<'_> {
    /// Project a direct member of the selected DOI or SDI, including its effective size.
    ///
    /// # Errors
    /// Missing or ambiguous declarations, invalid instance values or selectors, or quota refusal.
    pub fn member(
        &self,
        owner: usize,
        name: &str,
        work: &mut EngineeringWork<'_>,
    ) -> Result<InstanceMember<'_>, EngineeringError> {
        let doc = self.document;
        let (template, revision) = doc.instance_template(owner, self.maximum, work)?;
        let declaration = doc.count_member(template, name, work)?;
        let count = doc.member_count(template, declaration, owner, revision, self.maximum, work)?;
        let node = &doc.nodes[template];
        let id = node.attribute("id");
        // Charge the bounded linear lookups before scanning the prepared declarations.
        if node.name == "DOType" {
            work.checkpoint(node.opening, self.types.data_object_types.len())?;
            if let Some(t) = self
                .types
                .data_object_types
                .iter()
                .find(|t| Some(t.id.as_str()) == id)
            {
                work.checkpoint(node.opening, t.members.len())?;
                for m in &t.members {
                    match m {
                        crate::type_model::DataObjectMember::Attribute(a) if a.name == name => {
                            return Ok(InstanceMember::Attribute(a, count));
                        }
                        crate::type_model::DataObjectMember::Structured(o, _) if o.name == name => {
                            return Ok(InstanceMember::Object(o, count));
                        }
                        _ => {}
                    }
                }
            }
        } else {
            work.checkpoint(node.opening, self.types.data_attribute_types.len())?;
            if let Some(t) = self
                .types
                .data_attribute_types
                .iter()
                .find(|t| Some(t.id.as_str()) == id)
            {
                work.checkpoint(node.opening, t.attributes.len())?;
                if let Some(a) = t.attributes.iter().find(|a| a.name == name) {
                    return Ok(InstanceMember::Attribute(a, count));
                }
            }
        }
        Err(error(node.opening, "SCL_REFERENCE", "missing typed member"))
    }
}

pub(crate) fn parse_count(
    token: &str,
    sdo: bool,
    revision: SclFingerprint,
) -> Result<ArrayCount<'_>, ArrayCountError> {
    if let Ok(value) = unsigned_int_attribute(token) {
        return Ok(ArrayCount::Fixed(value));
    }
    let name = token.trim_matches(XML_WHITESPACE);
    let lower_name = name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && name.bytes().all(|b| b.is_ascii_alphanumeric());
    let predefined = matches!(
        name,
        "T" | "Test" | "Check" | "SIUnit" | "Oper" | "SBO" | "SBOw" | "Cancel"
    );
    let later = matches!(
        revision,
        SclFingerprint::Edition2_1 | SclFingerprint::Edition2_2
    ) && matches!(
        name,
        "Addr"
            | "PRIORITY"
            | "VID"
            | "APPID"
            | "TransportInUse"
            | "IPClassOfTraffic"
            | "IPv6FlowLabel"
            | "IPAddressLength"
            | "IPAddress"
    );
    if revision == SclFingerprint::Edition2_0RevisionA
        && name.starts_with(|c: char| c.is_alphabetic())
    {
        return Err(ArrayCountError::UnverifiedRevision);
    }
    if revision != SclFingerprint::Edition1
        && (lower_name && (sdo || name.len() <= 60) || !sdo && (predefined || later))
    {
        Ok(ArrayCount::Reference(name))
    } else {
        Err(ArrayCountError::InvalidCount)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use SclFingerprint::*;

    #[test]
    fn nested_counts_follow_the_selected_sdo_slot_and_structured_da() {
        use crate::{
            engineering::EngineeringLimits,
            model::DocumentKind,
            version::{CompatibilityPolicy, SclEdition},
        };
        let xml = include_str!("../../tests/fixtures/v1/ed2_2.cid")
            .replace("</LN0>",r#"<DOI name="Mod"><SDI name="part" ix="0"><SDI name="data"><DAI name="size"><Val>6</Val></DAI></SDI></SDI><SDI name="part" ix="1"><SDI name="data"/></SDI></DOI></LN0>"#)
            .replace("</DOType>",r#"<SDO name="part" count="slots" type="P"/><DA name="slots" fc="CF" bType="INT8U"><Val>2</Val></DA></DOType><DOType id="P" cdc="SPS"><DA name="data" fc="CF" bType="Struct" type="S"/></DOType><DAType id="S"><BDA name="items" count="size" bType="INT32"/><BDA name="size" bType="INT16U"><Val>3</Val></BDA></DAType>"#);
        for (ix, expected) in [
            ("1", Ok(3)),
            ("2", Err("SCL_ATTRIBUTE")),
            ("+000", Err("SCL_DUPLICATE")),
        ] {
            let source = xml.replace(r#"ix="1""#, &alloc::format!(r#"ix="{ix}""#));
            let doc = EngineeringDocument::parse(
                source.as_bytes(),
                DocumentKind::Cid,
                CompatibilityPolicy::Exact(SclEdition::Edition2_2),
                EngineeringLimits::default(),
            )
            .unwrap();
            let mut cancelled = || false;
            let mut work = EngineeringWork::new(usize::MAX, &mut cancelled);
            let view = doc.instance_types(Default::default(), &mut work).unwrap();
            let values: alloc::vec::Vec<_> = doc
                .nodes
                .iter()
                .enumerate()
                .filter(|(_, n)| n.name == "SDI" && n.attribute("name") == Some("data"))
                .map(|(id, _)| {
                    view.member(id,"items",&mut work).map(|m|{
                        assert!(matches!(m,InstanceMember::Attribute(a,_) if a.basic_type=="INT32" && a.count==3));
                        assert!(!m.accepts_index(Some(m.count())));
                        assert!(m.accepts_index(Some(m.count()-1)));
                        m.count()
                    }).map_err(|e|e.code)
                })
                .collect();
            assert_eq!(
                values,
                [
                    if ix == "+000" {
                        Err("SCL_DUPLICATE")
                    } else {
                        Ok(6)
                    },
                    expected
                ]
            );
        }
    }

    #[test]
    fn count_lookup_rejects_ambiguous_or_indexed_doi_owners() {
        use crate::{
            engineering::EngineeringLimits, model::DocumentKind, version::CompatibilityPolicy,
        };
        let source = include_str!("../../tests/fixtures/v1/ed2_2.cid")
            .replace("</DOType>", r#"<DA name="cfg" bType="Struct" type="Cfg" fc="CF"/></DOType>"#)
            .replace("</DataTypeTemplates>", r#"<DAType id="Cfg"><BDA name="amount" bType="INT8U"/><BDA name="items" bType="INT16" count="amount"/></DAType></DataTypeTemplates>"#);
        for (owners, expected) in [
            (
                r#"<DOI name="Mod"><SDI name="cfg"><DAI name="amount"><Val>2</Val></DAI></SDI></DOI><DOI name="Mod"><SDI name="cfg"><DAI name="amount"><Val>5</Val></DAI></SDI></DOI>"#,
                "SCL_DUPLICATE",
            ),
            (
                r#"<DOI name="Mod" ix="0"><SDI name="cfg"><DAI name="amount"><Val>3</Val></DAI></SDI></DOI>"#,
                "SCL_ATTRIBUTE",
            ),
        ] {
            let xml = source.replace("</LN0>", &alloc::format!("{owners}</LN0>"));
            let doc = EngineeringDocument::parse(
                xml.as_bytes(),
                DocumentKind::Cid,
                CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_2),
                EngineeringLimits::default(),
            )
            .unwrap();
            let mut cancelled = || false;
            let mut work = EngineeringWork::new(usize::MAX, &mut cancelled);
            let mut selected = 0;
            for (id, node) in doc.nodes.iter().enumerate() {
                let result = match node.name.as_str() {
                    "DOI" => doc.doi_array_count(id, "cfg", 8, &mut work),
                    "SDI" => doc.instance_array_count(id, "items", 8, &mut work),
                    _ => continue,
                };
                assert_eq!(result.unwrap_err().code, expected);
                selected += 1;
            }
            assert_eq!(selected, if expected == "SCL_DUPLICATE" { 4 } else { 2 });
        }
    }

    #[test]
    fn resolves_two_objects_of_one_type_without_sharing_the_override() {
        use crate::{
            engineering::EngineeringLimits,
            model::DocumentKind,
            version::{CompatibilityPolicy, SclEdition},
        };
        let xml = include_str!("../../tests/fixtures/v1/ed2_2.cid")
            .replace("</LN0>", r#"<DOI name="Mod"><DAI name="maxPts"><Val>7</Val></DAI></DOI><DOI name="Other"/></LN0>"#)
            .replace("</LNodeType>", r#"<DO name="Other" type="sps"/></LNodeType>"#)
            .replace("</DOType>", r#"<DA name="samples" bType="INT32" fc="MX" count="maxPts"/><DA name="maxPts" bType="INT8U" fc="CF"><Val>2</Val></DA></DOType>"#);
        for (token, expected) in [
            ("7", Ok(7)),
            (" +007 ", Ok(7)),
            ("-0", Err("SCL_ATTRIBUTE")),
            ("8", Err("SCL_LIMIT")),
            ("256", Err("SCL_ATTRIBUTE")),
        ] {
            let source = xml.replace(">7<", &alloc::format!(">{token}<"));
            let imported = crate::instance_model::generate(
                source.as_bytes(),
                DocumentKind::Cid,
                CompatibilityPolicy::Exact(SclEdition::Edition2_2),
                Default::default(),
                crate::type_model::TypeModelLimits {
                    max_array_count: 7,
                    ..Default::default()
                },
                Default::default(),
            );
            assert_eq!(imported.is_ok(), expected.is_ok(), "strict import: {token}");
            let doc = EngineeringDocument::parse(
                source.as_bytes(),
                DocumentKind::Cid,
                CompatibilityPolicy::Exact(SclEdition::Edition2_2),
                EngineeringLimits::default(),
            )
            .unwrap();
            let mut cancelled = || false;
            let mut work = EngineeringWork::new(usize::MAX, &mut cancelled);
            for (i, node) in doc
                .nodes
                .iter()
                .enumerate()
                .filter(|(_, n)| n.name == "DOI")
            {
                let got = doc
                    .doi_array_count(i, "samples", 7, &mut work)
                    .map_err(|e| e.code);
                assert_eq!(
                    got,
                    if node.attribute("name") == Some("Mod") {
                        expected
                    } else {
                        Ok(2)
                    }
                );
            }
            assert_eq!(doc.nodes.iter().filter(|n| n.name == "DOI").count(), 2);
        }
    }

    #[test]
    fn count_names_follow_the_selected_schema_and_member_kind() {
        for edition in [Edition2_0, Edition2_1, Edition2_2] {
            for sdo in [true, false] {
                assert_eq!(
                    parse_count("  maxPts\t", sdo, edition),
                    Ok(ArrayCount::Reference("maxPts"))
                );
                assert_eq!(
                    parse_count("4294967296", sdo, edition),
                    Err(ArrayCountError::InvalidCount)
                );
            }
        }
        assert!(parse_count("VID", false, Edition2_2).is_ok());
        assert!(parse_count("VID", false, Edition2_0).is_err());
        assert!(parse_count("T", true, Edition2_1).is_err());
        assert!(parse_count("maxPts", false, Edition1).is_err());
        assert_eq!(
            parse_count("maxPts", false, Edition2_0RevisionA),
            Err(ArrayCountError::UnverifiedRevision)
        );
        let long = "x".repeat(61);
        assert!(parse_count(&long, false, Edition2_2).is_err());
        assert!(parse_count(&long, true, Edition2_2).is_ok());
    }

    #[test]
    fn counts_resolve_per_instance_with_a_common_limit() {
        let count = parse_count("maxPts", false, Edition2_2).unwrap();
        assert_eq!(
            count.resolve(4, |name| (name == "maxPts").then_some(4)),
            Ok(4)
        );
        assert_eq!(
            count.resolve(4, |_| Some(5)),
            Err(ArrayCountError::LimitExceeded)
        );
        assert_eq!(count.resolve(4, |_| None), Err(ArrayCountError::Unresolved));
        assert_eq!(
            parse_count("+005", true, Edition1)
                .unwrap()
                .resolve(4, |_| panic!()),
            Err(ArrayCountError::LimitExceeded)
        );
    }
}
