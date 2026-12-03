//! Native original lexical text and exact group/default selection, without inferred replacements.
use super::{
    Budget, EngineeringError, EngineeringWork, InspectionNodeId, InspectionTypeView, InstanceRow,
    InstanceState, InstanceValue, InstanceValueOrigin as O, InstanceValueSelection,
};
use crate::{
    Event, Reader, SourceSpan, XmlErrorKind,
    instance_model::{parse_value_kind, parse_xml_bool},
    type_model::{self, LexicalValueStatus},
};
use alloc::string::String;
impl<'a> InspectionTypeView<'a> {
    pub(super) fn select_value(
        &self,
        normalized: usize,
        instance: Option<InspectionNodeId<'a>>,
        selection: InstanceValueSelection,
        row: &mut InstanceRow<'a>,
        budget: &mut Budget,
        work: &mut EngineeringWork<'_>,
    ) -> Result<(), EngineeringError> {
        let declaration = self.document.node(row.declaration)?;
        let declared_kind = declaration.attribute("valKind").map(parse_value_kind);
        let declared_import = declaration.attribute("valImport").map(parse_xml_bool);
        let mut malformed = declared_kind == Some(None) || declared_import == Some(None);
        row.declaration_val_kind = declared_kind.flatten();
        row.declaration_val_import = declared_import.flatten();
        if let Some(id) = instance {
            let node = self.document.node(id)?;
            work.checkpoint(node.opening, node.opening.end - node.opening.start)?;
            let kind = node.attribute("valKind").map(parse_value_kind);
            let import = node.attribute("valImport").map(parse_xml_bool);
            malformed |= kind == Some(None) || import == Some(None);
            row.instance_val_kind = kind.flatten();
            row.instance_val_import = import.flatten();
        }
        if malformed {
            row.state = InstanceState::InvalidMetadata;
            row.value_origin = O::Invalid;
            return Ok(());
        }
        if !matches!(row.state, InstanceState::Present | InstanceState::Absent) {
            row.value_origin = if row.state == InstanceState::Ambiguous {
                O::Ambiguous
            } else {
                O::Invalid
            };
            return Ok(());
        }
        let mut origin = O::Instance;
        let mut selected = None;
        let mut any = false;
        if let Some(id) = instance {
            (selected, any) = self.value_node(id, selection.setting_group, row, budget, work)?;
            if matches!(row.value_origin, O::Ambiguous | O::Invalid) {
                return Ok(());
            }
        }
        if selected.is_none() && any {
            row.value_origin = O::GroupUnavailable;
            return Ok(());
        }
        if selected.is_none() && selection.allow_template_defaults {
            origin = O::TemplateDefault;
            (selected, any) =
                self.value_node(row.declaration, selection.setting_group, row, budget, work)?;
            if matches!(row.value_origin, O::Ambiguous | O::Invalid) {
                return Ok(());
            }
        }
        let Some(id) = selected else {
            row.value_origin = if any { O::GroupUnavailable } else { O::Absent };
            return Ok(());
        };
        row.selected_value = Some(id);
        let (lexical, source) = match self.value_text(id, budget, work)? {
            Ok(text) => text,
            Err(origin) => {
                row.value_origin = origin;
                return Ok(());
            }
        };
        let status = if self.data.rows[normalized].fields[1] == "Enum" {
            self.enum_status(normalized, &lexical, budget, work)?
        } else {
            type_model::lexical_scalar_value_status(
                self.data.limits.declarations,
                &self.data.rows[normalized].fields[1],
                &lexical,
            )
        };
        row.value = Some(InstanceValue {
            node: id,
            source,
            lexical,
            setting_group: selection.setting_group,
        });
        if status != LexicalValueStatus::Valid {
            row.value_origin = if status == LexicalValueStatus::Unsupported {
                O::Unsupported
            } else {
                O::Invalid
            };
            return Ok(());
        }
        row.value_origin = origin;
        Ok(())
    }
    fn value_node(
        &self,
        owner: InspectionNodeId<'a>,
        group: Option<u32>,
        row: &mut InstanceRow<'a>,
        budget: &mut Budget,
        work: &mut EngineeringWork<'_>,
    ) -> Result<(Option<InspectionNodeId<'a>>, bool), EngineeringError> {
        let node = self.document.node(owner)?;
        let mut selected = None;
        let mut any = false;
        for child in &node.children {
            let value = &self.document.nodes[*child];
            work.checkpoint(value.opening, value.opening.end - value.opening.start)?;
            if value.opaque || value.name != "Val" {
                continue;
            }
            any = true;
            let Ok(selected_group) = value
                .attribute("sGroup")
                .map(crate::lexical::unsigned_int_attribute)
                .transpose()
            else {
                row.value_origin = O::Invalid;
                budget.charge(
                    value.opening,
                    1,
                    core::mem::size_of::<InspectionNodeId<'_>>(),
                    work,
                )?;
                row.candidates.push(
                    self.document
                        .node_id(*child)
                        .expect("original malformed Val"),
                );
                return Ok((None, true));
            };
            if selected_group != group {
                continue;
            }
            if let Some(first) = selected {
                if row.value_origin != O::Ambiguous {
                    budget.charge(
                        value.opening,
                        1,
                        core::mem::size_of::<InspectionNodeId<'_>>(),
                        work,
                    )?;
                    row.candidates.push(first);
                }
                budget.charge(
                    value.opening,
                    1,
                    core::mem::size_of::<InspectionNodeId<'_>>(),
                    work,
                )?;
                row.candidates
                    .push(self.document.node_id(*child).expect("original Val"));
                row.value_origin = O::Ambiguous;
            } else {
                selected = self.document.node_id(*child);
            }
        }
        Ok((
            if row.value_origin == O::Ambiguous {
                None
            } else {
                selected
            },
            any,
        ))
    }
    fn value_text(
        &self,
        id: InspectionNodeId<'a>,
        budget: &mut Budget,
        work: &mut EngineeringWork<'_>,
    ) -> Result<Result<(String, SourceSpan), O>, EngineeringError> {
        let node = self.document.node(id)?;
        if !node.children.is_empty() {
            return Ok(Err(O::Unsupported));
        }
        let start = node.opening.end;
        if start == node.span.end {
            work.checkpoint(node.opening, 1)?;
            return Ok(Ok((String::new(), SourceSpan { start, end: start })));
        }
        let limits = self.data.limits.types.types.validation.xml;
        let bytes = &self.document.original().as_bytes()[node.span.start..node.span.end];
        work.checkpoint(node.opening, bytes.len())?;
        let mut reader = match Reader::with_limits(bytes, limits) {
            Ok(reader) => reader,
            Err(failure) => {
                if matches!(failure.kind, XmlErrorKind::ResourceLimitExceeded { .. }) {
                    return Err(super::error(
                        node.opening,
                        "SCL_LIMIT",
                        "instance lexical XML quota",
                    ));
                }
                return Ok(Err(O::Invalid));
            }
        };
        let mut text = String::new();
        let mut first = true;
        loop {
            work.checkpoint(node.opening, 1)?;
            let event = match reader.next_spanned_event() {
                Ok(Some(event)) => event,
                Ok(None) => break,
                Err(failure) => {
                    if matches!(failure.kind, XmlErrorKind::ResourceLimitExceeded { .. }) {
                        return Err(super::error(
                            node.opening,
                            "SCL_LIMIT",
                            "instance lexical XML quota",
                        ));
                    }
                    return Ok(Err(O::Invalid));
                }
            };
            if first {
                first = false;
                continue;
            }
            match event.value {
                Event::Text(value) | Event::Cdata(value) => {
                    budget.charge(node.opening, 0, value.len(), work)?;
                    let Ok(decoded) = crate::lexical::decode_xml_text(
                        value,
                        matches!(event.value, Event::Cdata(_)),
                    ) else {
                        return Ok(Err(O::Invalid));
                    };
                    text.push_str(&decoded);
                }
                Event::EndElement { .. } => {
                    return Ok(Ok((
                        text,
                        SourceSpan {
                            start,
                            end: node.span.start + event.span.start,
                        },
                    )));
                }
                _ => return Ok(Err(O::Unsupported)),
            }
        }
        Ok(Err(O::Invalid))
    }
    fn enum_status(
        &self,
        normalized: usize,
        value: &str,
        budget: &mut Budget,
        work: &mut EngineeringWork<'_>,
    ) -> Result<LexicalValueStatus, EngineeringError> {
        let target = self.data.rows[normalized].node.reference;
        if target == usize::MAX {
            return Ok(LexicalValueStatus::Unsupported);
        }
        Ok(
            if self.enum_value(normalized, value, budget, work)?.is_some() {
                LexicalValueStatus::Valid
            } else {
                LexicalValueStatus::Invalid
            },
        )
    }
    pub(super) fn enum_value(
        &self,
        normalized: usize,
        value: &str,
        budget: &mut Budget,
        work: &mut EngineeringWork<'_>,
    ) -> Result<Option<super::InstanceEnumValue<'a>>, EngineeringError> {
        let target = self.data.rows[normalized].node.reference;
        let value = crate::lexical::normalize_value("Enum", value);
        let mut selected = None;
        let valid = self.visit_enum(target, budget, work, |entry, label, _, _| {
            if label == value {
                selected = Some(entry);
            }
            Ok(())
        })?;
        Ok(selected.filter(|_| valid))
    }

    /// Read every original EnumVal of a prepared EnumType in declaration order.
    /// The type ID may come from a resolved reference even when no Val was assigned.
    /// An invalid definition returns None, including conflicts in later entries.
    ///
    /// # Errors
    /// Foreign document identity, cancellation or query/work limit exceeded.
    pub fn enum_catalog_with_work(
        &self,
        enum_type: InspectionNodeId<'a>,
        work: &mut EngineeringWork<'_>,
    ) -> Result<Option<alloc::vec::Vec<super::InstanceEnumValue<'a>>>, EngineeringError> {
        self.collect_enum_catalog(enum_type, work, false, |entry, _| entry)
    }

    /// Read the ordered choices with their decoded labels even if no value is assigned.
    /// Source identity and validation match `enum_catalog_with_work`. Retained label
    /// bytes count towards the query limit.
    ///
    /// # Errors
    /// Foreign document identity, cancellation or query/work limit exceeded.
    pub fn enum_choices_with_work(
        &self,
        enum_type: InspectionNodeId<'a>,
        work: &mut EngineeringWork<'_>,
    ) -> Result<Option<alloc::vec::Vec<super::InspectionEnumChoice<'a>>>, EngineeringError> {
        self.collect_enum_catalog(enum_type, work, true, |declaration, label| {
            super::InspectionEnumChoice {
                declaration,
                label: String::from(label),
            }
        })
    }

    fn collect_enum_catalog<T>(
        &self,
        enum_type: InspectionNodeId<'a>,
        work: &mut EngineeringWork<'_>,
        retain_labels: bool,
        make: impl Fn(super::InstanceEnumValue<'a>, &str) -> T,
    ) -> Result<Option<alloc::vec::Vec<T>>, EngineeringError> {
        let span = self.document.node(enum_type)?.opening;
        let mut budget = Budget {
            records: 0,
            bytes: 0,
            max_records: self.data.limits.max_query_records,
            max_bytes: self.data.limits.max_query_bytes,
        };
        let mut entries = alloc::vec::Vec::new();
        for (target, original) in self.data.originals.iter().enumerate() {
            work.checkpoint(span, 1)?;
            if *original != enum_type.index() {
                continue;
            }
            let valid =
                self.visit_enum(target, &mut budget, work, |entry, label, budget, work| {
                    let label_bytes = if retain_labels { label.len() } else { 0 };
                    budget.charge(
                        span,
                        1,
                        core::mem::size_of::<T>().saturating_add(label_bytes),
                        work,
                    )?;
                    entries.push(make(entry, label));
                    Ok(())
                })?;
            work.checkpoint(span, 1)?;
            return Ok(valid.then_some(entries));
        }
        Ok(None)
    }

    fn visit_enum(
        &self,
        target: usize,
        budget: &mut Budget,
        work: &mut EngineeringWork<'_>,
        mut visit: impl FnMut(
            super::InstanceEnumValue<'a>,
            &str,
            &mut Budget,
            &mut EngineeringWork<'_>,
        ) -> Result<(), EngineeringError>,
    ) -> Result<bool, EngineeringError> {
        if target == usize::MAX
            || self.data.rows[target].node.kind != 4
            || self.data.rows[target].issue != 0
        {
            return Ok(false);
        }
        let mut ordinals = alloc::collections::BTreeSet::new();
        let mut labels = alloc::collections::BTreeSet::new();
        for (index, row) in self.data.rows.iter().enumerate() {
            work.checkpoint(self.document.nodes[self.data.originals[index]].opening, 1)?;
            if row.node.parent != target || row.node.kind != 9 {
                continue;
            }
            let id = self
                .document
                .node_id(self.data.originals[index])
                .expect("original EnumVal");
            if row.issue != 0 {
                return Ok(false);
            }
            let ordinal = self
                .document
                .node(id)?
                .attribute("ord")
                .and_then(crate::lexical::enum_ordinal);
            if ordinal != Some(row.node.ordinal) {
                return Ok(false);
            }
            let Ok((mut text, _)) = self.value_text(id, budget, work)? else {
                return Ok(false);
            };
            budget.charge(
                self.document.node(id)?.opening,
                2,
                core::mem::size_of::<i32>()
                    .saturating_add(core::mem::size_of::<String>())
                    .saturating_add(text.len()),
                work,
            )?;
            let label = crate::lexical::normalize_value("Enum", &text);
            if !ordinals.insert(row.node.ordinal) {
                return Ok(false);
            }
            visit(
                super::InstanceEnumValue {
                    enum_type: self
                        .document
                        .node_id(self.data.originals[target])
                        .expect("original EnumType"),
                    enum_value: id,
                    ordinal: row.node.ordinal,
                },
                label,
                budget,
                work,
            )?;
            text.truncate(text.trim_end_matches(crate::lexical::XML_WHITESPACE).len());
            let start = text.len()
                - text
                    .trim_start_matches(crate::lexical::XML_WHITESPACE)
                    .len();
            text.drain(..start);
            if !labels.insert(text) {
                return Ok(false);
            }
        }
        Ok(!labels.is_empty())
    }
}
