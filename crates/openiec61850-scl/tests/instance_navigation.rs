//! Original authored source/default/array corpus; no normative/vendor acceptance claim.
use openiec61850_scl::{
    engineering::{
        EngineeringWork,
        inspection::{
            InspectionDocument, InspectionGraphLimits, InspectionTypeLimits, InspectionTypes,
            InstanceArraySelection, InstancePage, InstanceReferenceScope, InstanceState as S,
            InstanceValueOrigin as O, InstanceValueSelection, ObjRefProfile, ObjRefRequest,
            ObjRefState as R,
        },
    },
    type_model::{
        TypeInspectionLimits, TypeInspectionProfile, TypeModelLimits, TypeProfile, ValueKind,
    },
    version::{CompatibilityPolicy, SclEdition},
};
const SOURCE: &str = include_str!("fixtures/v1/instance_navigation.cid");
fn enum_source(extra: &str) -> String {
    SOURCE.replace("<DA name=\"absent\" bType=\"INT32\" fc=\"ST\"/>","<DA name=\"absent\" bType=\"Enum\" type=\"AuthoredUnits\" fc=\"ST\"><Val>alpha</Val></DA>")
        .replace("</DataTypeTemplates>",&format!("<EnumType id=\"AuthoredUnits\"><EnumVal ord=\"-7\">alpha</EnumVal><EnumVal ord=\"11\">beta</EnumVal>{extra}</EnumType></DataTypeTemplates>"))
}
#[test]
fn catalog_keeps_original_order_without_an_assignment_and_refuses_late_conflicts() {
    for (extra, valid) in [
        ("", true),
        (r#"<EnumVal ord="11">later</EnumVal>"#, false),
        (r#"<EnumVal ord="12"> beta </EnumVal>"#, false),
    ] {
        let source = enum_source(extra)
            .replace("<Val>alpha</Val>", "")
            .replace(">alpha</EnumVal>", ">  &#160;A &amp; B  </EnumVal>");
        let doc = document(&source);
        let prepared = doc
            .prepare_types_with_work(
                limits(&doc),
                &mut EngineeringWork::new(64_000_000, &mut || false),
            )
            .unwrap();
        let view = prepared.view();
        let id = (0..)
            .map_while(|i| doc.node_id(i))
            .find(|id| doc.node(*id).unwrap().attribute("id") == Some("AuthoredUnits"))
            .unwrap();
        let read = |work: &mut EngineeringWork<'_>| view.enum_catalog_with_work(id, work);
        let mut cancelled = || false;
        let mut work = EngineeringWork::new(64_000_000, &mut cancelled);
        let catalog = read(&mut work).unwrap();
        let choices = view
            .enum_choices_with_work(id, &mut EngineeringWork::new(64_000_000, &mut || false))
            .unwrap();
        if valid {
            let entries = catalog.unwrap();
            let choices = choices.unwrap();
            assert!(
                choices
                    .iter()
                    .map(|c| c.declaration)
                    .eq(entries.iter().copied())
            );
            assert!(
                choices
                    .iter()
                    .map(|c| c.label.as_str())
                    .eq(["\u{00a0}A & B", "beta"])
            );
            assert_eq!(
                entries
                    .iter()
                    .map(|entry| entry.ordinal)
                    .collect::<Vec<_>>(),
                [-7, 11]
            );
            assert!(entries.iter().all(|entry| entry.enum_type == id));
            assert_eq!(
                doc.node(entries[1].enum_value).unwrap().attribute("ord"),
                Some("11")
            );
            let request = ObjRefRequest {
                lexical: "NavLD0/LLN0.Mod.absent",
                access_point: None,
            };
            let resolved = view
                .resolve_objref_with_work(
                    ObjRefProfile::DeclaredDataV1,
                    request,
                    &mut EngineeringWork::new(64_000_000, &mut || false),
                )
                .unwrap();
            assert_eq!(resolved.targets[0].referenced_type, Some(id));
            assert_eq!(
                read(&mut EngineeringWork::new(work.used() - 1, &mut || false))
                    .unwrap_err()
                    .code,
                "SCL_LIMIT"
            );
            assert!(
                read(&mut EngineeringWork::new(64_000_000, &mut || true))
                    .unwrap_err()
                    .is_cancelled()
            );
        } else {
            assert!(catalog.is_none());
            assert!(choices.is_none());
        }
    }
}

#[test]
fn model_and_inspection_agree_on_empty_catalogs_and_decoded_enum_choices() {
    use openiec61850_scl::{
        model::DocumentKind,
        type_model::{self, TypeModelErrorKind},
    };
    for body in [
        "",
        r#"<EnumVal ord="0"/><EnumVal ord="-2"> &#160;A<![CDATA[ & B]]> </EnumVal>"#,
    ] {
        let source = include_str!("fixtures/v1/ed2_1.cid").replace(
            "</DataTypeTemplates>",
            &format!(r#"<EnumType id="Choices">{body}</EnumType></DataTypeTemplates>"#),
        );
        let model = type_model::generate(
            source.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
        );
        let doc = document(&source);
        let prepared = doc
            .prepare_types_with_work(
                limits(&doc),
                &mut EngineeringWork::new(64_000_000, &mut || false),
            )
            .unwrap();
        let id = (0..doc.node_count())
            .filter_map(|i| doc.node_id(i))
            .find(|id| doc.node(*id).unwrap().attribute("id") == Some("Choices"))
            .unwrap();
        let choices = prepared
            .view()
            .enum_choices_with_work(id, &mut EngineeringWork::new(64_000_000, &mut || false))
            .unwrap();
        if body.is_empty() {
            let error = model.unwrap_err();
            assert_eq!(error.kind, TypeModelErrorKind::InvalidEnumValue);
            assert_eq!(error.span.start, doc.node(id).unwrap().opening.start);
            assert!(choices.is_none());
        } else {
            let model = model.unwrap();
            let choices = choices.unwrap();
            let expected = [(0, ""), (-2, "\u{00a0}A & B")];
            assert!(
                model.enum_types[0]
                    .values
                    .iter()
                    .map(|v| (v.ordinal, v.value.as_str()))
                    .eq(expected)
            );
            assert!(
                choices
                    .iter()
                    .map(|v| (v.declaration.ordinal, v.label.as_str()))
                    .eq(expected)
            );
        }
    }
}

#[test]
fn enum_metadata_keeps_original_code_identity_and_exact_value_origin() {
    for instance in [false, true] {
        let source = enum_source("<EnumVal ord=\"71\">&#160;alpha</EnumVal>")
            .replace("ord=\"-7\">alpha", "ord=\"-7\"> \n alpha \t")
            .replace("ord=\"11\">beta", "ord=\" +0011 \"> beta ");
        let source = if instance {
            source.replace("<Private type=\"authored\">","<DAI name=\"absent\"><Val>beta</Val><Val sGroup=\"2\">alpha</Val></DAI><Private type=\"authored\">")
        } else {
            source
        };
        let doc = document(&source);
        let prepared = doc
            .prepare_types_with_work(
                limits(&doc),
                &mut EngineeringWork::new(64_000_000, &mut || false),
            )
            .unwrap();
        let request = ObjRefRequest {
            lexical: "NavLD0/LLN0.Mod.absent",
            access_point: None,
        };
        let result = prepared
            .view()
            .objref_enum_metadata_with_work(
                ObjRefProfile::DeclaredDataV1,
                request,
                selection(),
                &mut EngineeringWork::new(64_000_000, &mut || false),
            )
            .unwrap();
        let selected = result.value.unwrap();
        assert_eq!(selected.ordinal, if instance { 11 } else { -7 });
        assert_eq!(
            doc.node(selected.enum_type).unwrap().attribute("id"),
            Some("AuthoredUnits")
        );
        assert_eq!(
            doc.node(selected.enum_value).unwrap().attribute("ord"),
            Some(if instance { " +0011 " } else { "-7" })
        );
        assert_eq!(
            result.reference.targets[0].referenced_type,
            Some(selected.enum_type)
        );
        let row = &result.source.as_ref().unwrap().rows[0];
        assert_eq!(
            row.value_origin,
            if instance {
                O::Instance
            } else {
                O::TemplateDefault
            }
        );
        assert_eq!(
            row.value.as_ref().unwrap().lexical,
            if instance { "beta" } else { "alpha" }
        );
        let mut group = selection();
        group.setting_group = Some(99);
        assert!(
            prepared
                .view()
                .objref_enum_metadata_with_work(
                    ObjRefProfile::DeclaredDataV1,
                    request,
                    group,
                    &mut EngineeringWork::new(64_000_000, &mut || false)
                )
                .unwrap()
                .value
                .is_err()
        );
    }
}
#[test]
fn enum_metadata_resolves_a_unique_empty_label_or_its_nonempty_sibling() {
    for (assignment, expected) in [("<Val/>", 0), ("<Val>alpha</Val>", -7)] {
        let source = enum_source(r#"<EnumVal ord="0"/>"#).replace("<Val>alpha</Val>", assignment);
        let doc = document(&source);
        let prepared = doc
            .prepare_types_with_work(
                limits(&doc),
                &mut EngineeringWork::new(64_000_000, &mut || false),
            )
            .unwrap();
        let result = prepared
            .view()
            .objref_enum_metadata_with_work(
                ObjRefProfile::DeclaredDataV1,
                ObjRefRequest {
                    lexical: "NavLD0/LLN0.Mod.absent",
                    access_point: None,
                },
                selection(),
                &mut EngineeringWork::new(64_000_000, &mut || false),
            )
            .unwrap();
        assert_eq!(result.value.unwrap().ordinal, expected);
        assert_eq!(
            result.source.unwrap().rows[0].value_origin,
            O::TemplateDefault
        );
    }
}
#[test]
fn inspection_selects_padded_setting_group_from_the_instance() {
    let source = SOURCE.replace("sGroup=\"2\"", "sGroup=\" +002 \"");
    let doc = document(&source);
    let prepared = doc
        .prepare_types_with_work(
            limits(&doc),
            &mut EngineeringWork::new(64_000_000, &mut || false),
        )
        .unwrap();
    let page = query(&prepared, 0);
    let selected = prepared
        .view()
        .fcda_instances_with_work(
            page.declaration,
            &[],
            InstanceValueSelection {
                setting_group: Some(2),
                allow_template_defaults: true,
            },
            0,
            10,
            &mut EngineeringWork::new(64_000_000, &mut || false),
        )
        .unwrap();
    assert_eq!(selected.rows[0].value_origin, O::Instance);
    assert_eq!(selected.rows[0].value.as_ref().unwrap().lexical, "false");
}

#[test]
fn enum_lookup_never_accepts_first_match_before_later_definition_conflicts() {
    for extra in [
        "<EnumVal ord=\"-7\">other</EnumVal>",
        "<EnumVal ord=\"71\">alpha</EnumVal>",
        "<EnumVal ord=\"71\"> alpha </EnumVal>",
        r#"<EnumVal ord="0"/><EnumVal ord="71"> </EnumVal>"#,
    ] {
        let source = enum_source(extra);
        let doc = document(&source);
        let prepared = doc
            .prepare_types_with_work(
                limits(&doc),
                &mut EngineeringWork::new(64_000_000, &mut || false),
            )
            .unwrap();
        let result = prepared
            .view()
            .objref_enum_metadata_with_work(
                ObjRefProfile::DeclaredDataV1,
                ObjRefRequest {
                    lexical: "NavLD0/LLN0.Mod.absent",
                    access_point: None,
                },
                selection(),
                &mut EngineeringWork::new(64_000_000, &mut || false),
            )
            .unwrap();
        assert!(result.value.is_err());
        let page = query(&prepared, 2);
        assert!(
            page.rows
                .iter()
                .all(|r| !matches!(r.value_origin, O::Instance | O::TemplateDefault))
        );
    }
}
#[test]
fn enum_evidence_checks_every_cancel_checkpoint_without_partial_publication() {
    let source = enum_source("");
    let doc = document(&source);
    let prepared = doc
        .prepare_types_with_work(
            limits(&doc),
            &mut EngineeringWork::new(64_000_000, &mut || false),
        )
        .unwrap();
    let request = ObjRefRequest {
        lexical: "NavLD0/LLN0.Mod.absent",
        access_point: None,
    };
    let mut calls = 0;
    let used = {
        let mut counter = || {
            calls += 1;
            false
        };
        let mut work = EngineeringWork::new(64_000_000, &mut counter);
        assert!(
            prepared
                .view()
                .objref_enum_metadata_with_work(
                    ObjRefProfile::DeclaredDataV1,
                    request,
                    selection(),
                    &mut work
                )
                .unwrap()
                .value
                .is_ok()
        );
        work.used()
    };
    for stop in 0..calls {
        let mut at = 0;
        let mut cancel = || {
            let hit = at == stop;
            at += 1;
            hit
        };
        assert!(
            prepared
                .view()
                .objref_enum_metadata_with_work(
                    ObjRefProfile::DeclaredDataV1,
                    request,
                    selection(),
                    &mut EngineeringWork::new(64_000_000, &mut cancel)
                )
                .unwrap_err()
                .is_cancelled(),
            "stop={stop}"
        );
    }
    assert_eq!(
        prepared
            .view()
            .objref_enum_metadata_with_work(
                ObjRefProfile::DeclaredDataV1,
                request,
                selection(),
                &mut EngineeringWork::new(used - 1, &mut || false)
            )
            .unwrap_err()
            .code,
        "SCL_LIMIT"
    );
}
#[test]
fn numeric_references_read_original_parameters_without_dataset_membership() {
    use openiec61850_scl::engineering::inspection::{
        InstanceNumericRefusal as F, InstanceNumericValue as N,
    };
    let source = SOURCE.replace(
        "<DA name=\"absent\"",
        "<DA name=\"factor\" bType=\"FLOAT64\" fc=\"CF\"><Val>2.5</Val></DA><DA name=\"absent\"",
    );
    let doc = document(&source);
    let prepared = doc
        .prepare_types_with_work(
            limits(&doc),
            &mut EngineeringWork::new(64_000_000, &mut || false),
        )
        .unwrap();
    for (path, number, origin) in [
        ("Mod.factor", N::Float64(2.5), O::TemplateDefault),
        ("Mod.cfg.limit", N::Signed(15), O::Instance),
        ("Mod.arr(1)", N::Signed(11), O::Instance),
        ("Mod.child(1).mag", N::Signed(20), O::Instance),
        ("Mod.cfg.sample(1)", N::Signed(6), O::Instance),
    ] {
        let lexical = format!("NavLD0/LLN0.{path}");
        let result = prepared
            .view()
            .objref_numeric_metadata_with_work(
                ObjRefProfile::DeclaredDataV1,
                ObjRefRequest {
                    lexical: &lexical,
                    access_point: None,
                },
                selection(),
                &mut EngineeringWork::new(64_000_000, &mut || false),
            )
            .unwrap();
        assert_eq!(result.number, Ok(number), "{path}");
        let page = result.source.unwrap();
        assert_eq!(page.rows[0].value_origin, origin);
        assert_eq!(page.declaration, result.reference.targets[0].node);
        assert_ne!(doc.node(page.declaration).unwrap().name, "FCDA");
    }
    for (path, refusal) in [
        ("NavLD0", F::Scope),
        ("NavLD0/LLN0.Mod.cfg", F::Scope),
        ("NavLD0/LLN0.Mod.arr", F::Scope),
        ("NavLD0/LLN0.Mod.child.mag", F::Path),
        ("NavLD0/LLN0.Mod.missing", F::Path),
    ] {
        let result = prepared
            .view()
            .objref_numeric_metadata_with_work(
                ObjRefProfile::DeclaredDataV1,
                ObjRefRequest {
                    lexical: path,
                    access_point: None,
                },
                selection(),
                &mut EngineeringWork::new(64_000_000, &mut || false),
            )
            .unwrap();
        assert_eq!(result.number, Err(refusal), "{path}");
        assert!(result.source.is_none());
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one reference profile checks every cancellation checkpoint and combined retained-byte refusal against the same prepared source"
)]
fn numeric_reference_work_cancellation_and_combined_byte_budget_are_atomic() {
    let doc = document(SOURCE);
    let prepared = doc
        .prepare_types_with_work(
            limits(&doc),
            &mut EngineeringWork::new(64_000_000, &mut || false),
        )
        .unwrap();
    let request = ObjRefRequest {
        lexical: "NavLD0/LLN0.Mod.cfg.limit",
        access_point: None,
    };
    let mut calls = 0;
    let used = {
        let mut cancel = || {
            calls += 1;
            false
        };
        let mut work = EngineeringWork::new(64_000_000, &mut cancel);
        assert!(
            prepared
                .view()
                .objref_numeric_metadata_with_work(
                    ObjRefProfile::DeclaredDataV1,
                    request,
                    selection(),
                    &mut work
                )
                .unwrap()
                .number
                .is_ok()
        );
        work.used()
    };
    for stop in 0..calls {
        let mut at = 0;
        let mut cancel = || {
            let hit = at == stop;
            at += 1;
            hit
        };
        assert!(
            prepared
                .view()
                .objref_numeric_metadata_with_work(
                    ObjRefProfile::DeclaredDataV1,
                    request,
                    selection(),
                    &mut EngineeringWork::new(64_000_000, &mut cancel)
                )
                .unwrap_err()
                .is_cancelled(),
            "stop={stop}"
        );
    }
    assert_eq!(
        prepared
            .view()
            .objref_numeric_metadata_with_work(
                ObjRefProfile::DeclaredDataV1,
                request,
                selection(),
                &mut EngineeringWork::new(used - 1, &mut || false)
            )
            .unwrap_err()
            .code,
        "SCL_LIMIT"
    );
    let mut bounded = limits(&doc);
    bounded.max_query_bytes =
        core::mem::size_of::<openiec61850_scl::engineering::inspection::ObjRefNumericMetadata<'_>>(
        ) + core::mem::size_of::<openiec61850_scl::engineering::inspection::ObjRefTarget<'_>>()
            + 3 * (core::mem::size_of::<(&str, u32, u32)>()
                + core::mem::size_of::<(usize, Option<u32>)>());
    let bounded = doc
        .prepare_types_with_work(
            bounded,
            &mut EngineeringWork::new(64_000_000, &mut || false),
        )
        .unwrap();
    assert_eq!(
        bounded
            .view()
            .resolve_objref_with_work(
                ObjRefProfile::DeclaredDataV1,
                request,
                &mut EngineeringWork::new(64_000_000, &mut || false)
            )
            .unwrap()
            .state,
        R::Resolved
    );
    assert_eq!(
        bounded
            .view()
            .objref_numeric_metadata_with_work(
                ObjRefProfile::DeclaredDataV1,
                request,
                selection(),
                &mut EngineeringWork::new(64_000_000, &mut || false)
            )
            .unwrap_err()
            .code,
        "SCL_LIMIT"
    );
}
#[test]
fn numeric_metadata_never_admits_nonfinite_or_underflowed_source_values() {
    for (kind, lexical) in [
        ("FLOAT32", "1e-100"),
        ("FLOAT64", "1e-9999"),
        ("FLOAT64", "1e9999"),
        ("FLOAT64", "NaN"),
        ("FLOAT64", "INF"),
    ] {
        let source = SOURCE
            .replace("bType=\"INT32\"", &format!("bType=\"{kind}\""))
            .replace("<Val>11</Val>", &format!("<Val>{lexical}</Val>"));
        let doc = document(&source);
        let prepared = doc
            .prepare_types_with_work(
                limits(&doc),
                &mut EngineeringWork::new(64_000_000, &mut || false),
            )
            .unwrap();
        let id = query(&prepared, 4).declaration;
        let result = prepared
            .view()
            .fcda_numeric_metadata_with_work(
                id,
                &[],
                selection(),
                &mut EngineeringWork::new(64_000_000, &mut || false),
            )
            .unwrap();
        assert!(result.number.is_err(), "{kind} {lexical}");
        assert_eq!(
            result.source.rows[0].value.as_ref().unwrap().lexical,
            lexical
        );
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one source-origin matrix keeps scope, type and exact-group refusals beside each admitted scalar"
)]
fn numeric_metadata_retains_source_origin_and_refuses_scope_and_non_numeric_roles() {
    use openiec61850_scl::engineering::inspection::{
        InstanceNumericRefusal as F, InstanceNumericValue as N,
    };
    for (source, expected, origin) in [
        (SOURCE.to_owned(), N::Signed(11), O::Instance),
        (
            SOURCE
                .replace("bType=\"INT32\"", "bType=\"INT64\"")
                .replace("<Val>11</Val>", "<Val>9007199254740993</Val>"),
            N::Signed(9_007_199_254_740_993),
            O::Instance,
        ),
        (
            SOURCE.replace(
                "<DAI name=\"arr\" ix=\"1\"><Val>11</Val><Val sGroup=\"2\">21</Val></DAI>",
                "",
            ),
            N::Signed(7),
            O::TemplateDefault,
        ),
        (
            SOURCE
                .replace("bType=\"INT32\"", "bType=\"FLOAT32\"")
                .replace("<Val>11</Val>", "<Val>-0.0</Val>"),
            N::Float32(-0.0),
            O::Instance,
        ),
    ] {
        let doc = document(&source);
        let prepared = doc
            .prepare_types_with_work(
                limits(&doc),
                &mut EngineeringWork::new(64_000_000, &mut || false),
            )
            .unwrap();
        let id = query(&prepared, 4).declaration;
        let result = prepared
            .view()
            .fcda_numeric_metadata_with_work(
                id,
                &[],
                selection(),
                &mut EngineeringWork::new(64_000_000, &mut || false),
            )
            .unwrap();
        assert_eq!(result.number, Ok(expected));
        assert_eq!(result.source.rows[0].value_origin, origin);
        if let Ok(N::Float32(value)) = result.number {
            assert!(value.is_sign_negative());
        }
        let id = query(&prepared, 1).declaration;
        assert_eq!(
            prepared
                .view()
                .fcda_numeric_metadata_with_work(
                    id,
                    &[],
                    selection(),
                    &mut EngineeringWork::new(64_000_000, &mut || false)
                )
                .unwrap()
                .number,
            Err(F::UnsupportedType)
        );
        let id = query(&prepared, 3).declaration;
        assert_eq!(
            prepared
                .view()
                .fcda_numeric_metadata_with_work(
                    id,
                    &[],
                    selection(),
                    &mut EngineeringWork::new(64_000_000, &mut || false)
                )
                .unwrap()
                .number,
            Err(F::Scope)
        );
        let id = query(&prepared, 4).declaration;
        let mut group = selection();
        group.setting_group = Some(99);
        assert_eq!(
            prepared
                .view()
                .fcda_numeric_metadata_with_work(
                    id,
                    &[],
                    group,
                    &mut EngineeringWork::new(64_000_000, &mut || false)
                )
                .unwrap()
                .number,
            Err(F::Origin(O::GroupUnavailable))
        );
        assert!(
            prepared
                .view()
                .fcda_numeric_metadata_with_work(
                    id,
                    &[],
                    selection(),
                    &mut EngineeringWork::new(64_000_000, &mut || true)
                )
                .unwrap_err()
                .is_cancelled()
        );
    }
}
#[test]
fn objref_batch_checks_every_cancellation_boundary_and_explicit_ap_scope() {
    let source = SOURCE.replace("</IED>", "<AccessPoint name=\"AP2\"><Server><LDevice inst=\"LD0\"><LN0 lnClass=\"LLN0\" inst=\"\" lnType=\"LN\"/></LDevice></Server></AccessPoint></IED>");
    let doc = document(&source);
    let prepared = doc
        .prepare_types_with_work(
            limits(&doc),
            &mut EngineeringWork::new(64_000_000, &mut || false),
        )
        .unwrap();
    let ap = (0..doc.node_count())
        .filter_map(|index| doc.node_id(index))
        .find(|id| {
            let node = doc.node(*id).unwrap();
            node.name == "AccessPoint" && node.attribute("name") == Some("AP")
        })
        .unwrap();
    let requests = [ObjRefRequest {
        lexical: "NavLD0/LLN0.Mod.cfg.sample(1)",
        access_point: Some(ap),
    }; 2];
    let ambiguous = prepared
        .view()
        .resolve_objref_with_work(
            ObjRefProfile::DeclaredDataV1,
            ObjRefRequest {
                access_point: None,
                ..requests[0]
            },
            &mut EngineeringWork::new(64_000_000, &mut || false),
        )
        .unwrap();
    assert_eq!(ambiguous.state, R::Ambiguous);
    assert_eq!(ambiguous.targets.len(), 2);
    let mut calls = 0;
    let mut counter = || {
        calls += 1;
        false
    };
    let mut work = EngineeringWork::new(64_000_000, &mut counter);
    let result = prepared
        .view()
        .resolve_objrefs_with_work(ObjRefProfile::DeclaredDataV1, &requests, &mut work)
        .unwrap();
    let used = work.used();
    assert_eq!(result[0].state, R::Resolved);
    for stop in 0..calls {
        let mut seen = 0;
        let mut cancel = || {
            let hit = seen == stop;
            seen += 1;
            hit
        };
        assert!(
            prepared
                .view()
                .resolve_objrefs_with_work(
                    ObjRefProfile::DeclaredDataV1,
                    &requests,
                    &mut EngineeringWork::new(64_000_000, &mut cancel)
                )
                .unwrap_err()
                .is_cancelled(),
            "stop={stop}"
        );
    }
    assert_eq!(
        prepared
            .view()
            .resolve_objrefs_with_work(
                ObjRefProfile::DeclaredDataV1,
                &requests,
                &mut EngineeringWork::new(used - 1, &mut || false)
            )
            .unwrap_err()
            .code,
        "SCL_LIMIT"
    );
    let mut tiny = limits(&doc);
    tiny.max_query_bytes = 1;
    let tiny = doc
        .prepare_types_with_work(tiny, &mut EngineeringWork::new(64_000_000, &mut || false))
        .unwrap();
    assert_eq!(
        tiny.view()
            .resolve_objrefs_with_work(
                ObjRefProfile::DeclaredDataV1,
                &requests,
                &mut EngineeringWork::new(64_000_000, &mut || false)
            )
            .unwrap_err()
            .code,
        "SCL_LIMIT"
    );
}
#[test]
fn objref_declared_targets_are_separate_from_instances_and_syntax() {
    let doc = document(SOURCE);
    let prepared = doc
        .prepare_types_with_work(
            limits(&doc),
            &mut EngineeringWork::new(64_000_000, &mut || false),
        )
        .unwrap();
    let cases = [
        ("NavLD0", R::Resolved, 1),
        ("NavLD0/LLN0", R::Resolved, 2),
        ("NavLD0/LLN0.Mod", R::Resolved, 5),
        ("NavLD0/LLN0.Mod.child", R::Resolved, 6),
        ("NavLD0/LLN0.Mod.stVal", R::Resolved, 7),
        ("NavLD0/LLN0.Mod.absent", R::Resolved, 7),
        ("NavLD0/LLN0.Mod.cfg.sample(1)", R::Resolved, 8),
        ("NavLD0/LLN0.Mod.child(1).mag", R::Resolved, 7),
        ("NavLD0/LLN0.Mod.arr", R::Resolved, 7),
        ("NavLD0/LLN0.Mod.arr(999999)", R::Resolved, 7),
        ("NavLD0/LLN0.Mod.arr(1000000)", R::InvalidIndex, 2),
        ("NavLD0/LLN0.Mod.child.mag", R::InvalidIndex, 2),
        ("NavLD0/LLN0.Mod.stVal(0)", R::InvalidIndex, 2),
        ("NavLD0/LLN0.Missing", R::Missing, 2),
        ("NavLD0/XCBR1", R::Missing, 0),
        ("OtherLD0/LLN0.Mod", R::ExternalUnavailable, 0),
        ("LD0/LLN0.Mod", R::ExternalUnavailable, 0), // no guessed relative LD alias
        ("", R::Empty, 0),
        ("not a model path", R::InvalidSyntax, 0),
        ("NavLD0/LLN0.Mod.arr(4294967296)", R::InvalidSyntax, 0),
        ("NavLD0/LLN0.Mod.", R::InvalidSyntax, 0),
        ("NavLD0/LLN0$ST$Mod", R::Unsupported, 0),
    ];
    let requests: Vec<_> = cases
        .iter()
        .map(|(lexical, _, _)| ObjRefRequest {
            lexical,
            access_point: None,
        })
        .collect();
    let rows = prepared
        .view()
        .resolve_objrefs_with_work(
            ObjRefProfile::DeclaredDataV1,
            &requests,
            &mut EngineeringWork::new(64_000_000, &mut || false),
        )
        .unwrap();
    for ((lexical, state, kind), row) in cases.iter().zip(&rows) {
        assert_eq!(row.state, *state, "{lexical}");
        assert_eq!(
            row.targets.first().map_or(0, |row| row.kind),
            *kind,
            "{lexical}"
        );
        for target in &row.targets {
            let node = doc.node(target.node).unwrap();
            assert!(doc.original()[node.opening.start..node.opening.end].starts_with('<'));
        }
    }
    assert_eq!(rows[6].targets[0].index, Some(1));
    assert_eq!(rows[8].targets[0].count, 1_000_000);
    assert_eq!(rows[8].targets[0].index, None);
    assert!(rows[6].targets[0].fc_source.is_some());
    assert!(rows[2].targets[0].fc_source.is_none());
}
#[test]
fn objref_exact_names_duplicates_opaque_and_global_refusals() {
    for (source, lexical, expected) in [
        (SOURCE.replace("inst=\"LD0\"", "inst=\"LD0\" ldName=\"Explicit\""), "NavLD0/LLN0.Mod", R::ExternalUnavailable),
        (SOURCE.replace("inst=\"LD0\"", "inst=\"LD0\" ldName=\"Explicit\""), "Explicit/LLN0.Mod", R::Resolved),
        (SOURCE.replace("</LDevice>", "<LN0 lnClass=\"LLN0\" inst=\"\" lnType=\"LN\"/></LDevice>"), "NavLD0/LLN0.Mod", R::Ambiguous),
        (SOURCE.replace("</DataTypeTemplates>", "<LNodeType id=\"LN\" lnClass=\"LLN0\"><DO name=\"Other\" type=\"Child\"/></LNodeType></DataTypeTemplates>"), "NavLD0/LLN0.Mod", R::Ambiguous),
        (SOURCE.replace("</AccessPoint>", "</AccessPoint><AccessPoint name=\"AP\"/>"), "NavLD0/LLN0.Mod", R::Ambiguous),
        (SOURCE.replace("<DO name=\"Mod\" type=\"ModType\"/>", "<Private type=\"authored\"><DO name=\"Mod\" type=\"ModType\"/></Private>"), "NavLD0/LLN0.Mod", R::Missing),
    ] {
        let doc = document(&source);
        let prepared = doc.prepare_types_with_work(limits(&doc), &mut EngineeringWork::new(64_000_000, &mut || false)).unwrap();
        let request = ObjRefRequest { lexical, access_point: None };
        assert_eq!(prepared.view().resolve_objref_with_work(ObjRefProfile::DeclaredDataV1, request, &mut EngineeringWork::new(64_000_000, &mut || false)).unwrap().state, expected, "{lexical}");
    }
    let doc = document(SOURCE);
    let prepared = doc
        .prepare_types_with_work(
            limits(&doc),
            &mut EngineeringWork::new(64_000_000, &mut || false),
        )
        .unwrap();
    let foreign = document(SOURCE);
    let request = ObjRefRequest {
        lexical: "",
        access_point: foreign.node_id(0),
    };
    assert_eq!(
        prepared
            .view()
            .resolve_objref_with_work(
                ObjRefProfile::DeclaredDataV1,
                request,
                &mut EngineeringWork::new(64_000_000, &mut || false)
            )
            .unwrap_err()
            .code,
        "SCL_ARGUMENT"
    );
    let requests = [ObjRefRequest {
        lexical: "NavLD0/LLN0.Mod.arr(1)",
        access_point: None,
    }; 2];
    assert!(
        prepared
            .view()
            .resolve_objrefs_with_work(
                ObjRefProfile::DeclaredDataV1,
                &requests,
                &mut EngineeringWork::new(64_000_000, &mut || true)
            )
            .unwrap_err()
            .is_cancelled()
    );
    assert_eq!(
        prepared
            .view()
            .resolve_objrefs_with_work(
                ObjRefProfile::DeclaredDataV1,
                &requests,
                &mut EngineeringWork::new(1, &mut || false)
            )
            .unwrap_err()
            .code,
        "SCL_LIMIT"
    );
    let mut small = limits(&doc);
    small.max_query_records = 2;
    let small = doc
        .prepare_types_with_work(small, &mut EngineeringWork::new(64_000_000, &mut || false))
        .unwrap();
    assert_eq!(
        small
            .view()
            .resolve_objrefs_with_work(
                ObjRefProfile::DeclaredDataV1,
                &requests,
                &mut EngineeringWork::new(64_000_000, &mut || false)
            )
            .unwrap_err()
            .code,
        "SCL_LIMIT"
    );
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one prepared source verifies exact reverse choices and negative admission without rebuilding"
)]
fn reverse_explicit_scopes_select_exact_intermediate_arrays_and_reject_bad_inputs() {
    let doc = document(SOURCE);
    let prepared = doc
        .prepare_types_with_work(
            limits(&doc),
            &mut EngineeringWork::new(64_000_000, &mut || false),
        )
        .unwrap();
    let reference = query(&prepared, 7).declaration;
    let choices = [InstanceArraySelection {
        component: 1,
        index: 1,
    }];
    let forward = prepared
        .view()
        .fcda_instances_with_work(
            reference,
            &choices,
            selection(),
            0,
            100,
            &mut EngineeringWork::new(64_000_000, &mut || false),
        )
        .unwrap();
    let value = forward.rows[0].selected_value.unwrap();
    let scopes = [InstanceReferenceScope {
        declaration: reference,
        choices: &choices,
    }];
    let run = |scopes: &[InstanceReferenceScope<'_, '_>], offset| {
        prepared.view().instance_references_scoped_with_work(
            value,
            scopes,
            selection(),
            offset,
            100,
            &mut EngineeringWork::new(64_000_000, &mut || false),
        )
    };
    let unresolved = run(&[], 0).unwrap();
    let resolved = run(&scopes, 0).unwrap();
    assert_eq!(
        resolved.unresolved_references + 1,
        unresolved.unresolved_references
    );
    let matched = resolved
        .references
        .iter()
        .find(|row| row.declaration == reference)
        .unwrap();
    assert_eq!(
        (
            matched.matched_rows,
            matched.path_diagnostic,
            matched.has_refusal
        ),
        (1, 0, false)
    );
    assert!(run(&scopes, usize::MAX).unwrap().references.is_empty());
    let other_choices = [InstanceArraySelection {
        component: 1,
        index: 0,
    }];
    let other = [InstanceReferenceScope {
        declaration: reference,
        choices: &other_choices,
    }];
    assert!(
        !run(&other, 0)
            .unwrap()
            .references
            .iter()
            .any(|row| row.declaration == reference)
    );
    let bad_choices = [InstanceArraySelection {
        component: 1,
        index: 2,
    }];
    let bad = [InstanceReferenceScope {
        declaration: reference,
        choices: &bad_choices,
    }];
    assert_eq!(
        run(&bad, 0)
            .unwrap()
            .references
            .iter()
            .find(|row| row.declaration == reference)
            .unwrap()
            .path_diagnostic,
        3
    );
    assert_eq!(
        run(&[scopes[0], scopes[0]], usize::MAX).unwrap_err().code,
        "SCL_ARGUMENT"
    );
    let foreign = document(SOURCE);
    let bad = [InstanceReferenceScope {
        declaration: foreign.node_id(reference.index()).unwrap(),
        choices: &choices,
    }];
    assert_eq!(run(&bad, 0).unwrap_err().code, "SCL_ARGUMENT");
    assert!(
        prepared
            .view()
            .instance_references_scoped_with_work(
                value,
                &scopes,
                selection(),
                0,
                100,
                &mut EngineeringWork::new(64_000_000, &mut || true)
            )
            .unwrap_err()
            .is_cancelled()
    );
}
#[test]
fn pages_exact_work_and_global_row_byte_limits_do_not_publish_partial_results() {
    let doc = document(SOURCE);
    let mut never = || false;
    let mut work = EngineeringWork::new(64_000_000, &mut never);
    let prepared = doc
        .prepare_types_with_work(limits(&doc), &mut work)
        .unwrap();
    let used = work.used();
    assert_eq!(
        doc.prepare_types_with_work(
            limits(&doc),
            &mut EngineeringWork::new(used - 1, &mut || false)
        )
        .err()
        .unwrap()
        .code,
        "SCL_LIMIT"
    );
    let mut bounded = limits(&doc);
    bounded.max_retained_bytes = prepared.retained_bytes() - 1;
    assert_eq!(
        doc.prepare_types_with_work(
            bounded,
            &mut EngineeringWork::new(64_000_000, &mut || false)
        )
        .err()
        .unwrap()
        .code,
        "SCL_LIMIT"
    );
    let whole = query(&prepared, 9);
    for offset in 0..whole.total + 2 {
        let page = prepared
            .view()
            .fcda_instances_with_work(
                whole.declaration,
                &[],
                selection(),
                offset,
                1,
                &mut EngineeringWork::new(64_000_000, &mut || false),
            )
            .unwrap();
        assert_eq!(page.total, whole.total);
        assert_eq!(page.rows.len(), usize::from(offset < whole.total));
        if offset < whole.total {
            assert_eq!(page.rows[0].declaration, whole.rows[offset].declaration);
            assert_eq!(page.rows[0].value_origin, whole.rows[offset].value_origin);
        }
    }
    for row_limit in [true, false] {
        let mut bounded = limits(&doc);
        if row_limit {
            bounded.max_query_records = 1;
        } else {
            bounded.max_query_bytes = 1;
        }
        let prepared = doc
            .prepare_types_with_work(
                bounded,
                &mut EngineeringWork::new(64_000_000, &mut || false),
            )
            .unwrap();
        assert_eq!(
            prepared
                .view()
                .fcda_instances_with_work(
                    whole.declaration,
                    &[],
                    selection(),
                    0,
                    10,
                    &mut EngineeringWork::new(64_000_000, &mut || false)
                )
                .unwrap_err()
                .code,
            "SCL_LIMIT"
        );
    }
    assert_eq!(doc.original(), SOURCE);
}
#[test]
fn cancellation_crosses_every_forward_checkpoint_and_reverse_publication() {
    let doc = document(SOURCE);
    let prepared = doc
        .prepare_types_with_work(
            limits(&doc),
            &mut EngineeringWork::new(64_000_000, &mut || false),
        )
        .unwrap();
    let original = query(&prepared, 4);
    let value = original.rows[0].selected_value.unwrap();
    let mut calls = 0;
    let mut counter = || {
        calls += 1;
        false
    };
    prepared
        .view()
        .fcda_instances_with_work(
            original.declaration,
            &[],
            selection(),
            0,
            10,
            &mut EngineeringWork::new(64_000_000, &mut counter),
        )
        .unwrap();
    for stop in 0..calls {
        let mut seen = 0;
        let mut cancel = || {
            let hit = seen == stop;
            seen += 1;
            hit
        };
        assert!(
            prepared
                .view()
                .fcda_instances_with_work(
                    original.declaration,
                    &[],
                    selection(),
                    0,
                    10,
                    &mut EngineeringWork::new(64_000_000, &mut cancel)
                )
                .unwrap_err()
                .is_cancelled()
        );
    }
    let mut calls = 0;
    let mut counter = || {
        calls += 1;
        false
    };
    prepared
        .view()
        .instance_references_with_work(
            value,
            selection(),
            0,
            100,
            &mut EngineeringWork::new(64_000_000, &mut counter),
        )
        .unwrap();
    for stop in [0, calls / 2, calls - 1] {
        let mut seen = 0;
        let mut cancel = || {
            let hit = seen == stop;
            seen += 1;
            hit
        };
        assert!(
            prepared
                .view()
                .instance_references_with_work(
                    value,
                    selection(),
                    0,
                    100,
                    &mut EngineeringWork::new(64_000_000, &mut cancel)
                )
                .unwrap_err()
                .is_cancelled()
        );
    }
    assert_eq!(
        query(&prepared, 4).rows[0].value.as_ref().unwrap().lexical,
        "11"
    );
}
#[test]
fn duplicate_ancestors_invalid_groups_and_explicit_default_policy_are_conservative() {
    for source in [
        SOURCE.replace(
            "</DOI>",
            "</DOI><DOI name=\"Mod\"><DAI name=\"stVal\"><Val>false</Val></DAI></DOI>",
        ),
        SOURCE.replace(
            "<SDI name=\"child\" ix=\"1\">",
            "<SDI name=\"child\" ix=\"0\">",
        ),
    ] {
        let doc = document(&source);
        let prepared = doc
            .prepare_types_with_work(
                limits(&doc),
                &mut EngineeringWork::new(64_000_000, &mut || false),
            )
            .unwrap();
        let index = if source.contains("</DOI><DOI") { 0 } else { 8 };
        let page = query(&prepared, index);
        assert_eq!(page.rows[0].state, S::Ambiguous);
        assert_eq!(page.rows[0].value_origin, O::Ambiguous);
        assert_eq!(page.rows[0].candidates.len(), 2);
        assert!(page.rows[0].value.is_none());
    }
    let source = SOURCE.replacen("sGroup=\"2\"", "sGroup=\"bad\"", 1);
    let doc = document(&source);
    let prepared = doc
        .prepare_types_with_work(
            limits(&doc),
            &mut EngineeringWork::new(64_000_000, &mut || false),
        )
        .unwrap();
    let bad = query(&prepared, 0);
    assert_eq!(bad.rows[0].value_origin, O::Invalid);
    assert_eq!(bad.rows[0].candidates.len(), 1);
    let no_default = prepared
        .view()
        .fcda_instances_with_work(
            query(&prepared, 1).declaration,
            &[],
            InstanceValueSelection {
                setting_group: None,
                allow_template_defaults: false,
            },
            0,
            1,
            &mut EngineeringWork::new(64_000_000, &mut || false),
        )
        .unwrap();
    assert_eq!(no_default.rows[0].value_origin, O::Absent);
}
#[test]
fn native_xml_text_preserves_unicode_and_raw_entity_source_spans() {
    let raw = "Ток\r\n<!-- source -->&#x26a1;&#13;<![CDATA[ &\r]]>";
    for (element, expected_text, expected_source) in [
        (format!("<Val>{raw}</Val>"), "Ток\n⚡\r &\n", raw),
        ("<Val/>".into(), "", ""),
    ] {
        let source = SOURCE
            .replace("bType=\"VisString64\"", "bType=\"Unicode255\"")
            .replace("<Val>default &amp; literal</Val>", &element);
        let doc = document(&source);
        let prepared = doc
            .prepare_types_with_work(
                limits(&doc),
                &mut EngineeringWork::new(64_000_000, &mut || false),
            )
            .unwrap();
        let page = query(&prepared, 1);
        let value = page.rows[0].value.as_ref().unwrap();
        assert_eq!(value.lexical, expected_text);
        assert_eq!(
            &source[value.source.start..value.source.end],
            expected_source
        );
        assert_eq!(doc.node(value.node).unwrap().name, "Val");
    }
}
#[test]
fn explicit_legacy_int128_is_engineering_only_and_legacy_namespace_stays_unknown() {
    let source = SOURCE
        .replace(
            "name=\"stVal\" bType=\"BOOLEAN\"",
            "name=\"stVal\" bType=\"INT128\"",
        )
        .replace(
            "<Val>true</Val><Val sGroup=\"2\">false</Val>",
            "<Val>1267650600228229401496703205376</Val>",
        )
        .replace(
            "valImport=\"false\"><Val>false</Val>",
            "valImport=\"false\"><Val>0</Val>",
        );
    let doc = document(&source);
    let supported = doc
        .prepare_types_with_work(
            limits(&doc),
            &mut EngineeringWork::new(64_000_000, &mut || false),
        )
        .unwrap();
    assert_eq!(query(&supported, 0).path_diagnostic, 10);
    let mut legacy_limits = limits(&doc);
    legacy_limits.declarations = TypeProfile::LegacyInt128;
    let legacy = doc
        .prepare_types_with_work(
            legacy_limits,
            &mut EngineeringWork::new(64_000_000, &mut || false),
        )
        .unwrap();
    assert_eq!(
        query(&legacy, 0).rows[0].value.as_ref().unwrap().lexical,
        "1267650600228229401496703205376"
    );
    let source = source.replace("xmlns=\"http://www.iec.ch/61850/2003/SCL\"", "");
    let doc = InspectionDocument::parse_with_work(
        source.as_bytes(),
        None,
        TypeInspectionProfile::LegacyNoNamespace,
        InspectionGraphLimits {
            types: legacy_limits.types,
            max_nodes: 4096,
            max_retained_bytes: 4 * 1024 * 1024,
        },
        &mut EngineeringWork::new(64_000_000, &mut || false),
    )
    .unwrap();
    assert_eq!(doc.evidence().edition, None);
    let legacy = doc
        .prepare_types_with_work(
            legacy_limits,
            &mut EngineeringWork::new(64_000_000, &mut || false),
        )
        .unwrap();
    assert_eq!(query(&legacy, 0).rows[0].value_origin, O::Instance);
    assert_eq!(
        legacy
            .view()
            .resolve_objref_with_work(
                ObjRefProfile::DeclaredDataV1,
                ObjRefRequest {
                    lexical: "NavLD0/LLN0.Mod.stVal",
                    access_point: None
                },
                &mut EngineeringWork::new(64_000_000, &mut || false)
            )
            .unwrap()
            .state,
        R::Resolved
    );
    assert_eq!(doc.evidence().edition, None);
}
fn document(source: &str) -> InspectionDocument {
    InspectionDocument::parse_with_work(
        source.as_bytes(),
        Some(CompatibilityPolicy::Exact(SclEdition::Edition2_1)),
        TypeInspectionProfile::SclNamespace,
        InspectionGraphLimits {
            types: TypeInspectionLimits {
                types: TypeModelLimits::default(),
                max_diagnostics: 256,
                max_work: 4_000_000,
            },
            max_nodes: 4096,
            max_retained_bytes: 4 * 1024 * 1024,
        },
        &mut EngineeringWork::new(64_000_000, &mut || false),
    )
    .unwrap()
}
fn limits(document: &InspectionDocument) -> InspectionTypeLimits {
    InspectionTypeLimits {
        types: document.type_inspection_limits(),
        declarations: TypeProfile::Supported,
        max_retained_bytes: 4 * 1024 * 1024,
        max_query_records: 65536,
        max_query_bytes: 4 * 1024 * 1024,
    }
}
fn selection() -> InstanceValueSelection {
    InstanceValueSelection {
        setting_group: None,
        allow_template_defaults: true,
    }
}
fn query<'a>(prepared: &'a InspectionTypes<'_>, index: usize) -> InstancePage<'a> {
    let document = prepared.document();
    let id = (0..document.node_count())
        .filter_map(|index| document.node_id(index))
        .filter(|id| {
            let node = document.node(*id).unwrap();
            !node.opaque && node.name == "FCDA"
        })
        .nth(index)
        .unwrap();
    prepared
        .view()
        .fcda_instances_with_work(
            id,
            &[],
            selection(),
            0,
            65536,
            &mut EngineeringWork::new(64_000_000, &mut || false),
        )
        .unwrap()
}
#[test]
fn original_overrides_defaults_absence_and_exact_groups_are_distinct() {
    let document = document(SOURCE);
    let prepared = document
        .prepare_types_with_work(
            limits(&document),
            &mut EngineeringWork::new(64_000_000, &mut || false),
        )
        .unwrap();
    let page = query(&prepared, 0);
    assert_eq!(page.path_diagnostic, 0);
    assert_eq!(page.rows.len(), 1);
    let row = &page.rows[0];
    assert_eq!(row.state, S::Present);
    assert_eq!(row.value_origin, O::Instance);
    assert_eq!(row.value.as_ref().unwrap().lexical, "true");
    assert_eq!(row.declaration_val_kind, Some(ValueKind::Conf));
    assert_eq!(row.instance_val_kind, Some(ValueKind::ReadOnly));
    assert_eq!(row.declaration_val_import, Some(false));
    assert_eq!(row.instance_val_import, Some(true));
    assert_eq!(row.trace.len(), 2);
    assert_eq!(
        document.node(row.trace[0].instance.unwrap()).unwrap().name,
        "DOI"
    );
    assert_eq!(
        document.node(row.trace[1].instance.unwrap()).unwrap().name,
        "DAI"
    );
    let original = row.value.as_ref().unwrap();
    assert_eq!(&SOURCE[original.source.start..original.source.end], "true");
    let default = query(&prepared, 1);
    assert_eq!(default.rows[0].state, S::Absent);
    assert_eq!(default.rows[0].value_origin, O::TemplateDefault);
    assert_eq!(
        default.rows[0].value.as_ref().unwrap().lexical,
        "default & literal"
    );
    assert_eq!(default.rows[0].instance_val_import, None);
    let absent = query(&prepared, 2);
    assert_eq!(absent.rows[0].state, S::Absent);
    assert_eq!(absent.rows[0].value_origin, O::Absent);
    assert!(absent.rows[0].value.is_none());
    for (group, origin, value) in [
        (2, O::Instance, Some("false")),
        (3, O::GroupUnavailable, None),
    ] {
        let selected = prepared
            .view()
            .fcda_instances_with_work(
                page.declaration,
                &[],
                InstanceValueSelection {
                    setting_group: Some(group),
                    allow_template_defaults: true,
                },
                0,
                10,
                &mut EngineeringWork::new(64_000_000, &mut || false),
            )
            .unwrap();
        assert_eq!(selected.rows[0].value_origin, origin);
        assert_eq!(
            selected.rows[0]
                .value
                .as_ref()
                .map(|value| value.lexical.as_str()),
            value
        );
    }
}
#[test]
fn arrays_structures_sdos_whole_objects_and_fc_scope_share_the_same_projection() {
    let source = SOURCE
        .replace(r#"ix="1""#, r#"ix=" +001 ""#)
        .replace(r#"ix="0""#, r#"ix="-00""#)
        .replace(r#"count="2""#, r#"count=" +002 ""#)
        .replace(r#"count="1000000""#, r#"count=" 1000000 ""#);
    let document = document(&source);
    let prepared = document
        .prepare_types_with_work(
            limits(&document),
            &mut EngineeringWork::new(64_000_000, &mut || false),
        )
        .unwrap();
    let array = query(&prepared, 3);
    assert_eq!(array.path_diagnostic, 0);
    assert_eq!(array.total, 2);
    assert_eq!(
        array
            .rows
            .iter()
            .map(|row| row.value.as_ref().unwrap().lexical.as_str())
            .collect::<Vec<_>>(),
        ["11", "33"]
    );
    assert!(
        array
            .rows
            .iter()
            .all(|row| row.whole_array_scope && row.trace.last().unwrap().count == 1_000_000)
    );
    let indexed = query(&prepared, 4);
    assert_eq!(indexed.rows.len(), 1);
    assert_eq!(indexed.rows[0].trace[1].index, Some(1));
    assert_eq!(query(&prepared, 5).path_diagnostic, 3);
    let structured = query(&prepared, 6);
    assert_eq!(structured.total, 4);
    assert_eq!(structured.rows[0].value.as_ref().unwrap().lexical, "false");
    assert!(structured.rows[0].trace.iter().any(|step| {
        step.instance
            .is_some_and(|id| document.node(id).unwrap().name == "SDI")
    }));
    let missing_choice = query(&prepared, 7);
    assert_eq!(missing_choice.path_diagnostic, 4);
    let selected = prepared
        .view()
        .fcda_instances_with_work(
            missing_choice.declaration,
            &[InstanceArraySelection {
                component: 1,
                index: 1,
            }],
            selection(),
            0,
            10,
            &mut EngineeringWork::new(64_000_000, &mut || false),
        )
        .unwrap();
    assert_eq!(selected.rows[0].value.as_ref().unwrap().lexical, "20");
    let sdo = query(&prepared, 8);
    assert_eq!(sdo.total, 2);
    assert!(sdo.rows.iter().all(|row| row.trace[1].count == 2));
    let whole = query(&prepared, 9);
    assert_eq!(whole.path_diagnostic, 0);
    assert_eq!(whole.total, 7);
    assert!(whole.rows.iter().all(|row| {
        document
            .node(row.fc_source.unwrap())
            .unwrap()
            .attribute("fc")
            == Some("ST")
    }));
    let bda = query(&prepared, 10);
    assert_eq!(bda.rows[0].value.as_ref().unwrap().lexical, "6");
    assert_eq!(bda.rows[0].trace.last().unwrap().index, Some(1));
    assert_eq!(query(&prepared, 11).path_diagnostic, 9);
    assert_eq!(query(&prepared, 12).path_diagnostic, 1);
}
#[test]
fn ambiguous_invalid_indices_values_and_metadata_never_choose_a_fallback() {
    for (needle, replacement, index, state, origin) in [
        (
            "<Val>true</Val><Val sGroup=\"2\">false</Val>",
            "<Val>true</Val><Val>true</Val>",
            0,
            S::Present,
            O::Ambiguous,
        ),
        (
            "<Val>true</Val><Val sGroup=\"2\">false</Val>",
            "<Val>wrong</Val>",
            0,
            S::Present,
            O::Invalid,
        ),
        (
            "valKind=\"RO\"",
            "valKind=\"wrong\"",
            0,
            S::InvalidMetadata,
            O::Invalid,
        ),
        (
            "name=\"arr\" ix=\"1\"",
            "name=\"arr\" ix=\"1000001\"",
            3,
            S::InvalidIndex,
            O::Invalid,
        ),
        (
            "<DAI name=\"arr\" ix=\"3\"><Val>33</Val></DAI>",
            "<DAI name=\"arr\" ix=\"1\"><Val>33</Val></DAI>",
            4,
            S::Ambiguous,
            O::Ambiguous,
        ),
    ] {
        let source = SOURCE.replacen(needle, replacement, 1);
        let document = document(&source);
        let prepared = document
            .prepare_types_with_work(
                limits(&document),
                &mut EngineeringWork::new(64_000_000, &mut || false),
            )
            .unwrap();
        let page = query(&prepared, index);
        assert_eq!(page.path_diagnostic, 0, "{needle}");
        assert_eq!(page.rows[0].state, state, "{needle}");
        assert_eq!(page.rows[0].value_origin, origin, "{needle}");
        if origin == O::Ambiguous {
            assert!(page.rows[0].candidates.len() >= 2);
            assert!(page.rows[0].value.is_none());
        }
    }
}
#[test]
fn reverse_links_keep_unresolved_scopes_and_foreign_documents_are_rejected() {
    let document = document(SOURCE);
    let prepared = document
        .prepare_types_with_work(
            limits(&document),
            &mut EngineeringWork::new(64_000_000, &mut || false),
        )
        .unwrap();
    let forward = query(&prepared, 0);
    let value = forward.rows[0].value.as_ref().unwrap().node;
    let reverse = prepared
        .view()
        .instance_references_with_work(
            value,
            selection(),
            0,
            65536,
            &mut EngineeringWork::new(64_000_000, &mut || false),
        )
        .unwrap();
    assert_eq!(reverse.matched_references, 2);
    assert!(reverse.unresolved_references >= 3);
    assert!(
        reverse
            .references
            .iter()
            .any(|row| row.declaration == forward.declaration && row.matched_rows == 1)
    );
    let other = self::document(SOURCE);
    assert_eq!(
        prepared
            .view()
            .fcda_instances_with_work(
                other.node_id(0).unwrap(),
                &[],
                selection(),
                0,
                1,
                &mut EngineeringWork::new(64_000_000, &mut || false)
            )
            .unwrap_err()
            .code,
        "SCL_ARGUMENT"
    );
}
