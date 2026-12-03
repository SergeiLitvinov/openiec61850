use super::*;
use openiec61850_scl::engineering::ControlBlockKind;
use openiec61850_scl::version::SclEdition;

#[test]
fn setting_control_startup_reports_parameter_boundaries() {
    let fixture =
        include_str!("../../../../openiec61850-scl/tests/fixtures/server/caller_settings.icd");
    for (attributes, invalid) in [
        (r#"numOfSGs="64" actSG="2""#, None),
        (r#"numOfSGs="65""#, Some("65")),
        (r#"numOfSGs="4294967295""#, Some("4294967295")),
        (r#"numOfSGs="2" actSG="3""#, Some("3")),
        (r#"numOfSGs="2" resvTms="0""#, Some("0")),
    ] {
        let source = fixture
            .replace(r#"revision="A""#, r#"revision="B""#)
            .replace(r#"numOfSGs="2" actSG="2""#, attributes);
        let result = fixed_model_from_document(
            source.as_bytes(),
            DocumentKind::Icd,
            CompatibilityPolicy::Exact(SclEdition::Edition2_0),
            SclServerSelection {
                ied_name: "I",
                access_point_name: "A",
            },
            b"SCL",
            b"settings",
            b"1",
            SclBuildLimits::default(),
        );
        if let Some(value) = invalid {
            let Err(SclBuildError::Reference { span, .. }) = result else {
                panic!("expected SGCB parameter error for {attributes}");
            };
            assert_eq!(&source[span.start..span.end], value);
        } else {
            result.unwrap();
        }
    }
}

#[test]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn initializes_coded_enums_and_l2_addresses_from_scl() {
    use crate::scl_model::initialize_phycomaddr;
    use openiec61850_mms::data::Data;
    let source =
        include_str!("../../../../openiec61850-scl/tests/fixtures/v1/engineering_work.scd")
            .replace(
                "</DOType>",
                r#"<DA name="dst" fc="CF" bType="PhyComAddr"/>
            <DA name="explicitDst" fc="CF" bType="Struct" type="l2"/>
            <DA name="pos" fc="ST" bType="Dbpos"><Val>off</Val></DA>
            <DA name="command" fc="CO" bType="Tcmd"><Val>higher</Val></DA></DOType>"#,
            )
            .replace("</DataTypeTemplates>", r#"<DAType id="l2">
                <BDA name="Addr" bType="Octet64"><Val>AQzNAQAB</Val></BDA>
                <BDA name="PRIORITY" bType="INT8U"><Val>4</Val></BDA>
                <BDA name="VID" bType="INT16U"><Val>8</Val></BDA>
                <BDA name="APPID" bType="INT16U"><Val>4097</Val></BDA>
                </DAType></DataTypeTemplates>"#)
            .replace(
                "<Inputs>",
                r#"<DOI name="Mod"><DAI name="pos"><Val>bad-state</Val></DAI><SDI name="explicitDst"><DAI name="VID"><Val>11</Val></DAI></SDI></DOI><Inputs>"#,
            )
            .replace(
                ">1001</P>",
                r#">1001</P><P type="VLAN-PRIORITY">5</P><P type="VLAN-ID">0AF</P>"#,
            );
    let policy = CompatibilityPolicy::Exact(SclEdition::Edition2_1);
    let graph = EngineeringDocument::parse(
        source.as_bytes(),
        DocumentKind::Scd,
        policy,
        EngineeringLimits::default(),
    )
    .unwrap();
    let instances = instance_model::generate(
        source.as_bytes(),
        DocumentKind::Scd,
        policy,
        RuntimeLimits::default(),
        TypeModelLimits::default(),
        InstanceLimits::default(),
    )
    .unwrap();
    let mut model = fixed_model_from_instances(
        &instances,
        SclServerSelection {
            ied_name: "TestIED",
            access_point_name: "AP1",
        },
        b"test",
        b"l2",
        b"1",
        FixedModelLimits::default(),
    )
    .unwrap();
    let domain = b"TestIEDLD0";
    let var = |item: &'static [u8]| VariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: domain,
            item_id: item,
        },
        alternate_access: None,
    };
    for (item, byte) in [
        (b"LLN0$ST$Mod$pos".as_slice(), 0xc0),
        (b"LLN0$CO$Mod$command", 0x80),
    ] {
        assert!(
            matches!(model.read_local(&var(item)), AccessResult::Success(Data::BitString(bits)) if bits.unused_bits==6 && bits.bytes==[byte])
        );
    }
    assert!(matches!(model.read_local(&var(b"LLN0$CF$Mod$explicitDst")),
    AccessResult::Success(Data::Structure(fields)) if fields == [
        Data::OctetString(&[1,12,205,1,0,1]), Data::Unsigned(4), Data::Unsigned(11), Data::Unsigned(4097)
    ]));
    let target = b"LLN0$CF$Mod$dst";
    let controls = &graph.communication[0].controls;
    for (kind, mac, priority, vid, appid) in [
        (
            ControlBlockKind::Goose,
            [1, 12, 205, 1, 0, 1],
            5,
            175,
            0x1001,
        ),
        (
            ControlBlockKind::SampledValue,
            [1, 12, 205, 4, 0, 1],
            0,
            0,
            0x4001,
        ),
    ] {
        let source = controls.iter().find(|c| c.kind == kind).unwrap();
        initialize_phycomaddr(&mut model, domain, target, source).unwrap();
        let mut invalid = source.clone();
        invalid.address.insert("VLAN-ID".into(), "FFF".into());
        assert!(initialize_phycomaddr(&mut model, domain, target, &invalid).is_err());
        assert!(initialize_phycomaddr(&mut model, domain, b"LLN0$ST$Mod$pos", source).is_err());
        assert!(
            matches!(model.read_local(&var(target)), AccessResult::Success(Data::Structure(fields))
            if fields == [Data::OctetString(&mac),Data::Unsigned(priority),Data::Unsigned(vid),Data::Unsigned(appid)])
        );
    }
}

#[test]
fn server_at_selection_builds_original_model_and_data_sets() {
    let original =
        include_str!("../../../../openiec61850-scl/tests/fixtures/server/caller_producers.icd");
    let build = |target: &str| {
        let source = original.replace(
            "</IED>",
            &format!(
                r#"<AccessPoint name="alias"><ServerAt apName="{target}"/></AccessPoint></IED>"#
            ),
        );
        fixed_model_from_document(
            source.as_bytes(),
            DocumentKind::Icd,
            CompatibilityPolicy::Exact(SclEdition::Edition2_0),
            SclServerSelection {
                ied_name: "I",
                access_point_name: "alias",
            },
            b"SCL",
            b"alias",
            b"1",
            SclBuildLimits::default(),
        )
    };
    let mut model = build("A").unwrap();
    assert!(
        model
            .data_sets_mut()
            .resolve(crate::report_control::AssociationId(1), "GRID/LLN0$values")
            .is_some()
    );
    assert!(
        matches!(build("alias"), Err(SclBuildError::Engineering(error)) if error.code == "SCL_REFERENCE")
    );
}

#[test]
fn edited_producers_reject_foreign_or_missing_graph_links() {
    let source =
        include_bytes!("../../../../openiec61850-scl/tests/fixtures/server/caller_producers.icd");
    let mut graph = EngineeringDocument::parse(
        source,
        DocumentKind::Icd,
        CompatibilityPolicy::Exact(SclEdition::Edition2_0),
        EngineeringLimits::default(),
    )
    .unwrap();
    let build = |graph: &EngineeringDocument| {
        fixed_model_from_engineering(
            graph,
            SclServerSelection {
                ied_name: "I",
                access_point_name: "A",
            },
            b"SCL",
            b"logs",
            b"1",
            SclBuildLimits::default(),
        )
    };
    assert!(build(&graph).is_ok());
    for (kind, name) in [
        (ControlBlockKind::Log, "LogControl"),
        (ControlBlockKind::Report, "ReportControl"),
    ] {
        let index = graph
            .controls
            .iter()
            .position(|control| control.kind == kind)
            .unwrap();
        let node = graph.controls[index].node;
        graph.controls[index].node = usize::MAX;
        assert!(
            matches!(build(&graph), Err(SclBuildError::Reference { detail, .. })
            if detail == format!("{name} node is missing"))
        );
        graph.controls[index].node = node;
        for (child, expected) in [
            (usize::MAX, "child is missing"),
            (0, "child belongs to another node"),
        ] {
            graph.nodes[node].children.push(child);
            assert!(
                matches!(build(&graph), Err(SclBuildError::Reference { detail, .. })
                if detail == format!("{name} {expected}"))
            );
            graph.nodes[node].children.pop();
        }
    }
}

#[test]
fn log_control_enablement_follows_bindings_and_edition_at_startup() {
    use openiec61850_mms::data::Data;
    let fixture = include_str!("../../../../openiec61850-scl/tests/fixtures/v1/ed2_1.cid");
    let (before, rest) = fixture.split_once("<ReportControl").unwrap();
    let (_, after) = rest.split_once("</ReportControl>").unwrap();
    let build = |root: &str, attrs: &str| {
        let xml = format!(r#"{before}<Log name="events"/><LogControl name="log" {attrs}/>{after}"#)
            .replace(r#"version="2007" revision="B" release="4""#, root);
        fixed_model_from_document(
            xml.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Through(SclEdition::Edition2_2),
            SclServerSelection {
                ied_name: "TestIED",
                access_point_name: "AP1",
            },
            b"test",
            b"journal",
            b"1",
            Default::default(),
        )
    };
    let enabled = VariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: b"TestIEDLD0",
            item_id: b"LLN0$LG$log$LogEna",
        },
        alternate_access: None,
    };
    for root in [
        "",
        r#"version="2007" revision="A""#,
        r#"version="2007" revision="B""#,
        r#"version="2007" revision="B" release="4""#,
        r#"version="2007" revision="C" release="5""#,
    ] {
        for (attrs, expected) in [
            (r#"logName="events" datSet="events""#, true),
            (r#"logName="events" datSet="events" logEna="0""#, false),
            (r#"logName="events""#, false),
            (r#"logName="" datSet="events""#, false),
        ] {
            assert_eq!(
                build(root, attrs).unwrap().read_local(&enabled),
                AccessResult::Success(Data::Boolean(expected))
            );
        }
        assert!(build(root, r#"logName="events" logEna="1""#).is_err());
        for attr in [
            r#"ldInst="LD0""#,
            r#"lnClass="LLN0""#,
            r#"prefix="""#,
            r#"lnInst="""#,
            r#"bufTime="0""#,
        ] {
            let result = build(root, &format!(r#"logName="events" datSet="events" {attr}"#));
            assert_eq!(result.is_ok(), !root.is_empty(), "{root} {attr}");
        }
    }
}

#[test]
fn report_trigger_and_overflow_defaults_reach_mms_by_edition_and_class() {
    use openiec61850_mms::data::Data;
    let fixture = include_str!("../../../../openiec61850-scl/tests/fixtures/v1/ed2_1.cid")
        .replace(r#" indexed="true""#, "")
        .replace(
            r#"<TrgOps dchg="true" gi="true"/><OptFields seqNum="true" reasonCode="true"/>"#,
            "<TrgOps/><OptFields/>",
        );
    let build = |source: &str| {
        fixed_model_from_document(
            source.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Through(SclEdition::Edition2_2),
            SclServerSelection {
                ied_name: "TestIED",
                access_point_name: "AP1",
            },
            b"test",
            b"reports",
            b"1",
            Default::default(),
        )
    };
    for (attributes, edition_one) in [
        ("", true),
        (r#"version="2007" revision="A""#, false),
        (r#"version="2007" revision="B""#, false),
        (r#"version="2007" revision="B" release="4""#, false),
        (r#"version="2007" revision="C" release="5""#, false),
    ] {
        let source = fixture.replace(r#"version="2007" revision="B" release="4""#, attributes);
        let missing = source.replace(r#"confRev="1""#, "");
        assert!(
            matches!(build(&missing), Err(SclBuildError::Reference { detail, .. }) if detail == "missing confRev")
        );
        for buffered in [false, true] {
            let xml = source.replace(
                r#"buffered="false""#,
                if buffered {
                    r#"buffered="true""#
                } else {
                    r#"buffered="false""#
                },
            );
            let model = build(&xml).unwrap();
            let fc = if buffered { "BR" } else { "RP" };
            for (field, bits) in [
                ("TrgOps", vec![if edition_one { 0 } else { 4 }]),
                (
                    "OptFlds",
                    vec![if buffered && !edition_one { 2 } else { 0 }, 0],
                ),
            ] {
                let name = format!("LLN0${fc}$report01${field}");
                let value = model.read_local(&VariableSpecification {
                    name: ObjectName::DomainSpecific {
                        domain_id: b"TestIEDLD0",
                        item_id: name.as_bytes(),
                    },
                    alternate_access: None,
                });
                assert!(
                    matches!(value, AccessResult::Success(Data::BitString(s)) if s.bytes == bits),
                    "{attributes} {name}"
                );
            }
        }
        if edition_one {
            for value in ["true", "false"] {
                let explicit = source.replace(
                    "<ReportControl ",
                    &format!(r#"<ReportControl indexed="{value}" "#),
                );
                assert!(
                    matches!(build(&explicit), Err(SclBuildError::Reference { detail, .. }) if detail == "invalid indexed")
                );
            }
            for (from, to) in [
                ("<TrgOps/>", r#"<TrgOps gi="false"/>"#),
                ("<OptFields/>", r#"<OptFields bufOvfl="false"/>"#),
            ] {
                assert!(build(&source.replace(from, to)).is_err());
            }
        }
    }
}

#[test]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn report_and_log_unsigned_attributes_reach_the_mms_model() {
    use openiec61850_mms::data::Data;
    let source = include_str!("../../../../openiec61850-scl/tests/fixtures/v1/ed2_1.cid")
        .replace(r#"confRev="1""#, r#"confRev="&#x9;+0009 " bufTime=" -000 " intgPd=" +0010 ""#)
        .replace(r#"max="1""#, r#"max=" 02 ""#)
        .replace("</LN0>", r#"<Log name="journal"/><LogControl name="log" datSet="events" logName="journal" intgPd=" +0025 "/></LN0>"#);
    let build = |source: &str| {
        fixed_model_from_document(
            source.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            SclServerSelection {
                ied_name: "TestIED",
                access_point_name: "AP1",
            },
            b"test",
            b"attributes",
            b"1",
            SclBuildLimits::default(),
        )
    };
    let flags = source
        .replace(
            r#"buffered="false" indexed="true""#,
            r#"buffered=" 1 " indexed="&#x9;false ""#,
        )
        .replace(r#"max=" 02 ""#, r#"max="1""#)
        .replace(r#"dchg="true" gi="true""#, r#"dchg=" true " gi=" 0 ""#)
        .replace(
            r#"seqNum="true" reasonCode="true""#,
            r#"seqNum=" 1 " reasonCode=" false ""#,
        )
        .replace(
            r#"intgPd=" +0025 "/>"#,
            r#"intgPd=" +0025 " logEna=" 1 "><TrgOps period=" true "/></LogControl>"#,
        );
    let flagged_model = build(&flags).unwrap();
    let read = |item| {
        flagged_model.read_local(&VariableSpecification {
            name: ObjectName::DomainSpecific {
                domain_id: b"TestIEDLD0",
                item_id: item,
            },
            alternate_access: None,
        })
    };
    assert_eq!(
        read(b"LLN0$LG$log$LogEna"),
        AccessResult::Success(Data::Boolean(true))
    );
    for (item, expected) in [
        (b"LLN0$LG$log$TrgOps".as_slice(), &[8][..]),
        (b"LLN0$BR$report$TrgOps", &[64]),
        (b"LLN0$BR$report$OptFlds", &[66, 0]),
    ] {
        assert!(
            matches!(read(item), AccessResult::Success(Data::BitString(bits)) if bits.bytes == expected),
            "{item:?}"
        );
    }
    for (from, to) in [
        ("&#x9;false ", " FALSE "),
        (" true ", "t rue"),
        (" 1 ", "&#xA0;1"),
    ] {
        assert!(build(&flags.replace(from, to)).is_err());
    }
    let model = build(&source).unwrap();
    for (item, expected) in [
        (b"LLN0$RP$report01$ConfRev".as_slice(), 9),
        (b"LLN0$RP$report02$BufTm", 0),
        (b"LLN0$RP$report02$IntgPd", 10),
        (b"LLN0$LG$log$IntgPd", 25),
    ] {
        let field = VariableSpecification {
            name: ObjectName::DomainSpecific {
                domain_id: b"TestIEDLD0",
                item_id: item,
            },
            alternate_access: None,
        };
        assert_eq!(
            model.read_local(&field),
            AccessResult::Success(Data::Unsigned(expected))
        );
    }
    for (from, to, detail) in [
        ("&#x9;+0009 ", "4294967296", "invalid confRev"),
        (" -000 ", "-1", "invalid bufTime"),
        (" +0010 ", "1 0", "invalid intgPd"),
        (" 02 ", "-0", "report instance count limit"),
        (
            "</ReportControl>",
            "<RptEnabled/></ReportControl>",
            "duplicate RptEnabled declaration",
        ),
        (
            "</ReportControl>",
            "<TrgOps qchg='true'/></ReportControl>",
            "duplicate TrgOps declaration",
        ),
        (
            "</ReportControl>",
            "<OptFields timeStamp='true'/></ReportControl>",
            "duplicate OptFields declaration",
        ),
        (
            r#"intgPd=" +0025 "/>"#,
            r#"intgPd=" +0025 "><TrgOps/><TrgOps/></LogControl>"#,
            "duplicate log TrgOps declaration",
        ),
        (" +0025 ", "&#xA0;25", "invalid log intgPd"),
    ] {
        assert!(
            matches!(build(&source.replace(from, to)), Err(SclBuildError::Reference { detail: actual, .. }) if actual == detail),
            "{detail}"
        );
    }
}

#[test]
fn setting_control_is_unique_per_logical_device() {
    let fixture =
        include_str!("../../../../openiec61850-scl/tests/fixtures/server/caller_settings.icd");
    let policy = CompatibilityPolicy::Exact(SclEdition::Edition2_0);
    let parse = |source: &str| {
        EngineeringDocument::parse(
            source.as_bytes(),
            DocumentKind::Icd,
            policy,
            EngineeringLimits::default(),
        )
    };
    let duplicate = fixture.replace(
        "</LDevice>",
        r#"<LN lnClass="GGIO" inst="1" lnType="G"><SettingControl numOfSGs="2"/></LN></LDevice>"#,
    );
    let error = parse(&duplicate).expect_err("duplicate setting control");
    assert_eq!(error.code, "SCL_DUPLICATE");
    assert!(duplicate[error.span.start..error.span.end].starts_with("<SettingControl"));

    let mut graph = parse(fixture).unwrap();
    let mut copied = graph.controls[0].clone();
    copied.owner.logical_node = "GGIO1".into();
    graph.controls.push(copied);
    let result = fixed_model_from_engineering(
        &graph,
        SclServerSelection {
            ied_name: "I",
            access_point_name: "A",
        },
        b"SCL",
        b"settings",
        b"1",
        SclBuildLimits::default(),
    );
    assert!(
        matches!(result, Err(SclBuildError::Reference { detail, .. })
        if detail == "duplicate SettingControl for logical device D")
    );
    graph.controls.pop();
    for (index, expected) in [
        (usize::MAX, "SettingControl node is missing"),
        (
            0,
            "SettingControl node or owner does not match its declaration",
        ),
    ] {
        graph.controls[0].node = index;
        let result = fixed_model_from_engineering(
            &graph,
            SclServerSelection {
                ied_name: "I",
                access_point_name: "A",
            },
            b"SCL",
            b"settings",
            b"1",
            SclBuildLimits::default(),
        );
        assert!(
            matches!(result, Err(SclBuildError::Reference { detail, .. }) if detail == expected)
        );
    }
}

#[test]
fn setting_control_materializes_mixed_committed_and_editable_declarations() {
    use openiec61850_mms::data::{Data, decode_data};

    let fixture =
        include_str!("../../../../openiec61850-scl/tests/fixtures/server/caller_settings.icd");
    let source = fixture.replace("</DOType>", r#"<SDO name="nested" type="Nested" count="2"/><DA name="editOnly" bType="INT32" fc="SE"><Val sGroup="1">41</Val><Val sGroup="2">42</Val></DA></DOType>"#)
        .replace("</DataTypeTemplates>", r#"<DOType id="Nested" cdc="ING"><DA name="level" bType="INT32" fc="SG"><Val sGroup="1">51</Val><Val sGroup="2">52</Val></DA><DA name="status" bType="BOOLEAN" fc="ST"><Val>true</Val></DA></DOType></DataTypeTemplates>"#)
        .replace("</Server>", r#"<LDevice inst="D2" ldName="OTHER"><LN0 lnClass="LLN0" inst="" lnType="L"/></LDevice></Server>"#);
    let model = fixed_model_from_document(
        source.as_bytes(),
        DocumentKind::Icd,
        CompatibilityPolicy::Exact(SclEdition::Edition2_0),
        SclServerSelection {
            ied_name: "I",
            access_point_name: "A",
        },
        b"SCL",
        b"settings",
        b"1",
        SclBuildLimits::default(),
    )
    .unwrap();
    for (item, active) in [
        (b"LLN0$SG$Setting$setVal".as_slice(), 22),
        (b"LLN0$SG$Setting$editOnly", 42),
    ] {
        let (value, _) = model
            .declarations()
            .find(|(v, _)| v.domain == b"GRID" && v.item == item)
            .unwrap();
        assert_eq!(value.encoded_value, [0x85, 1, active]);
    }
    assert!(
        model
            .declarations()
            .any(|(v, _)| v.domain == b"GRID" && v.item == b"LLN0$SE$Setting$setVal")
    );
    for (item, element) in [
        (b"LLN0$SG$Setting$nested".as_slice(), Data::Integer(52)),
        (b"LLN0$ST$Setting$nested".as_slice(), Data::Boolean(true)),
    ] {
        let (variable, _) = model
            .declarations()
            .find(|(variable, _)| variable.domain == b"GRID" && variable.item == item)
            .unwrap();
        assert_eq!(
            decode_data(&variable.encoded_value).unwrap(),
            Data::Array(vec![Data::Structure(vec![element]); 2])
        );
    }
    let (other, _) = model
        .declarations()
        .find(|(v, _)| v.domain == b"OTHER" && v.item == b"LLN0$SG$Setting$setVal")
        .unwrap();
    // OTHER has no SettingControl, so group-specific defaults do not apply.
    assert_eq!(other.encoded_value, [0x85, 1, 0]);
}

#[test]
#[allow(
    clippy::cast_possible_truncation,
    reason = "Bounded field or fixture width"
)]
fn initial_group_lookup_matches_mms_startup_for_each_array_element() {
    use openiec61850_mms::data::{Data, decode_data};
    use openiec61850_scl::instance_model::{PathComponent, generate};
    let fixture = include_str!("../../../../openiec61850-scl/tests/fixtures/server/caller_settings.icd")
        .replace(r#"bType="INT32" fc="SG">"#, r#"bType="INT32" fc="SG" count="2"><Val>7</Val>"#)
        .replace("</LN0>", r#"<DOI name="Setting"><DAI name="setVal" ix="0"><Val>0</Val><Val sGroup="2">42</Val></DAI></DOI></LN0>"#);
    let policy = CompatibilityPolicy::Exact(SclEdition::Edition2_0);
    for (group, expected) in [(1, [0, 11]), (2, [42, 22]), (3, [0, 7])] {
        let source = fixture.replace(
            r#"numOfSGs="2" actSG="2""#,
            &format!(r#"numOfSGs="3" actSG="{group}""#),
        );
        let instances = generate(
            source.as_bytes(),
            DocumentKind::Icd,
            policy,
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        let selected = core::num::NonZeroU32::new(group).unwrap();
        for (index, n) in expected.iter().enumerate() {
            let path = [PathComponent {
                name: "setVal".into(),
                index: Some(index as u32),
            }];
            let lexical = instances
                .initial_setting_value(0, "Setting", &path, selected)
                .unwrap()
                .unwrap();
            assert_eq!(lexical.parse::<i64>().unwrap(), *n);
            if group == 3 {
                assert_eq!(
                    instances
                        .effective_initial_value(0, "Setting", &path, Some(group))
                        .unwrap(),
                    None
                );
            }
        }
        let path = [PathComponent {
            name: "setVal".into(),
            index: None,
        }];
        assert!(
            instances
                .initial_setting_value(0, "Setting", &path, selected)
                .is_err()
        );
        let model = fixed_model_from_document(
            source.as_bytes(),
            DocumentKind::Icd,
            policy,
            SclServerSelection {
                ied_name: "I",
                access_point_name: "A",
            },
            b"SCL",
            b"settings",
            b"1",
            Default::default(),
        )
        .unwrap();
        let (row, _) = model
            .declarations()
            .find(|(v, _)| v.domain == b"GRID" && v.item == b"LLN0$SG$Setting$setVal")
            .unwrap();
        assert_eq!(
            decode_data(&row.encoded_value).unwrap(),
            Data::Array(expected.into_iter().map(Data::Integer).collect())
        );
    }
    let unindexed = fixture.replace(r#" ix="0""#, "");
    assert!(
        generate(
            unindexed.as_bytes(),
            DocumentKind::Icd,
            policy,
            Default::default(),
            Default::default(),
            Default::default()
        )
        .is_err()
    );
}

#[test]
#[allow(
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    reason = "Bounded field or fixture width. Keep the ordered steps together"
)]
fn grouped_enum_ordinals_match_mms_startup() {
    use openiec61850_mms::data::Data;
    use openiec61850_mms::variable_access::{
        AccessResult, ObjectName, ReadRequest, VariableAccess, decode_read_response,
        encode_read_request,
        type_description::{self as schema, TypeDescription, TypeLimits},
    };
    use openiec61850_mms::{caller_ied::settings::CallerSettingValueClass, ied::DataSelection};
    use openiec61850_scl::instance_model::{PathComponent, generate};

    let fixture = include_str!("../../../../openiec61850-scl/tests/fixtures/server/caller_settings.icd")
        .replace("</DOType>", r#"<DA name="mode" bType="Enum" type="Mode" fc="SE" count="3"><Val sGroup="2">remote</Val></DA></DOType>"#)
        .replace("</DataTypeTemplates>", r#"<EnumType id="Mode"><EnumVal ord="-3">idle</EnumVal><EnumVal ord="8">local</EnumVal><EnumVal ord="-40000"/><EnumVal ord="21">remote</EnumVal></EnumType></DataTypeTemplates>"#)
        .replace("</LN0>", r#"<DOI name="Setting"><DAI name="mode" ix="0"><Val>local</Val><Val sGroup="2"/></DAI><DAI name="mode" ix="1"><Val>local</Val></DAI></DOI></LN0>"#);
    let policy = CompatibilityPolicy::Exact(SclEdition::Edition2_0);
    for (group, expected) in [(1, [8, 8, -3]), (2, [-40000, 8, 21])] {
        let source = fixture.replace(r#"actSG="2""#, &format!(r#"actSG="{group}""#));
        let instances = generate(
            source.as_bytes(),
            DocumentKind::Icd,
            policy,
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        let mut model = fixed_model_from_document(
            source.as_bytes(),
            DocumentKind::Icd,
            policy,
            SclServerSelection {
                ied_name: "I",
                access_point_name: "A",
            },
            b"SCL",
            b"settings",
            b"1",
            Default::default(),
        )
        .unwrap();
        let name = ObjectName::DomainSpecific {
            domain_id: b"GRID",
            item_id: b"LLN0$SG$Setting$mode",
        };
        let mut request = Vec::new();
        let limits = TypeLimits::default();
        schema::encode_request(1, name, limits, &mut request).unwrap();
        let reply = model.dispatch(&request).unwrap();
        let description = schema::decode_response(&reply, limits)
            .unwrap()
            .1
            .description;
        assert_eq!(
            description,
            TypeDescription::Array {
                count: 3,
                element: alloc::boxed::Box::new(TypeDescription::Integer(32)),
            }
        );
        let mut projected = Vec::new();
        for (index, ordinal) in expected.into_iter().enumerate() {
            let path = [PathComponent {
                name: "mode".into(),
                index: Some(index as u32),
            }];
            let entry = instances
                .initial_setting_enum(
                    0,
                    "Setting",
                    &path,
                    core::num::NonZeroU32::new(group).unwrap(),
                )
                .unwrap();
            assert_eq!(entry.ordinal, ordinal);
            let active = DataSelection::from_scl_setting(
                &instances,
                0,
                "Setting",
                &path,
                CallerSettingValueClass::Committed,
            )
            .unwrap();
            let edit = DataSelection::from_scl_setting(
                &instances,
                0,
                "Setting",
                &path,
                CallerSettingValueClass::Editing,
            )
            .unwrap();
            assert_eq!(
                edit,
                DataSelection::from_scl(&instances, 0, "Setting", &path).unwrap()
            );
            assert_eq!(edit.reference().item(), "LLN0$SE$Setting$mode");
            request.clear();
            encode_read_request(
                3,
                &ReadRequest {
                    specification_with_result: false,
                    variables: VariableAccess::ListOfVariableSpecifications(vec![
                        active.specification(),
                    ]),
                },
                &mut request,
            )
            .unwrap();
            let reply = model.dispatch(&request).unwrap();
            assert_eq!(
                decode_read_response(&reply).unwrap().1.results,
                [AccessResult::Success(Data::Integer(i64::from(ordinal)))]
            );
            projected.push(Data::Integer(i64::from(entry.ordinal)));
        }
        request.clear();
        encode_read_request(
            2,
            &ReadRequest {
                specification_with_result: false,
                variables: VariableAccess::ListOfVariables(vec![name]),
            },
            &mut request,
        )
        .unwrap();
        let reply = model.dispatch(&request).unwrap();
        assert_eq!(
            decode_read_response(&reply).unwrap().1.results,
            [AccessResult::Success(Data::Array(projected))]
        );
        model
            .remove_setting_groups(&[ObjectName::DomainSpecific {
                domain_id: b"GRID",
                item_id: b"LLN0$SP$SGCB",
            }])
            .unwrap();
        model
            .set_substitution(name, Some(&Data::Array(vec![Data::Integer(8); 3])))
            .unwrap();
        assert!(
            model
                .set_substitution(
                    name,
                    Some(&Data::Array(vec![
                        Data::Integer(21),
                        Data::Integer(9),
                        Data::Integer(-3),
                    ]))
                )
                .is_err()
        );
        let reply = model.dispatch(&request).unwrap();
        assert_eq!(
            decode_read_response(&reply).unwrap().1.results,
            [AccessResult::Success(Data::Array(vec![
                Data::Integer(8);
                3
            ]))]
        );
    }
}

#[test]
fn nested_setting_array_does_not_consume_the_status_projection_budget() {
    use openiec61850_mms::data::{Data, decode_data};
    let fixture =
        include_str!("../../../../openiec61850-scl/tests/fixtures/server/caller_settings.icd");
    let source = fixture.replace("</DOType>", r#"<SDO name="channels" type="Channel" count="1"/></DOType>"#)
        .replace("</DataTypeTemplates>", r#"<DOType id="Channel" cdc="ING">
            <DA name="history" bType="BOOLEAN" fc="ST" count="4091"/>
            <SDO name="stages" type="Stage" count="4"/></DOType>
            <DOType id="Stage" cdc="ING"><DA name="level" bType="INT32" fc="SG"><Val sGroup="1">1</Val><Val sGroup="2">2</Val></DA></DOType></DataTypeTemplates>"#)
        .replace("</LN0>", r#"<DOI name="Setting"><SDI name="channels" ix="0"><SDI name="stages" ix="2"><DAI name="level"><Val sGroup="2">9</Val></DAI></SDI></SDI></DOI></LN0>"#);
    let build = |source: &str| {
        fixed_model_from_document(
            source.as_bytes(),
            DocumentKind::Icd,
            CompatibilityPolicy::Exact(SclEdition::Edition2_0),
            SclServerSelection {
                ied_name: "I",
                access_point_name: "A",
            },
            b"SCL",
            b"settings",
            b"1",
            SclBuildLimits::default(),
        )
    };
    let model = build(&source).unwrap();
    let read = |item: &[u8]| {
        let (v, _) = model
            .declarations()
            .find(|(v, _)| v.domain == b"GRID" && v.item == item)
            .unwrap();
        decode_data(&v.encoded_value).unwrap()
    };
    let stages = [2, 2, 9, 2]
        .into_iter()
        .map(|n| Data::Structure(vec![Data::Integer(n)]))
        .collect();
    assert_eq!(
        read(b"LLN0$SG$Setting$channels"),
        Data::Array(vec![Data::Structure(vec![Data::Array(stages)])])
    );
    assert_eq!(
        read(b"LLN0$ST$Setting$channels"),
        Data::Array(vec![Data::Structure(vec![Data::Array(vec![
            Data::Boolean(
                false
            );
            4091
        ])])])
    );
    assert!(build(&source.replace("count=\"4091\"", "count=\"4096\"")).is_err());
}

#[test]
fn only_reachable_setting_templates_are_checked_against_device_count() {
    let fixture =
        include_str!("../../../../openiec61850-scl/tests/fixtures/server/caller_settings.icd");
    let build = |source: &str| {
        fixed_model_from_document(
            source.as_bytes(),
            DocumentKind::Icd,
            CompatibilityPolicy::Exact(SclEdition::Edition2_0),
            SclServerSelection {
                ied_name: "I",
                access_point_name: "A",
            },
            b"SCL",
            b"settings",
            b"1",
            SclBuildLimits::default(),
        )
    };
    let unused = fixture.replace("</DataTypeTemplates>", r#"<DOType id="Unused" cdc="ING"><DA name="value" bType="INT32" fc="SG"><Val sGroup="3">33</Val></DA></DOType></DataTypeTemplates>"#);
    assert!(build(&unused).is_ok());
    let invalid = fixture.replace("sGroup=\"2\"", "sGroup=\"3\"");
    assert!(
        matches!(build(&invalid), Err(SclBuildError::Reference { detail, .. })
        if detail == "setting group 3 outside 1..=2 at template S.setVal")
    );
    let nested = fixture.replace(r#"<DA name="setVal" bType="INT32" fc="SG"><Val sGroup="1">11</Val><Val sGroup="2">22</Val></DA>"#,
        r#"<DA name="setVal" bType="Struct" type="SettingStruct" fc="SG"/>"#)
        .replace("</DataTypeTemplates>", r#"<DAType id="SettingStruct"><BDA name="level" bType="INT32"><Val sGroup="3">33</Val></BDA></DAType></DataTypeTemplates>"#);
    assert!(
        matches!(build(&nested), Err(SclBuildError::Reference { detail, .. })
        if detail == "setting group 3 outside 1..=2 at template SettingStruct.level")
    );
}

#[test]
fn instance_setting_values_must_fit_their_device_group_count() {
    let fixture =
        include_str!("../../../../openiec61850-scl/tests/fixtures/server/caller_settings.icd");
    for group in [0, 2, 3] {
        let source = fixture.replace("</LN0>", &format!(
            "<DOI name=\"Setting\"><DAI name=\"setVal\"><Val sGroup=\"{group}\">44</Val></DAI></DOI></LN0>"
        ));
        let result = fixed_model_from_document(
            source.as_bytes(),
            DocumentKind::Icd,
            CompatibilityPolicy::Exact(SclEdition::Edition2_0),
            SclServerSelection {
                ied_name: "I",
                access_point_name: "A",
            },
            b"SCL",
            b"settings",
            b"1",
            SclBuildLimits::default(),
        );
        if group == 2 {
            assert!(result.is_ok());
        } else {
            assert!(
                matches!(result, Err(SclBuildError::Reference { detail, .. })
                if detail == format!("setting group {group} outside 1..=2 at LLN0/Setting.setVal"))
            );
        }
    }
}

fn graph() -> EngineeringDocument {
    EngineeringDocument::parse(
        include_bytes!("../../../../openiec61850-scl/tests/fixtures/v1/ed2_1.cid"),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap()
}
fn build(graph: &EngineeringDocument) -> Result<FixedMmsModel, SclBuildError> {
    fixed_model_from_engineering(
        graph,
        SclServerSelection {
            ied_name: "TestIED",
            access_point_name: "AP1",
        },
        b"test",
        b"graph",
        b"1",
        SclBuildLimits::default(),
    )
}
#[test]
fn same_graph_configuration_is_used_without_rebuilding_its_inventory() {
    let mut graph = graph();
    graph.data_sets[0].name = "renamed".into();
    graph.controls[0].data_set = Some("renamed".into());
    let mut model = build(&graph).unwrap();
    assert!(
        model
            .data_sets_mut()
            .resolve(
                crate::report_control::AssociationId(1),
                "TestIEDLD0/LLN0$renamed"
            )
            .is_some()
    );
    assert!(
        model
            .data_sets_mut()
            .resolve(
                crate::report_control::AssociationId(1),
                "TestIEDLD0/LLN0$events"
            )
            .is_none()
    );
    // Instance values continue to come from the graph's exact retained original source.
    let value = VariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: b"TestIEDLD0",
            item_id: b"LLN0$ST$Mod$stVal",
        },
        alternate_access: None,
    };
    assert!(matches!(
        model.read_local(&value),
        AccessResult::Success(openiec61850_mms::data::Data::Boolean(false))
    ));
}
#[test]
fn failed_graph_reference_is_atomic_and_does_not_change_the_graph_or_prior_model() {
    let mut graph = graph();
    let mut accepted = build(&graph).unwrap();
    let original = graph.original().to_vec();
    graph.data_sets[0].members[0].data_object = "missing".into();
    assert!(matches!(
        build(&graph),
        Err(SclBuildError::Reference { .. })
    ));
    assert_eq!(graph.original(), original);
    assert!(
        accepted
            .data_sets_mut()
            .resolve(
                crate::report_control::AssociationId(1),
                "TestIEDLD0/LLN0$events"
            )
            .is_some()
    );
    graph.data_sets[0].members[0].data_object = "Mod".into();
    assert!(build(&graph).is_ok());
}
#[test]
fn prepared_models_keep_captured_source_limits_and_independent_process_state() {
    let mut graph = graph();
    let prepared = PreparedSclModel::prepare(&graph, SclBuildLimits::default()).unwrap();
    let selected = SclServerSelection {
        ied_name: "TestIED",
        access_point_name: "AP1",
    };
    let mut first = prepared.build(&graph, selected, b"v", b"m", b"1").unwrap();
    let second = prepared.build(&graph, selected, b"v", b"m", b"1").unwrap();
    let value = VariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: b"TestIEDLD0",
            item_id: b"LLN0$ST$Mod$stVal",
        },
        alternate_access: None,
    };
    assert_eq!(
        first
            .update_local(&value, &openiec61850_mms::data::Data::Boolean(true))
            .unwrap(),
        openiec61850_mms::variable_access::WriteResult::Success
    );
    assert!(matches!(
        second.read_local(&value),
        AccessResult::Success(openiec61850_mms::data::Data::Boolean(false))
    ));
    graph.data_sets[0].name = "renamed".into();
    graph.controls[0].data_set = Some("renamed".into());
    let mut renamed = prepared.build(&graph, selected, b"v", b"m", b"1").unwrap();
    assert!(
        renamed
            .data_sets_mut()
            .resolve(
                crate::report_control::AssociationId(1),
                "TestIEDLD0/LLN0$renamed"
            )
            .is_some()
    );
    let bad = SclServerSelection {
        ied_name: "missing",
        ..selected
    };
    assert!(prepared.build(&graph, bad, b"v", b"m", b"1").is_err());
    assert!(prepared.build(&graph, selected, b"v", b"m", b"1").is_ok());
    let limits = SclBuildLimits {
        instances: InstanceLimits {
            max_nodes: 0,
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(PreparedSclModel::prepare(&graph, limits).is_err());
    let prepared = PreparedSclModel::prepare(
        &graph,
        SclBuildLimits {
            model: FixedModelLimits {
                max_variables: 0,
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .unwrap();
    assert!(prepared.build(&graph, selected, b"v", b"m", b"1").is_err());
}
#[test]
fn prepared_model_refuses_changed_original_bytes_and_exchange_policy() {
    let graph = graph();
    let prepared = PreparedSclModel::prepare(&graph, SclBuildLimits::default()).unwrap();
    let selected = SclServerSelection {
        ied_name: "TestIED",
        access_point_name: "AP1",
    };
    let original = graph.original();
    let changed = [b"<!-- different source -->".as_slice(), original].concat();
    let other = EngineeringDocument::parse(
        &changed,
        graph.kind,
        graph.compatibility_policy(),
        EngineeringLimits::default(),
    )
    .unwrap();
    assert!(matches!(
        prepared.build(&other, selected, b"v", b"m", b"1"),
        Err(SclBuildError::Reference { .. })
    ));
    let other = EngineeringDocument::parse(
        original,
        DocumentKind::Scd,
        graph.compatibility_policy(),
        EngineeringLimits::default(),
    )
    .unwrap();
    assert!(prepared.build(&other, selected, b"v", b"m", b"1").is_err());
    let other = EngineeringDocument::parse(
        original,
        graph.kind,
        CompatibilityPolicy::Through(SclEdition::Edition2_2),
        EngineeringLimits::default(),
    )
    .unwrap();
    assert!(prepared.build(&other, selected, b"v", b"m", b"1").is_err());
}

fn revision_a_model(source: &[u8]) -> crate::fixed_model::FixedMmsModel {
    let instances = instance_model::generate(
        source,
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_0),
        RuntimeLimits::default(),
        TypeModelLimits::default(),
        InstanceLimits::default(),
    )
    .unwrap();
    fixed_model_from_instances(
        &instances,
        SclServerSelection {
            ied_name: "TestIED",
            access_point_name: "AP1",
        },
        b"test",
        b"fixture",
        b"1",
        FixedModelLimits::default(),
    )
    .unwrap()
}

#[test]
fn revision_a_coded_enum_labels_materialize_as_two_bit_mms_values() {
    use openiec61850_mms::data::Data;
    let model = revision_a_model(include_bytes!(
        "../../../tests/fixtures/coded_enums_2007a.cid"
    ));
    for (item, byte) in [
        ("LLN0$ST$Probe$intermediate", 0x00),
        ("LLN0$ST$Probe$off", 0x40),
        ("LLN0$ST$Probe$on", 0x80),
        ("LLN0$ST$Probe$bad", 0xc0),
        ("LLN0$CO$Probe$stop", 0x00),
        ("LLN0$CO$Probe$lower", 0x40),
        ("LLN0$CO$Probe$higher", 0x80),
    ] {
        let var = VariableSpecification {
            name: ObjectName::DomainSpecific {
                domain_id: b"TestIEDLD0",
                item_id: item.as_bytes(),
            },
            alternate_access: None,
        };
        assert!(
            matches!(model.read_local(&var), AccessResult::Success(Data::BitString(bits))
            if bits.unused_bits == 6 && bits.bytes == [byte]),
            "{item}"
        );
    }
}

#[test]
fn revision_a_timestamp_initializers_preserve_instants_and_fraction_width() {
    use openiec61850_mms::data::Data;

    let model = revision_a_model(include_bytes!(
        "../../../tests/fixtures/timestamps_2007a.cid"
    ));
    let half_second = [0, 1, 0x4a, 0x78, 0x80, 0, 0, 0];
    for (item, expected) in [
        ("LLN0$ST$Probe$utc", half_second),
        ("LLN0$ST$Probe$offset", half_second),
        ("LLN0$ST$Probe$short", half_second),
        ("LLN0$ST$Probe$fine", [0, 1, 0x4a, 0x78, 0, 8, 0x31, 0]),
    ] {
        let variable = VariableSpecification {
            name: ObjectName::DomainSpecific {
                domain_id: b"TestIEDLD0",
                item_id: item.as_bytes(),
            },
            alternate_access: None,
        };
        assert!(
            matches!(model.read_local(&variable), AccessResult::Success(Data::UtcTime(value))
            if value == expected),
            "{item}"
        );
    }
}

#[test]
fn revision_a_report_entry_fields_resolve_independently() {
    use openiec61850_mms::data::Data;
    let source = include_str!("../../../tests/fixtures/report_entry_2007a.cid");
    let overrides = source.replace(
        r#"lnType="ln0"/>"#,
        r#"lnType="ln0"><DOI name="Probe">
        <DAI name="entryID"><Val>//79/Pv6+fg=</Val></DAI></DOI></LN0>"#,
    );
    for (xml, identifier) in [
        (source, [0, 255, 1, 2, 3, 4, 5, 6]),
        (overrides.as_str(), [255, 254, 253, 252, 251, 250, 249, 248]),
    ] {
        let model = revision_a_model(xml.as_bytes());
        let variable = |item| VariableSpecification {
            name: ObjectName::DomainSpecific {
                domain_id: b"TestIEDLD0",
                item_id: item,
            },
            alternate_access: None,
        };
        assert!(
            matches!(model.read_local(&variable(b"LLN0$SR$Probe$entryID")),
            AccessResult::Success(Data::OctetString(bytes)) if bytes == identifier)
        );
        assert!(
            matches!(model.read_local(&variable(b"LLN0$SR$Probe$timeOfEntry")),
            AccessResult::Success(Data::BinaryTime(bytes)) if bytes == [0, 0, 0, 1, 0, 1])
        );
    }
}

#[test]
fn revision_a_fixed_bit_fields_preserve_width_and_bit_order() {
    use openiec61850_mms::data::Data;
    let model = revision_a_model(include_bytes!(
        "../../../tests/fixtures/bit_fields_2007a.cid"
    ));
    for (item, unused, expected) in [
        ("LLN0$ST$Probe$quality", 3, &[0x80, 0x88][..]),
        ("LLN0$CO$Probe$check", 6, &[0x40]),
        ("LLN0$SR$Probe$trigger", 2, &[0x44]),
        ("LLN0$SR$Probe$options", 6, &[0x80, 0x40]),
        ("LLN0$SR$Probe$svOptions", 3, &[0x48]),
    ] {
        let variable = VariableSpecification {
            name: ObjectName::DomainSpecific {
                domain_id: b"TestIEDLD0",
                item_id: item.as_bytes(),
            },
            alternate_access: None,
        };
        assert!(
            matches!(model.read_local(&variable), AccessResult::Success(Data::BitString(bits))
            if bits.unused_bits == unused && bits.bytes == expected),
            "{item}"
        );
    }
}

#[cfg(not(feature = "std"))]
use alloc::vec;
