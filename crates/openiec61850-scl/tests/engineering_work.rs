//! Original cooperative checkpoints, shared budget and strict graph diagnostics.
use openiec61850_scl::{
    SourceSpan,
    engineering::{EngineeringDocument, EngineeringLimits, EngineeringWork},
    model::DocumentKind,
    validation::ValidationLimits,
    version::{CompatibilityPolicy, SclEdition},
};
const SOURCE: &[u8] = include_bytes!("fixtures/v1/engineering_work.scd");

#[cfg(feature = "nsd")]
#[test]
#[ignore = "requires the pinned upstream server_example_setting_groups CID"]
fn setting_group_conditions_use_the_selected_catalog_and_owner() {
    use openiec61850_scl::engineering::SettingGroupCapability::*;
    use openiec61850_scl::nsd::NsdPresenceRequirement::*;
    let examples =
        std::path::PathBuf::from(std::env::var_os("OPENIEC61850_UPSTREAM_EXAMPLES").unwrap());
    let xml = std::fs::read_to_string(examples.join("server_example_setting_groups/sg_demo.cid"))
        .unwrap();
    let graph = EngineeringDocument::parse(
        xml.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition1),
        Default::default(),
    )
    .unwrap();
    let ctx = graph
        .setting_group_context_at(
            "DEMO",
            "AP1",
            "PROT",
            &mut EngineeringWork::new(100_000, &mut || false),
        )
        .unwrap()
        .unwrap();
    assert_eq!((ctx.control.count, ctx.control.active), (5, 1));
    assert!(ctx.access_point_services.is_none());
    let declarations = ctx.ied_services.unwrap();
    let identify = |id: &str| match id {
        "test.edit" => Some(Edit),
        "test.conf" => Some(Configure),
        "test.edit.resv" => Some(EditReservation),
        "test.conf.resv" => Some(ConfigureReservation),
        _ => None,
    };
    for (rule, id, expected) in [
        ("MFcond", "test.edit", Some(Required)),
        ("OFcond", "test.edit", Some(Optional)),
        ("MOcond", "test.conf", Some(Optional)),
        ("MFcond", "test.conf", Some(Forbidden)),
        ("MFcond", "test.edit.resv", Some(Forbidden)),
        ("OFcond", "test.conf.resv", Some(Forbidden)),
        ("MFcond", "unknown", None),
        ("MOsbo", "test.edit", None),
    ] {
        assert_eq!(
            declarations.presence_requirement(rule, Some(id), identify),
            expected
        );
    }

    let xml = include_str!("fixtures/v1/ed2_1.cid")
        .replace("</LN0>", r#"<SettingControl numOfSGs="2"/></LN0>"#)
        .replace(
            "</AccessPoint></IED>",
            r#"<Services><SettingGroups><SGEdit resvTms="false"/>
            <ConfSG resvTms="true"/></SettingGroups></Services></AccessPoint>
            <AccessPoint name="Alias"><ServerAt apName="AP1"/><Services><SettingGroups>
            <SGEdit resvTms="true"/></SettingGroups></Services></AccessPoint></IED>"#,
        );
    let graph = EngineeringDocument::parse(
        xml.as_bytes(),
        DocumentKind::Cid,
        policy(),
        Default::default(),
    )
    .unwrap();
    let ctx = graph
        .setting_group_context_at(
            "TestIED",
            "Alias",
            "LD0",
            &mut EngineeringWork::new(10_000, &mut || false),
        )
        .unwrap()
        .unwrap();
    assert!(ctx.ied_services.is_none());
    let owner = ctx.access_point_services.unwrap();
    for (id, expected) in [
        ("test.edit", Required),
        ("test.conf", Required),
        ("test.edit.resv", Forbidden),
        ("test.conf.resv", Required),
    ] {
        assert_eq!(
            owner.presence_requirement("MFcond", Some(id), identify),
            Some(expected)
        );
    }
}

fn policy() -> CompatibilityPolicy {
    CompatibilityPolicy::Exact(SclEdition::Edition2_1)
}

#[test]
fn configured_capacity_checks_the_model_in_the_selected_scope() {
    let run = |declarations: &str, ap: Option<&str>, quota| {
        let xml = core::str::from_utf8(SOURCE).unwrap()
            .replace("<DynAssociation/><ConfReportControl max=\"4\"/>", declarations)
            .replace("buffered=\"false\"", "buffered=\"true\"")
            .replace("<RptEnabled max=\"1\"/>", "<RptEnabled max=\"2\"/>")
            .replace("</DataSet>", r#"<FCDA ldInst="LD0" lnClass="LLN0" doName="Mod" fc="ST"/></DataSet>"#)
            .replace("</LN0>", "<LogControl name=\"log1\"/><LogControl name=\"log2\"/></LN0>")
            .replace("</IED>", &format!("<AccessPoint name=\"alias\"><ServerAt apName=\"AP1\"/><Services>{declarations}</Services></AccessPoint><AccessPoint name=\"empty\"><Services>{declarations}</Services></AccessPoint></IED>"));
        let graph = EngineeringDocument::parse(
            xml.as_bytes(),
            DocumentKind::Scd,
            policy(),
            Default::default(),
        )
        .unwrap();
        graph
            .services_at("TestIED", ap)
            .unwrap()
            .validate_configured_capacity(&graph, &mut EngineeringWork::new(quota, &mut || false))
    };
    for (decl, field) in [
        (r#"<ConfDataSet max="0"/>"#, "ConfDataSet.max"),
        (
            r#"<ConfDataSet max="1" maxAttributes="1"/>"#,
            "ConfDataSet.maxAttributes",
        ),
        (r#"<ConfReportControl max="1"/>"#, "ConfReportControl.max"),
        (
            r#"<ConfReportControl max="2" maxBuf="1"/>"#,
            "ConfReportControl.maxBuf",
        ),
        (
            r#"<ConfReportControl max="2" bufMode="unbuffered"/>"#,
            "ConfReportControl.bufMode",
        ),
        (r#"<ConfLogControl max="1"/>"#, "ConfLogControl.max"),
        (r#"<GOOSE max="0"/>"#, "GOOSE.max"),
        (r#"<SMVsc max="0"/>"#, "SMVsc.max"),
    ] {
        for scope in [None, Some("alias")] {
            let err = run(decl, scope, usize::MAX).unwrap_err();
            assert_eq!(
                (err.code, err.detail.as_str()),
                ("SCL_SERVICE_CAPACITY", field)
            );
        }
        run(decl, Some("empty"), usize::MAX).unwrap();
    }
    let exact = r#"<ConfDataSet max="1" maxAttributes="2"/><ConfReportControl max="2" maxBuf="2"/><ConfLogControl max="2"/><GOOSE max="1"/><SMVsc max="1"/>"#;
    run(exact, None, usize::MAX).unwrap();
    run(exact, Some("alias"), usize::MAX).unwrap();
    assert_eq!(run(exact, None, 0).unwrap_err().code, "SCL_LIMIT");
}

#[test]
fn goose_and_smv_service_limits_follow_edition_and_transport() {
    use openiec61850_scl::engineering::SmvDelivery;
    for (index, root) in [
        "",
        r#"version="2007" revision="A""#,
        r#"version="2007" revision="B""#,
        r#"version="2007" revision="B" release="4""#,
        r#"version="2007" revision="C" release="5""#,
    ]
    .into_iter()
    .enumerate()
    {
        let read = |goose: &str, smv: &str| {
            let xml = format!(
                r#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" {root}><Header id="g"/><IED name="I"><Services><GOOSE max="3" {goose}/><SMVsc max="4" {smv}/></Services><AccessPoint name="AP"/></IED></SCL>"#
            );
            let graph = EngineeringDocument::parse(
                xml.as_bytes(),
                DocumentKind::Cid,
                CompatibilityPolicy::Through(SclEdition::Edition2_2),
                Default::default(),
            )
            .unwrap();
            let services = graph.services_at("I", None).unwrap();
            (
                services.goose_capabilities(&graph),
                services.smv_capabilities(&graph),
            )
        };
        let (g, s) = read("", "");
        let g = g.unwrap().unwrap();
        assert_eq!(
            (g.max, g.client, g.fixed_offsets),
            (
                3,
                (index == 0).then_some(true),
                (index >= 2).then_some(false)
            )
        );
        assert_eq!(
            (g.goose, g.routed_goose),
            ((index >= 3).then_some(true), (index >= 3).then_some(false))
        );
        if index == 0 {
            assert_eq!(s.unwrap_err().code, "SCL_PROFILE");
        } else {
            let s = s.unwrap().unwrap();
            assert_eq!(
                (s.max, s.delivery, s.delivery_configurable),
                (
                    4,
                    (index >= 2).then_some(SmvDelivery::Multicast),
                    (index >= 2).then_some(false)
                )
            );
            assert_eq!(
                (s.sv, s.routed_sv),
                ((index >= 3).then_some(true), (index >= 3).then_some(false))
            );
        }
        let (g, s) = read(r#"client="0""#, r#"delivery="unicast""#);
        assert_eq!(g.is_ok(), index == 0);
        assert_eq!(s.is_ok(), index >= 2);
        let (g, s) = read(
            r#"goose="0" rGOOSE="true""#,
            r#"sv="false" rSV="1" delivery="both" deliveryConf="true""#,
        );
        if index >= 3 {
            let g = g.unwrap().unwrap();
            let s = s.unwrap().unwrap();
            assert_eq!((g.goose, g.routed_goose), (Some(false), Some(true)));
            assert_eq!(
                (s.sv, s.routed_sv, s.delivery, s.delivery_configurable),
                (Some(false), Some(true), Some(SmvDelivery::Both), Some(true))
            );
        } else {
            assert!(g.is_err() && s.is_err());
        }
        let (g, s) = read(r#"fixedOffs="on""#, r#"delivery="broadcast""#);
        assert!(g.is_err() && s.is_err());
    }
}

#[test]
fn report_and_log_control_limits_follow_the_edition() {
    use openiec61850_scl::engineering::ReportBufferMode;
    for (root, ed2, modern, zero_log) in [
        ("", false, false, true),
        (r#"version="2007" revision="A""#, true, false, true),
        (r#"version="2007" revision="B""#, true, false, false),
        (
            r#"version="2007" revision="B" release="4""#,
            true,
            true,
            false,
        ),
        (
            r#"version="2007" revision="C" release="5""#,
            true,
            true,
            false,
        ),
    ] {
        let read = |declarations: &str| {
            let xml = format!(
                r#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" {root}><Header id="r"/><IED name="I"><Services>{declarations}</Services><AccessPoint name="AP"/></IED></SCL>"#
            );
            let graph = EngineeringDocument::parse(
                xml.as_bytes(),
                DocumentKind::Cid,
                CompatibilityPolicy::Through(SclEdition::Edition2_2),
                Default::default(),
            )
            .unwrap();
            let services = graph.services_at("I", None).unwrap();
            (
                services.report_control_capacity(&graph),
                services.log_control_capacity(&graph),
            )
        };
        let (report, log) = read("");
        assert_eq!((report.unwrap(), log.unwrap()), (None, None));
        let (report, log) = read(r#"<ConfReportControl max="0"/><ConfLogControl max="0"/>"#);
        let report = report.unwrap().unwrap();
        assert_eq!(report.max, 0);
        assert_eq!(report.buffer_mode, modern.then_some(ReportBufferMode::Both));
        assert_eq!(report.buffer_configurable, ed2.then_some(false));
        assert_eq!(log.is_ok(), zero_log);
        for (attrs, supported) in [
            (r#"bufMode="unbuffered""#, ed2),
            (r#"bufConf="true""#, ed2),
            (r#"maxBuf="4294967295""#, modern),
            (r#"bufMode="Both""#, false),
            (r#"bufConf="on""#, false),
        ] {
            let (report, _) = read(&format!(r#"<ConfReportControl max="1" {attrs}/>"#));
            assert_eq!(report.is_ok(), supported, "{root}: {attrs}");
        }
        let (report, log) = read("<ConfReportControl/><ConfLogControl/>");
        assert_eq!(report.unwrap_err().detail, "max");
        assert_eq!(log.unwrap_err().detail, "max");
    }
}

#[test]
fn data_set_limits_follow_the_edition_and_service_kind() {
    use openiec61850_scl::engineering::DataSetCapacity;
    for (root, zero_attributes) in [
        ("", true),
        (r#"version="2007" revision="A""#, true),
        (r#"version="2007" revision="B""#, false),
        (r#"version="2007" revision="B" release="4""#, false),
        (r#"version="2007" revision="C" release="5""#, false),
    ] {
        let read = |attrs: &str| {
            let xml = format!(
                r#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" {root}><Header id="d"/><IED name="I"><Services><ConfDataSet {attrs}/><DynDataSet {attrs}/></Services><AccessPoint name="AP"/></IED></SCL>"#
            );
            let graph = EngineeringDocument::parse(
                xml.as_bytes(),
                DocumentKind::Cid,
                CompatibilityPolicy::Through(SclEdition::Edition2_2),
                Default::default(),
            )
            .unwrap();
            let services = graph.services_at("I", None).unwrap();
            (
                services.configured_data_sets(&graph),
                services.dynamic_data_sets(&graph),
            )
        };
        let (conf, dynamic) = read(r#"max="+0""#);
        let conf = conf.unwrap().unwrap();
        assert!(conf.modify);
        assert_eq!(
            conf.capacity,
            DataSetCapacity {
                max: 0,
                max_attributes: None
            }
        );
        assert_eq!(dynamic.unwrap(), Some(conf.capacity));
        let (conf, dynamic) = read(r#"max="1" maxAttributes="-0""#);
        assert_eq!(
            (conf.is_ok(), dynamic.is_ok()),
            (zero_attributes, zero_attributes)
        );
        let (conf, dynamic) = read(r#"max="4294967295" maxAttributes="1" modify="0""#);
        assert!(!conf.unwrap().unwrap().modify);
        assert_eq!(dynamic.unwrap_err().detail, "modify");
        for (attrs, field) in [
            ("", "max"),
            (r#"max="-1""#, "max"),
            (r#"max="1" maxAttributes="4294967296""#, "maxAttributes"),
        ] {
            let (conf, dynamic) = read(attrs);
            assert_eq!(conf.unwrap_err().detail, field);
            assert_eq!(dynamic.unwrap_err().detail, field);
        }
    }
}

#[test]
fn time_sync_profiles_preserve_scope_edition_and_schema_defaults() {
    use openiec61850_scl::engineering::TimeSyncProtocols;
    let read = |root: &str, declarations: &str| {
        let xml = format!(
            r#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" {root}><Header id="s"/><IED name="I"><Services>{declarations}</Services><AccessPoint name="AP"/></IED></SCL>"#
        );
        let graph = EngineeringDocument::parse(
            xml.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Through(SclEdition::Edition2_2),
            Default::default(),
        )
        .unwrap();
        graph
            .services_at("I", None)
            .unwrap()
            .time_sync_protocols(&graph)
    };
    for root in ["", r#"version="2007" revision="A""#] {
        assert_eq!(
            read(root, "<TimeSyncProt/>").unwrap_err().code,
            "SCL_PROFILE"
        );
    }
    for (root, ptp) in [
        (r#"version="2007" revision="B""#, None),
        (r#"version="2007" revision="B" release="4""#, Some(false)),
        (r#"version="2007" revision="C" release="5""#, Some(false)),
    ] {
        let declarations = read(root, r#"<ClientServices><TimeSyncProt sntp="0" c37_238="1" other="true"/></ClientServices><TimeSyncProt/>"#).unwrap();
        assert_eq!(
            declarations.server,
            Some(TimeSyncProtocols {
                sntp: true,
                iec61850_9_3: ptp,
                c37_238: false,
                other: false
            })
        );
        assert_eq!(
            declarations.client,
            Some(TimeSyncProtocols {
                sntp: false,
                iec61850_9_3: ptp,
                c37_238: true,
                other: true
            })
        );
        let declared = read(
            root,
            r#"<ClientServices><TimeSyncProt iec61850_9_3="1"/></ClientServices>"#,
        );
        if ptp.is_some() {
            let declared = declared.unwrap();
            assert!(declared.server.is_none());
            assert_eq!(declared.client.unwrap().iec61850_9_3, Some(true));
        } else {
            assert_eq!(declared.unwrap_err().detail, "iec61850_9_3");
        }
        assert_eq!(
            read(root, r#"<TimeSyncProt sntp="yes"/>"#)
                .unwrap_err()
                .detail,
            "sntp"
        );
        assert_eq!(
            read(
                root,
                "<ClientServices><TimeSyncProt/><TimeSyncProt/></ClientServices>"
            )
            .unwrap_err()
            .code,
            "SCL_DUPLICATE"
        );
        assert_eq!(
            read(
                root,
                r#"<ClientServices><x:TimeSyncProt xmlns:x="urn:test"/></ClientServices>"#
            )
            .unwrap(),
            Default::default()
        );
    }
}

#[test]
fn multicast_security_distinguishes_publishers_shared_and_separate_clients() {
    use openiec61850_scl::engineering::MulticastSecurityFlags;
    let read = |release: &str, settings: &str| {
        let xml = format!(
            r#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" {release}><Header id="s"/><IED name="I"><Services>{settings}</Services><AccessPoint name="AP"/></IED></SCL>"#
        );
        let graph = EngineeringDocument::parse(
            xml.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Through(SclEdition::Edition2_2),
            Default::default(),
        )
        .unwrap();
        graph
            .services_at("I", None)
            .unwrap()
            .multicast_security(&graph)
    };
    let b4 = r#"revision="B" release="4""#;
    let c5 = r#"revision="C" release="5""#;
    let signature = Some(MulticastSecurityFlags {
        signature: true,
        encryption: false,
    });
    let encryption = Some(MulticastSecurityFlags {
        signature: false,
        encryption: true,
    });
    let settings = read(b4, r#"<GSESettings><McSecurity signature="1"/></GSESettings><SMVSettings><SmpRate>80</SmpRate><McSecurity encryption="true"/></SMVSettings><ClientServices><McSecurity/></ClientServices>"#).unwrap();
    assert_eq!(
        (settings.goose_publisher, settings.sv_publisher),
        (signature, encryption)
    );
    assert_eq!(
        settings.shared_client,
        Some(MulticastSecurityFlags::default())
    );
    assert_eq!((settings.goose_client, settings.sv_client), (None, None));
    let separate = r#"<ClientServices><GOOSEMcSecurity encryption="1"/><SVMcSecurity signature="true"/></ClientServices>"#;
    let settings = read(c5, separate).unwrap();
    assert_eq!(
        (
            settings.goose_client,
            settings.sv_client,
            settings.shared_client
        ),
        (encryption, signature, None)
    );
    assert_eq!(read(b4, separate).unwrap_err().code, "SCL_PROFILE");
    assert_eq!(
        read(c5, "<ClientServices><McSecurity/></ClientServices>")
            .unwrap_err()
            .code,
        "SCL_PROFILE"
    );
    assert_eq!(
        read(
            r#"revision="B""#,
            "<GSESettings><McSecurity/></GSESettings>"
        )
        .unwrap_err()
        .code,
        "SCL_PROFILE"
    );
    assert_eq!(
        read(c5, "<GSESettings><McSecurity/><McSecurity/></GSESettings>")
            .unwrap_err()
            .code,
        "SCL_DUPLICATE"
    );
    assert_eq!(
        read(
            c5,
            r#"<GSESettings><McSecurity signature="yes"/></GSESettings>"#
        )
        .unwrap_err()
        .code,
        "SCL_BOOLEAN"
    );
    assert_eq!(
        read(
            c5,
            r#"<GSESettings><x:McSecurity xmlns:x="urn:test"/></GSESettings>"#
        )
        .unwrap(),
        Default::default()
    );
}

#[test]
fn smv_sampling_choices_preserve_decimal_precision_units_and_order() {
    use openiec61850_scl::engineering::SmvSamplingValue::*;
    let read = |root: &str, children: &str, budget| {
        let xml = format!(
            r#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" {root}><Header id="s"/><IED name="I"><Services><SMVSettings>{children}</SMVSettings></Services><AccessPoint name="AP"/></IED></SCL>"#
        );
        let graph = EngineeringDocument::parse(
            xml.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Through(SclEdition::Edition2_2),
            Default::default(),
        )
        .unwrap();
        graph.services_at("I", None).unwrap().smv_sampling_values(
            &graph,
            Default::default(),
            &mut EngineeringWork::new(budget, &mut || false),
        )
    };
    let decimal = "+000.00000000000000000000001";
    assert_eq!(
        read(
            "",
            &format!("<SmpRate> {decimal} </SmpRate><SmpRate>-0.</SmpRate>"),
            1000
        )
        .unwrap()
        .unwrap(),
        [Edition1Rate(decimal.into()), Edition1Rate("-0.".into())]
    );
    for children in [
        "<SmpRate>-0.1</SmpRate>",
        "<SmpRate>1e2</SmpRate>",
        "<SmpRate>.</SmpRate>",
        "<SamplesPerSec>2</SamplesPerSec>",
    ] {
        assert_eq!(
            read("", children, 1000).unwrap_err().code,
            "SCL_SAMPLE_RATE"
        );
    }
    let root = r#"version="2007" revision="A""#;
    let choices = "<SecPerSamples>+2</SecPerSamples><SmpRate>&#56;0</SmpRate><SamplesPerSec>4294967295</SamplesPerSec><SmpRate>80</SmpRate>";
    assert_eq!(
        read(root, choices, 1000).unwrap().unwrap(),
        [
            SecondsPerSample(2.try_into().unwrap()),
            SamplesPerPeriod(80.try_into().unwrap()),
            SamplesPerSecond(u32::MAX.try_into().unwrap()),
            SamplesPerPeriod(80.try_into().unwrap())
        ]
    );
    assert!(read(root, choices, 1).is_err());
    for children in [
        "",
        "<SmpRate>0</SmpRate>",
        "<SmpRate>12.5</SmpRate>",
        "<SamplesPerSec>4294967296</SamplesPerSec>",
        r#"<v:SmpRate xmlns:v="urn:vendor">1</v:SmpRate>"#,
    ] {
        assert_eq!(
            read(root, children, 1000).unwrap_err().code,
            "SCL_SAMPLE_RATE"
        );
    }
}

#[test]
fn publisher_setting_attributes_follow_all_five_scl_profiles() {
    use openiec61850_scl::engineering::ServiceSettingMode::*;
    for (root, edition, per_second, timestamp, modern) in [
        ("", SclEdition::Edition1, false, false, false),
        (
            r#"version="2007" revision="A""#,
            SclEdition::Edition2_0,
            true,
            false,
            false,
        ),
        (
            r#"version="2007" revision="B""#,
            SclEdition::Edition2_0,
            true,
            true,
            false,
        ),
        (
            r#"version="2007" revision="B" release="4""#,
            SclEdition::Edition2_1,
            true,
            true,
            true,
        ),
        (
            r#"version="2007" revision="C" release="5""#,
            SclEdition::Edition2_2,
            true,
            true,
            true,
        ),
    ] {
        let read = |gse: &str, smv: &str| {
            let source = format!(
                r#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" {root}><Header id="p"/><IED name="I"><Services><GSESettings appID="Conf" dataLabel="Dyn" {gse}/><SMVSettings svID="Dyn" optFields="Conf" smpRate="Dyn" {smv}><SmpRate>80</SmpRate></SMVSettings></Services><AccessPoint name="AP"/></IED></SCL>"#
            );
            let graph = EngineeringDocument::parse(
                source.as_bytes(),
                DocumentKind::Cid,
                CompatibilityPolicy::Exact(edition),
                Default::default(),
            )
            .unwrap();
            let services = graph.services_at("I", None).unwrap();
            (services.gse_settings(&graph), services.smv_settings(&graph))
        };
        let (gse, smv) = read("", "");
        let gse = gse.unwrap().unwrap();
        let smv = smv.unwrap().unwrap();
        assert_eq!(
            (gse.application_id, gse.data_label, gse.kda_participant),
            (Configurable, Dynamic, None)
        );
        assert_eq!(
            (
                smv.stream_id,
                smv.optional_fields,
                smv.sample_rate,
                smv.asdu_count
            ),
            (Dynamic, Configurable, Dynamic, modern.then_some(Fixed))
        );
        for (attr, supported) in [
            ("samplesPerSec", per_second),
            ("pdcTimeStamp", timestamp),
            ("synchSrcId", modern),
            ("kdaParticipant", modern),
        ] {
            let attributes = format!(r#"{attr}="false""#);
            let result = read("", &attributes).1;
            if supported {
                let settings = result.unwrap().unwrap();
                let actual = match attr {
                    "samplesPerSec" => settings.samples_per_second,
                    "pdcTimeStamp" => settings.pdc_timestamp,
                    "synchSrcId" => settings.synchronization_source_id,
                    _ => settings.kda_participant,
                };
                assert_eq!(actual, Some(false));
            } else {
                assert_eq!(result.unwrap_err().detail, attr);
            }
        }
        assert_eq!(read(r#"kdaParticipant="1""#, "").0.is_ok(), modern);
        assert_eq!(read("", r#"nofASDU="Conf""#).1.is_ok(), modern);
        assert_eq!(
            read("", r#"nofASDU="Dyn""#).1.unwrap_err().detail,
            "nofASDU"
        );
    }
}

#[test]
fn log_settings_validate_modes_in_each_supported_edition() {
    use openiec61850_scl::engineering::{LogSettings, ServiceSettingMode::*};
    for (root, edition, dynamic_name) in [
        ("", SclEdition::Edition1, true),
        (
            r#"version="2007" revision="A""#,
            SclEdition::Edition2_0,
            true,
        ),
        (
            r#"version="2007" revision="B""#,
            SclEdition::Edition2_0,
            false,
        ),
        (
            r#"version="2007" revision="B" release="4""#,
            SclEdition::Edition2_1,
            false,
        ),
        (
            r#"version="2007" revision="C" release="5""#,
            SclEdition::Edition2_2,
            false,
        ),
    ] {
        let read = |element| {
            let source = format!(
                r#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" {root}><Header id="r"/><IED name="I"><Services>{element}</Services><AccessPoint name="AP"/></IED></SCL>"#
            );
            let graph = EngineeringDocument::parse(
                source.as_bytes(),
                DocumentKind::Cid,
                CompatibilityPolicy::Exact(edition),
                Default::default(),
            )
            .unwrap();
            graph.services_at("I", None).unwrap().log_settings(&graph)
        };
        assert_eq!(read("<ReportSettings/>").unwrap(), None);
        assert_eq!(
            read("<LogSettings/>").unwrap(),
            Some(LogSettings::default())
        );
        assert_eq!(read(r#"<LogSettings cbName="Dyn"/>"#).is_ok(), dynamic_name);
        assert_eq!(
            read(r#"<LogSettings logEna="dyn"/>"#).unwrap_err().detail,
            "logEna"
        );
        assert_eq!(read(r#"<LogSettings cbName="Conf" datSet="Dyn" logEna="Conf" trgOps="Dyn" intgPd="Conf"/>"#).unwrap(), Some(LogSettings {
            control_block_name: Configurable, data_set: Dynamic, log_enable: Configurable,
            trigger_options: Dynamic, integrity_period: Configurable,
        }));
    }
}

#[test]
fn log_settings_select_the_requested_access_point() {
    use openiec61850_scl::engineering::ServiceSettingMode::*;
    let source = r#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="B" release="4"><Header id="r"/><IED name="I"><Services><LogSettings logEna="Conf"/></Services><AccessPoint name="AP"><Services><LogSettings logEna="Dyn"/></Services></AccessPoint></IED></SCL>"#;
    let graph = EngineeringDocument::parse(
        source.as_bytes(),
        DocumentKind::Cid,
        policy(),
        Default::default(),
    )
    .unwrap();
    for (scope, expected) in [(None, Configurable), (Some("AP"), Dynamic)] {
        assert_eq!(
            graph
                .services_at("I", scope)
                .unwrap()
                .log_settings(&graph)
                .unwrap()
                .unwrap()
                .log_enable,
            expected
        );
    }
}

#[test]
fn report_settings_follow_the_document_fingerprint_and_exact_service_scope() {
    use openiec61850_scl::engineering::{ReportSettings, ServiceSettingMode::*};
    for (root, edition, dynamic_name, reservation, owner) in [
        ("", SclEdition::Edition1, true, false, false),
        (
            r#"version="2007" revision="A""#,
            SclEdition::Edition2_0,
            true,
            true,
            false,
        ),
        (
            r#"version="2007" revision="B""#,
            SclEdition::Edition2_0,
            false,
            true,
            true,
        ),
        (
            r#"version="2007" revision="B" release="4""#,
            SclEdition::Edition2_1,
            false,
            true,
            true,
        ),
        (
            r#"version="2007" revision="C" release="5""#,
            SclEdition::Edition2_2,
            false,
            true,
            true,
        ),
    ] {
        let read = |attributes| {
            let source = format!(
                r#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" {root}><Header id="r"/><IED name="I"><Services><ReportSettings {attributes}/></Services><AccessPoint name="AP"/></IED></SCL>"#
            );
            let graph = EngineeringDocument::parse(
                source.as_bytes(),
                DocumentKind::Cid,
                CompatibilityPolicy::Exact(edition),
                Default::default(),
            )
            .unwrap();
            assert!(graph.services_at("I", Some("AP")).is_none());
            graph
                .services_at("I", None)
                .unwrap()
                .report_settings(&graph)
        };
        assert_eq!(read("").unwrap(), Some(ReportSettings::default()));
        assert_eq!(read(r#"cbName="Dyn""#).is_ok(), dynamic_name);
        assert_eq!(read(r#"resvTms="false""#).is_ok(), reservation);
        assert_eq!(read(r#"owner="0""#).is_ok(), owner);
        assert_eq!(read(r#"rptID="dyn""#).unwrap_err().detail, "rptID");
        assert_eq!(
            read(r#"datSet=" Conf " rptID="Dyn""#).unwrap().unwrap(),
            ReportSettings {
                data_set: Configurable,
                report_id: Dynamic,
                ..Default::default()
            }
        );
    }
}

#[test]
#[ignore = "requires the external REF620, REF630 and REX640 CID exports"]
fn report_settings_from_device_cid_declarations() {
    use openiec61850_scl::engineering::ServiceSettingMode::*;
    for (source, cb_name, rpt_id, reservation) in [
        ("OPENIEC61850_REF620_CID", Configurable, Fixed, None),
        ("OPENIEC61850_REF630_CID", Fixed, Dynamic, None),
        ("OPENIEC61850_REX640_CID", Configurable, Dynamic, Some(true)),
    ] {
        let xml = std::fs::read_to_string(std::env::var_os(source).unwrap()).unwrap();
        // Isolate the original root and report declaration from unrelated server configuration.
        let (_, root) = xml.split_once("<SCL ").unwrap();
        let (attributes, _) = root.split_once('>').unwrap();
        let (_, report) = root.split_once("<ReportSettings ").unwrap();
        let (settings, _) = report.split_once("/>").unwrap();
        let (_, configured) = root.split_once("<ConfDataSet ").unwrap();
        let (capacity, _) = configured.split_once("/>").unwrap();
        let (_, control) = root.split_once("<ConfReportControl ").unwrap();
        let (control, _) = control.split_once("/>").unwrap();
        let subset = format!(
            r#"<SCL {attributes}><Header id="report"/><IED name="I"><Services><ConfDataSet {capacity}/><ConfReportControl {control}/><ReportSettings {settings}/></Services><AccessPoint name="AP"/></IED></SCL>"#
        );
        let graph = EngineeringDocument::parse(
            subset.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Through(SclEdition::Edition2_2),
            Default::default(),
        )
        .unwrap();
        let report = graph
            .services_at("I", None)
            .unwrap()
            .report_settings(&graph)
            .unwrap()
            .unwrap();
        let sets = graph
            .services_at("I", None)
            .unwrap()
            .configured_data_sets(&graph)
            .unwrap()
            .unwrap();
        let limits = graph
            .services_at("I", None)
            .unwrap()
            .report_control_capacity(&graph)
            .unwrap()
            .unwrap();
        assert_eq!(
            limits.max,
            match source {
                "OPENIEC61850_REF620_CID" => 80,
                "OPENIEC61850_REF630_CID" => 100,
                "OPENIEC61850_REX640_CID" => 105,
                _ => unreachable!(),
            }
        );
        let expected = match source {
            "OPENIEC61850_REF620_CID" => (20, Some(256)),
            "OPENIEC61850_REF630_CID" => (100, Some(300)),
            "OPENIEC61850_REX640_CID" => (27, Some(80)),
            _ => unreachable!(),
        };
        assert_eq!((sets.capacity.max, sets.capacity.max_attributes), expected);
        assert!(sets.modify);
        assert_eq!(
            (
                report.control_block_name,
                report.report_id,
                report.reservation_time
            ),
            (cb_name, rpt_id, reservation)
        );
        assert_eq!(
            (
                report.data_set,
                report.optional_fields,
                report.buffer_time,
                report.trigger_options,
                report.integrity_period
            ),
            (Configurable, Dynamic, Dynamic, Dynamic, Dynamic)
        );
    }
}
#[test]
fn server_at_resolution_keeps_original_server_and_rejects_cycles() {
    let original = core::str::from_utf8(SOURCE).unwrap();
    let parse = |aliases: &str| {
        EngineeringDocument::parse(
            original
                .replace("</IED>", &format!("{aliases}</IED>"))
                .as_bytes(),
            DocumentKind::Scd,
            policy(),
            EngineeringLimits::default(),
        )
        .unwrap()
    };
    let resolve = |graph: &EngineeringDocument, point: &str| {
        graph.resolve_access_point_server(
            "TestIED",
            point,
            &mut EngineeringWork::new(10_000, &mut || false),
        )
    };
    let graph = parse(
        r#"<AccessPoint name="A"><ServerAt apName="B"/></AccessPoint>
        <AccessPoint name="B"><ServerAt apName="AP1"/></AccessPoint><AccessPoint name="Empty"/>"#,
    );
    let server = resolve(&graph, "AP1").unwrap().unwrap();
    assert_eq!(graph.nodes[server].name, "Server");
    assert_eq!(resolve(&graph, "A").unwrap(), Some(server));
    let selection = graph
        .inspect_access_point_server(
            "TestIED",
            "A",
            &mut EngineeringWork::new(10_000, &mut || false),
        )
        .unwrap()
        .unwrap();
    assert_eq!(selection.server, server);
    assert_eq!(selection.owner_name, "AP1");
    let mut cancelled = || false;
    let mut work = EngineeringWork::new(graph.nodes.len() - 1, &mut cancelled);
    assert_eq!(
        graph
            .inspect_access_point_server_indexed(
                &graph.access_point_index(),
                "TestIED",
                "A",
                &mut work
            )
            .unwrap(),
        Some(selection)
    );
    assert_eq!(
        graph.nodes[server].parent,
        Some(selection.owner_access_point)
    );
    assert_eq!(
        graph.nodes[selection.selected_access_point].attribute("name"),
        Some("A")
    );
    assert_eq!(resolve(&graph, "Empty").unwrap(), None);
    for (target, detail) in [
        ("A", "cyclic"),
        ("Missing", "missing"),
        ("Empty", "no server"),
    ] {
        let graph = parse(&format!(
            r#"<AccessPoint name="A"><ServerAt apName="{target}"/></AccessPoint><AccessPoint name="Empty"/>"#
        ));
        let failure = resolve(&graph, "A").unwrap_err();
        assert_eq!(failure.code, "SCL_REFERENCE");
        assert!(failure.to_string().contains(detail));
        assert!(graph.original()[failure.span.start..failure.span.end].starts_with(b"<ServerAt"));
    }
}

#[test]
fn services_keep_ied_and_access_point_scopes_separate() {
    let original = core::str::from_utf8(SOURCE).unwrap();
    let source = original.replace(
        "</AccessPoint>",
        r#"<Services><ReadWrite/><x:ReadWrite xmlns:x="urn:test"/><DynAssociation max="2"/></Services></AccessPoint>"#,
    );
    let parse = |source: &str| {
        EngineeringDocument::parse(
            source.as_bytes(),
            DocumentKind::Scd,
            policy(),
            EngineeringLimits::default(),
        )
    };
    let graph = parse(&source).unwrap();
    assert_eq!(graph.services.len(), 2);
    assert_eq!(graph.services[0].access_point(&graph), None);
    assert_eq!(graph.services[1].access_point(&graph), Some("AP1"));
    assert_eq!(
        graph.services[1]
            .declarations(&graph)
            .map(|node| (node.name.as_str(), node.attribute("max")))
            .collect::<Vec<_>>(),
        [("ReadWrite", None), ("DynAssociation", Some("2"))]
    );
    let duplicate = source.replace("</AccessPoint>", "<Services/></AccessPoint>");
    let error = parse(&duplicate).unwrap_err();
    assert_eq!(error.code, "SCL_DUPLICATE");
    assert_eq!(&duplicate[error.span.start..error.span.end], "<Services/>");
    let misplaced = original.replace("<Server>", "<Server><Services/>");
    assert_eq!(parse(&misplaced).unwrap_err().code, "SCL_OWNER");
}

#[test]
fn setting_group_reservation_checks_the_revision_for_each_declaration() {
    for (root, allowed) in [
        ("", false),
        (r#"version="2007" revision="A""#, false),
        (r#"version="2007" revision="B""#, true),
        (r#"version="2007" revision="B" release="4""#, true),
        (r#"version="2007" revision="C" release="5""#, true),
    ] {
        for op in ["SGEdit", "ConfSG"] {
            let source = format!(
                r#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" {root}><Header id="s"/><IED name="I"><Services><SettingGroups><{op} resvTms="false"/></SettingGroups></Services><AccessPoint name="AP"><Server><LDevice inst="LD"><LN0 lnClass="LLN0" inst="" lnType="T"><SettingControl numOfSGs="2" resvTms="0"/></LN0></LDevice></Server></AccessPoint></IED></SCL>"#
            );
            let parse = |source: &str| {
                EngineeringDocument::parse(
                    source.as_bytes(),
                    DocumentKind::Cid,
                    CompatibilityPolicy::Through(SclEdition::Edition2_2),
                    Default::default(),
                )
                .unwrap()
            };
            let graph = parse(&source);
            let service = graph.services_at("I", None).unwrap().setting_groups(&graph);
            let control = graph.controls[0].setting_control_parameters(&graph);
            if allowed {
                let groups = service.unwrap().unwrap();
                assert_eq!(
                    groups.edit.or(groups.configure).unwrap().reservation_time,
                    Some(false)
                );
                assert_eq!(control.unwrap().reservation_seconds, Some(0));
            } else {
                for (failure, value) in
                    [(service.unwrap_err(), "false"), (control.unwrap_err(), "0")]
                {
                    assert_eq!(failure.detail, "resvTms");
                    assert_eq!(&source[failure.span.start..failure.span.end], value);
                }
                let without = parse(
                    &source
                        .replace(r#" resvTms="false""#, "")
                        .replace(r#" resvTms="0""#, ""),
                );
                assert!(
                    without
                        .services_at("I", None)
                        .unwrap()
                        .setting_groups(&without)
                        .is_ok()
                );
                assert_eq!(
                    without.controls[0]
                        .setting_control_parameters(&without)
                        .unwrap()
                        .reservation_seconds,
                    None
                );
            }
        }
    }
}

#[test]
fn setting_control_configuration_preserves_numeric_attributes() {
    let read = |attributes: &str| {
        let source = core::str::from_utf8(SOURCE)
            .unwrap()
            .replace("</LN0>", &format!("<SettingControl {attributes}/></LN0>"));
        let graph = EngineeringDocument::parse(
            source.as_bytes(),
            DocumentKind::Scd,
            policy(),
            EngineeringLimits::default(),
        )
        .unwrap();
        graph
            .controls
            .iter()
            .find(|c| c.name == "SGCB")
            .unwrap()
            .setting_control_parameters(&graph)
    };
    let default = read(r#"numOfSGs="  +6  ""#).unwrap();
    assert_eq!(
        (default.count, default.active, default.reservation_seconds),
        (6, 1, None)
    );
    for n in [0, 65535] {
        assert_eq!(
            read(&format!(r#"numOfSGs="2" actSG="2" resvTms="{n}""#))
                .unwrap()
                .reservation_seconds,
            Some(n)
        );
    }
    for attrs in [
        "",
        r#"numOfSGs="0""#,
        r#"numOfSGs="1" actSG="2""#,
        r#"numOfSGs="1" resvTms="65536""#,
    ] {
        assert_eq!(read(attrs).unwrap_err().code, "SCL_ATTRIBUTE");
    }
}

#[test]
fn setting_group_context_uses_the_control_owner_for_both_service_scopes() {
    let xml = core::str::from_utf8(SOURCE).unwrap()
        .replace("</Services>", "<SettingGroups><SGEdit/></SettingGroups></Services>")
        .replace("</LN0>", r#"<SettingControl numOfSGs="2"/></LN0>"#)
        .replace("</AccessPoint>", r#"<Services><SettingGroups><ConfSG resvTms="true"/></SettingGroups></Services></AccessPoint>"#)
        .replace("</IED>", r#"<AccessPoint name="AP2"><Server><LDevice inst="LD2"><LN0 lnClass="LLN0" inst="" lnType="ln0"><SettingControl numOfSGs="3"/></LN0></LDevice></Server></AccessPoint></IED>"#);
    let parse = |xml: &str| {
        EngineeringDocument::parse(
            xml.as_bytes(),
            DocumentKind::Scd,
            policy(),
            EngineeringLimits::default(),
        )
        .unwrap()
    };
    let graph = parse(&xml);
    let read = |graph: &EngineeringDocument, ap: &str| {
        graph
            .controls
            .iter()
            .find(|block| block.name == "SGCB" && block.owner.access_point == ap)
            .unwrap()
            .setting_group_context(graph)
    };
    let first = read(&graph, "AP1").unwrap();
    let second = read(&graph, "AP2").unwrap();
    assert_eq!((first.control.count, second.control.count), (2, 3));
    assert!(first.ied_services.unwrap().edit.is_some());
    assert_eq!(first.ied_services, second.ied_services);
    let local = first.access_point_services.unwrap();
    assert!(local.edit.is_none());
    assert!(local.configure.unwrap().supports_reservation_time());
    assert!(second.access_point_services.is_none());
    let malformed = parse(&xml.replace("resvTms=\"true\"", "resvTms=\"invalid\""));
    assert_eq!(read(&malformed, "AP1").unwrap_err().code, "SCL_ATTRIBUTE");
    assert_eq!(read(&malformed, "AP2").unwrap(), second);
    for scope in [None, Some("AP1")] {
        let mut edited = parse(&xml);
        let duplicate = edited.services_at("TestIED", scope).unwrap().clone();
        edited.services.push(duplicate);
        assert!(edited.services_at("TestIED", scope).is_none());
        for reverse in [false, true] {
            if reverse {
                edited.services.reverse();
            }
            assert_eq!(read(&edited, "AP1").unwrap_err().code, "SCL_DUPLICATE");
            if scope.is_none() {
                assert_eq!(read(&edited, "AP2").unwrap_err().code, "SCL_DUPLICATE");
            } else {
                assert_eq!(read(&edited, "AP2").unwrap(), second);
            }
        }
    }
}

#[test]
fn setting_group_selection_reads_the_initial_value_of_its_device() {
    use openiec61850_scl::instance_model::{PathComponent, generate};
    let source = include_str!("fixtures/server/caller_settings.icd")
        .replace("</Server>", r#"<LDevice inst="E"><LN0 lnClass="LLN0" inst="" lnType="L"><SettingControl numOfSGs="3"/><DOI name="Setting"><DAI name="setVal"><Val sGroup="1">31</Val></DAI></DOI></LN0></LDevice></Server>"#);
    let edition = CompatibilityPolicy::Exact(SclEdition::Edition2_0);
    let graph = EngineeringDocument::parse(
        source.as_bytes(),
        DocumentKind::Icd,
        edition,
        Default::default(),
    )
    .unwrap();
    let model = generate(
        source.as_bytes(),
        DocumentKind::Icd,
        edition,
        Default::default(),
        Default::default(),
        Default::default(),
    )
    .unwrap();
    let path = [PathComponent {
        name: "setVal".into(),
        index: None,
    }];
    for (index, node) in model.logical_nodes.iter().enumerate() {
        let control = graph
            .setting_group_context_at(
                &node.ied_name,
                &node.access_point_name,
                &node.logical_device_inst,
                &mut EngineeringWork::new(10_000, &mut || false),
            )
            .unwrap()
            .unwrap()
            .control;
        let read = |number| {
            control.select_group(number).map(|g| {
                model
                    .effective_initial_value(index, "Setting", &path, Some(g.get()))
                    .unwrap()
            })
        };
        assert_eq!(read(Some(0)), None);
        assert_eq!(read(Some(u32::MAX)), None);
        match node.logical_device_inst.as_str() {
            "D" => {
                assert_eq!(read(None), Some(Some("22")));
                assert_eq!(read(Some(1)), Some(Some("11")));
                assert_eq!(read(Some(3)), None);
            }
            "E" => {
                assert_eq!(read(None), Some(Some("31")));
                assert_eq!(read(Some(2)), Some(Some("22")));
                assert_eq!(read(Some(3)), Some(None));
            }
            other => panic!("unexpected device {other}"),
        }
    }
    assert_eq!(model.logical_nodes.len(), 2);
}

#[cfg(feature = "nsd")]
#[test]
fn setting_group_services_follow_server_owner_without_a_control_block() {
    let xml = include_str!("fixtures/v1/ed2_1.cid")
        .replace(r#"<IED name="TestIED">"#, r#"<IED name="TestIED"><Services><SettingGroups><SGEdit/></SettingGroups></Services>"#)
        .replace("</AccessPoint></IED>", r#"<Services><SettingGroups/></Services></AccessPoint>
            <AccessPoint name="Alias"><ServerAt apName="AP1"/><Services><SettingGroups><ConfSG/></SettingGroups></Services></AccessPoint>
            <AccessPoint name="Other"><Server><LDevice inst="LD0"><LN0 lnClass="LLN0" inst="" lnType="ln0"/></LDevice></Server></AccessPoint>
            <AccessPoint name="Empty"/></IED>"#);
    let graph = EngineeringDocument::parse(
        xml.as_bytes(),
        DocumentKind::Cid,
        policy(),
        Default::default(),
    )
    .unwrap();
    use openiec61850_scl::nsd::{NsdPresenceRequirement, service_fact_requirement};
    let advertised = xml.replace(
        "<Services><SettingGroups/></Services>",
        "<Services><TimerActivatedControl/><SettingGroups/></Services>",
    );
    let timer_graph = EngineeringDocument::parse(
        advertised.as_bytes(),
        DocumentKind::Cid,
        policy(),
        Default::default(),
    )
    .unwrap();
    for ap in ["AP1", "Alias", "Other"] {
        let scopes = timer_graph
            .server_service_scopes_at(
                "TestIED",
                ap,
                &mut EngineeringWork::new(10_000, &mut || false),
            )
            .unwrap()
            .unwrap();
        let requirement = |scope: Option<&openiec61850_scl::engineering::ServiceCapabilities>| {
            service_fact_requirement("MOoperTm", None, |fact| {
                scope?.nsd_service_fact(&timer_graph, fact).unwrap()
            })
        };
        assert_eq!(
            requirement(scopes.ied),
            Some(NsdPresenceRequirement::Optional)
        );
        assert_eq!(
            requirement(scopes.access_point),
            if ap == "Other" {
                None
            } else {
                Some(NsdPresenceRequirement::Required)
            }
        );
    }
    let read = |ap| {
        graph.setting_group_services_at(
            "TestIED",
            ap,
            &mut EngineeringWork::new(10_000, &mut || false),
        )
    };
    let owner = read("AP1").unwrap().unwrap();
    assert!(owner.ied_services.unwrap().edit.is_some());
    assert_eq!(owner.access_point_services, Some(Default::default()));
    assert_eq!(read("Alias").unwrap(), Some(owner));
    let other = read("Other").unwrap().unwrap();
    assert_eq!(other.ied_services, owner.ied_services);
    assert_eq!(other.access_point_services, None);
    assert_eq!(read("Empty").unwrap(), None);
    assert!(read("Missing").is_err());
    assert!(
        graph
            .setting_group_context_at(
                "TestIED",
                "Alias",
                "LD0",
                &mut EngineeringWork::new(10_000, &mut || false)
            )
            .unwrap()
            .is_none()
    );
}

#[test]
fn setting_group_lookup_follows_server_at_and_isolates_same_named_devices() {
    let xml = include_str!("fixtures/v1/ed2_1.cid")
        .replace("</LN0>", r#"<SettingControl numOfSGs="2"/></LN0>"#)
        .replace("</IED>", r#"<AccessPoint name="Alias"><ServerAt apName="AP1"/><Services><SettingGroups><SGEdit/></SettingGroups></Services></AccessPoint>
            <AccessPoint name="Other"><Server><LDevice inst="LD0"><LN0 lnClass="LLN0" inst="" lnType="ln0"><SettingControl numOfSGs="5"/></LN0></LDevice></Server>
            <Services><SettingGroups><ConfSG/></SettingGroups></Services></AccessPoint></IED>"#);
    let mut graph = EngineeringDocument::parse(
        xml.as_bytes(),
        DocumentKind::Cid,
        policy(),
        Default::default(),
    )
    .unwrap();
    let read = |g: &EngineeringDocument, ap: &str, ld: &str| {
        g.setting_group_context_at(
            "TestIED",
            ap,
            ld,
            &mut EngineeringWork::new(10_000, &mut || false),
        )
    };
    let direct = read(&graph, "AP1", "LD0").unwrap().unwrap();
    assert_eq!(direct.control.count, 2);
    assert!(direct.access_point_services.is_none());
    assert_eq!(read(&graph, "Alias", "LD0").unwrap(), Some(direct));
    assert_eq!(read(&graph, "Alias", "Missing").unwrap(), None);
    let other = read(&graph, "Other", "LD0").unwrap().unwrap();
    assert_eq!(other.control.count, 5);
    assert!(other.access_point_services.unwrap().configure.is_some());
    assert!(
        graph
            .setting_group_context_at(
                "TestIED",
                "Alias",
                "LD0",
                &mut EngineeringWork::new(10_000, &mut || true)
            )
            .is_err()
    );
    let duplicate = graph
        .controls
        .iter()
        .find(|b| b.name == "SGCB" && b.owner.access_point == "Other")
        .unwrap()
        .clone();
    graph.controls.push(duplicate);
    assert_eq!(
        read(&graph, "Other", "LD0").unwrap_err().code,
        "SCL_DUPLICATE"
    );
    assert_eq!(read(&graph, "Alias", "LD0").unwrap(), Some(direct));
}

#[test]
fn setting_groups_reject_cross_scope_links_in_an_edited_graph() {
    let source = core::str::from_utf8(SOURCE)
        .unwrap()
        .replace(
            "</Services>",
            "<SettingGroups><ConfSG/></SettingGroups></Services>",
        )
        .replace(
            "</AccessPoint>",
            "<Services><SettingGroups><SGEdit/></SettingGroups></Services></AccessPoint>",
        );
    let mut graph = EngineeringDocument::parse(
        source.as_bytes(),
        DocumentKind::Scd,
        policy(),
        Default::default(),
    )
    .unwrap();
    let ied_name = &graph.services[0].ied;
    let ied = graph.services_at(ied_name, None).unwrap().clone();
    let mut ap = graph.services_at(ied_name, Some("AP1")).unwrap().clone();
    let local = ap.capabilities["SettingGroups"];
    let foreign = ied.capabilities["SettingGroups"];
    let foreign_option = graph.nodes[foreign].children[0];
    graph.nodes[local].children.push(foreign_option);
    assert_eq!(ap.setting_groups(&graph).unwrap_err().code, "SCL_OWNER");
    assert!(
        ied.setting_groups(&graph)
            .unwrap()
            .unwrap()
            .configure
            .is_some()
    );

    graph.nodes[ap.node].children.push(foreign);
    ap.capabilities.insert("SettingGroups".into(), foreign);
    assert!(
        ap.declarations(&graph)
            .all(|node| node.name != "SettingGroups")
    );
}

#[test]
fn setting_group_services_preserve_scope_and_explicit_flags() {
    let original = core::str::from_utf8(SOURCE).unwrap();
    let read = |children: &str, edition_one: bool| {
        let mut source = original.replace(
            "</AccessPoint>",
            &format!(
                "<Services><SettingGroups>{children}</SettingGroups></Services></AccessPoint>"
            ),
        );
        let mut edition = SclEdition::Edition2_1;
        if edition_one {
            source = original
                .replace(r#" version="2007" revision="B" release="4""#, "")
                .replace(
                    "</Services>",
                    &format!("<SettingGroups>{children}</SettingGroups></Services>"),
                );
            edition = SclEdition::Edition1;
        }
        let graph = EngineeringDocument::parse(
            source.as_bytes(),
            DocumentKind::Scd,
            CompatibilityPolicy::Exact(edition),
            EngineeringLimits::default(),
        )
        .unwrap();
        let ied = graph.services[0].ied.as_str();
        assert!(graph.services_at(ied, Some("unconfigured")).is_none());
        assert!(graph.services_at("unknown", None).is_none());
        let ied_services = graph.services_at(ied, None).unwrap();
        if edition_one {
            return ied_services.setting_groups(&graph);
        }
        assert_eq!(ied_services.setting_groups(&graph).unwrap(), None);
        graph
            .services_at(ied, Some("AP1"))
            .unwrap()
            .setting_groups(&graph)
    };
    use openiec61850_scl::engineering::SettingGroupServices;
    assert_eq!(
        read("", false).unwrap(),
        Some(SettingGroupServices::default())
    );
    let group = read(
        r#"<SGEdit/><ConfSG resvTms=" 1 "/><x:SGEdit xmlns:x="urn:test"/>"#,
        false,
    )
    .unwrap()
    .unwrap();
    assert_eq!(group.edit.unwrap().reservation_time, None);
    assert!(!group.edit.unwrap().supports_reservation_time());
    assert!(group.configure.unwrap().supports_reservation_time());
    assert_eq!(group.configure.unwrap().reservation_time, Some(true));
    for (flag, expected) in [("0", false), ("false", false), ("true", true)] {
        let group = read(&format!(r#"<SGEdit resvTms="{flag}"/>"#), false)
            .unwrap()
            .unwrap();
        assert_eq!(group.edit.unwrap().reservation_time, Some(expected));
    }
    assert_eq!(
        read("<SGEdit/><SGEdit/>", false).unwrap_err().code,
        "SCL_DUPLICATE"
    );
    assert_eq!(
        read(r#"<ConfSG resvTms="yes"/>"#, false).unwrap_err().code,
        "SCL_ATTRIBUTE"
    );
    assert!(read("<SGEdit/>", true).unwrap().unwrap().edit.is_some());
    assert_eq!(
        read(r#"<SGEdit resvTms="false"/>"#, true).unwrap_err().code,
        "SCL_ATTRIBUTE"
    );
}

#[test]
fn substation_reference_refuses_ambiguous_logical_nodes_across_access_points() {
    let source = core::str::from_utf8(SOURCE).unwrap().replace(
        "</IED>",
        r#"<AccessPoint name="AP2"><Server><LDevice inst="LD0"><LN0 lnClass="LLN0" inst="" lnType="ln0"/></LDevice></Server></AccessPoint></IED>"#,
    );
    let error = EngineeringDocument::parse(
        source.as_bytes(),
        DocumentKind::Scd,
        policy(),
        EngineeringLimits::default(),
    )
    .unwrap_err();
    assert_eq!(error.code, "SCL_REFERENCE");
    assert_eq!(error.span.start, source.find("<LNode iedName=").unwrap());
    assert!(
        error
            .to_string()
            .contains("ambiguous or missing LN TestIED/LD0/LLN0")
    );
}

#[test]
fn duplicate_address_parameter_is_reported_at_its_opening_tag() {
    let source = core::str::from_utf8(SOURCE).unwrap().replace(
        "<P type=\"APPID\">1001</P>",
        "<P type=\"APPID\">1001</P><P type=\"APP&#73;D\"><Nested/></P>",
    );
    let failure = EngineeringDocument::parse(
        source.as_bytes(),
        DocumentKind::Scd,
        policy(),
        EngineeringLimits::default(),
    )
    .unwrap_err();
    assert_eq!(failure.code, "SCL_DUPLICATE");
    assert_eq!(
        &source[failure.span.start..failure.span.end],
        r#"<P type="APP&#73;D">"#
    );
}

#[test]
fn network_inventory_rejects_duplicate_subnetwork_names_even_without_endpoints() {
    let repeated = r#"<SubNetwork name="la&#110;"/>"#;
    let original = core::str::from_utf8(SOURCE).unwrap();
    let parse = |source: &str| {
        EngineeringDocument::parse(
            source.as_bytes(),
            DocumentKind::Scd,
            policy(),
            EngineeringLimits::default(),
        )
    };
    let opaque = original.replace(
        "</Communication>",
        &format!(r#"<Private type="test">{repeated}</Private></Communication>"#),
    );
    assert_eq!(parse(&opaque).unwrap().communication.len(), 1);
    let duplicate = original.replace("</Communication>", &format!("{repeated}</Communication>"));
    let failure = parse(&duplicate).unwrap_err();
    assert_eq!(failure.code, "SCL_DUPLICATE");
    assert_eq!(&duplicate[failure.span.start..failure.span.end], repeated);
}

#[test]
fn multicast_inventory_matches_control_family_and_rejects_duplicate_destinations() {
    let source = core::str::from_utf8(SOURCE).unwrap();
    let parse = |source: &str| {
        EngineeringDocument::parse(
            source.as_bytes(),
            DocumentKind::Scd,
            policy(),
            EngineeringLimits::default(),
        )
    };
    let wrong_family = source.replace("cbName=\"goose\"", "cbName=\"sv\"");
    let failure = parse(&wrong_family).unwrap_err();
    assert_eq!(failure.code, "SCL_REFERENCE");
    assert_eq!(failure.span.start, wrong_family.find("<GSE ").unwrap());

    let repeated = r#"<GSE ldInst="LD0" cbName="goose"/>"#;
    let duplicate = source.replace("</ConnectedAP>", &format!("{repeated}</ConnectedAP>"));
    let failure = parse(&duplicate).unwrap_err();
    assert_eq!(failure.code, "SCL_DUPLICATE");
    assert_eq!(&duplicate[failure.span.start..failure.span.end], repeated);
}

#[test]
fn connected_access_point_keeps_ambiguity_visible_for_inspection() {
    let source = core::str::from_utf8(SOURCE)
        .unwrap()
        .replace("</IED>", "<AccessPoint name=\"AP1\"/></IED>");
    let graph = EngineeringDocument::parse(
        source.as_bytes(),
        DocumentKind::Scd,
        policy(),
        EngineeringLimits::default(),
    )
    .unwrap();
    assert_eq!(graph.communication.len(), 1);
    let error = graph
        .resolve_access_point_server(
            "TestIED",
            "AP1",
            &mut EngineeringWork::new(10_000, &mut || false),
        )
        .unwrap_err();
    assert_eq!(error.code, "SCL_REFERENCE");
    assert!(error.to_string().contains("ambiguous access point"));
}

#[test]
fn connected_access_point_identity_is_local_to_its_subnetwork() {
    let original = core::str::from_utf8(SOURCE).unwrap();
    let endpoint = r#"<ConnectedAP iedName="TestIED" apName="AP1"/>"#;
    let source = original.replace(
        "</Communication>",
        &format!("<SubNetwork name=\"backup\">{endpoint}</SubNetwork></Communication>"),
    );
    let parse = |source: &str| {
        EngineeringDocument::parse(
            source.as_bytes(),
            DocumentKind::Scd,
            policy(),
            EngineeringLimits::default(),
        )
    };
    let graph = parse(&source).unwrap();
    assert_eq!(graph.communication.len(), 2);
    assert_eq!(graph.communication[0].subnetwork, "lan");
    assert_eq!(graph.communication[1].subnetwork, "backup");
    let duplicate = source.replace(
        "</SubNetwork></Communication>",
        &format!("{endpoint}</SubNetwork></Communication>"),
    );
    let failure = parse(&duplicate).unwrap_err();
    assert_eq!(failure.code, "SCL_DUPLICATE");
    assert_eq!(failure.span.start, duplicate.rfind(endpoint).unwrap());
}

#[test]
fn network_inventory_only_resolves_connected_access_points_under_communication() {
    let source = core::str::from_utf8(SOURCE).unwrap().replace(
        "</IED>",
        "<SubNetwork name=\"outside\"><ConnectedAP iedName=\"missing\"/></SubNetwork></IED>",
    );
    let graph = EngineeringDocument::parse(
        source.as_bytes(),
        DocumentKind::Scd,
        policy(),
        EngineeringLimits::default(),
    )
    .unwrap();
    assert_eq!(graph.communication.len(), 1);
    assert_eq!(graph.communication[0].subnetwork, "lan");
    assert!(graph.nodes.iter().any(|node| {
        node.name == "ConnectedAP" && node.attribute("iedName") == Some("missing")
    }));
}

#[test]
fn engineering_attributes_normalize_literal_whitespace_before_references() {
    let source = core::str::from_utf8(SOURCE).unwrap().replace(
        "id=\"authored-engineering-work\"",
        "id=\"authored-engineering-work\" desc=\"a\r\nb\tc\rd\ne&#13;f&#9;g\"",
    );
    let graph = EngineeringDocument::parse(
        source.as_bytes(),
        DocumentKind::Scd,
        policy(),
        EngineeringLimits::default(),
    )
    .unwrap();
    let header = graph
        .nodes
        .iter()
        .find(|node| node.name == "Header")
        .unwrap();
    assert_eq!(header.attribute("desc"), Some("a b c d e\rf\tg"));
}
fn parse(
    work: &mut EngineeringWork<'_>,
) -> Result<EngineeringDocument, openiec61850_scl::engineering::EngineeringError> {
    EngineeringDocument::parse_with_work(
        SOURCE,
        DocumentKind::Scd,
        policy(),
        ValidationLimits::default(),
        4096,
        work,
    )
}
#[test]
fn cancel_every_checkpoint_including_network_inventory_and_final_publication() {
    let expected = EngineeringDocument::parse(
        SOURCE,
        DocumentKind::Scd,
        policy(),
        EngineeringLimits::default(),
    )
    .unwrap();
    assert_eq!(
        (
            expected.inputs.len(),
            expected.communication.len(),
            expected.services.len(),
            expected.substation_nodes.len()
        ),
        (2, 1, 1, 1)
    );
    assert_eq!(expected.communication[0].controls.len(), 2);
    assert_eq!(
        expected.communication[0].controls[1].address["MAC-Address"],
        "01-0C-CD-04-00-01"
    );
    let mut total = 0;
    let graph = EngineeringDocument::parse_cancellable(
        SOURCE,
        DocumentKind::Scd,
        policy(),
        EngineeringLimits::default(),
        &mut || {
            total += 1;
            false
        },
    )
    .unwrap();
    assert_eq!(format!("{graph:?}"), format!("{expected:?}"));
    assert!(total > expected.nodes.len() * 8);
    for stop in 0..total {
        let mut calls = 0;
        let error = EngineeringDocument::parse_cancellable(
            SOURCE,
            DocumentKind::Scd,
            policy(),
            EngineeringLimits::default(),
            &mut || {
                let hit = calls == stop;
                calls += 1;
                hit
            },
        )
        .unwrap_err();
        assert!(error.is_cancelled(), "{stop}: {error}");
        assert_eq!(calls, stop + 1);
        assert!(error.span.start <= error.span.end && error.span.end <= SOURCE.len());
    }
    assert_eq!(expected.original(), SOURCE);
}
#[test]
fn communication_address_combines_text_cdata_and_character_references() {
    let source = core::str::from_utf8(SOURCE).unwrap();
    let parse = |xml: &str| {
        EngineeringDocument::parse(
            xml.as_bytes(),
            DocumentKind::Scd,
            policy(),
            EngineeringLimits::default(),
        )
    };
    let original = "<![CDATA[01-0C-CD-04-00-01]]>";
    let mixed = source.replace(
        original,
        " 01-0C<!-- segment --><![CDATA[-CD-04-00-]]>&#48;1 ",
    );
    let document = parse(&mixed).unwrap();
    assert_eq!(
        document.communication[0].controls[1]
            .ethernet_destination()
            .unwrap()
            .mac,
        [1, 12, 205, 4, 0, 1]
    );
    let nested = source.replace(original, "01-0C<Private type=\"example\"/>-CD-04-00-01");
    let error = parse(&nested).unwrap_err();
    assert_eq!(error.code, "SCL_TEXT");
    assert!(nested[error.span.start..error.span.end].starts_with("<P "));
}

#[test]
fn shared_work_budget_is_exact_nonwrapping_and_never_resets_between_phases() {
    let mut never = || false;
    let mut probe = EngineeringWork::new(usize::MAX, &mut never);
    parse(&mut probe).unwrap();
    let used = probe.used();
    assert!(used > SOURCE.len() * 2);
    for limit in [0, 1, SOURCE.len() - 1, SOURCE.len(), used / 2, used - 1] {
        let mut never = || false;
        let mut work = EngineeringWork::new(limit, &mut never);
        let error = parse(&mut work).unwrap_err();
        assert_eq!(error.code, "SCL_LIMIT", "{limit}: {error}");
        assert!(work.used() <= limit);
        assert!(work.poll());
        assert_eq!(work.failure(error.span).unwrap().code, "SCL_LIMIT");
    }
    let mut never = || false;
    let mut work = EngineeringWork::new(used + 7, &mut never);
    let graph = parse(&mut work).unwrap();
    assert_eq!(work.used(), used);
    work.checkpoint(SourceSpan { start: 0, end: 1 }, 7).unwrap();
    assert_eq!(work.used(), used + 7);
    assert_eq!(
        work.checkpoint(SourceSpan { start: 0, end: 1 }, 1)
            .unwrap_err()
            .code,
        "SCL_LIMIT"
    );
    assert_eq!(graph.original(), SOURCE);
    let mut calls = 0;
    let mut cancel = || {
        calls += 1;
        true
    };
    {
        let mut stopped = EngineeringWork::new(0, &mut cancel);
        assert!(stopped.poll());
        assert!(stopped.poll());
        assert_eq!(
            stopped
                .failure(SourceSpan { start: 0, end: 0 })
                .unwrap()
                .code,
            "SCL_CANCELLED"
        );
    }
    assert_eq!(calls, 1);
    let mut never = || false;
    let mut maximum = EngineeringWork::new(usize::MAX, &mut never);
    maximum
        .checkpoint(SourceSpan { start: 0, end: 0 }, usize::MAX)
        .unwrap();
    assert_eq!(maximum.used(), usize::MAX);
    assert!(maximum.poll());
}
#[test]
fn strict_xml_reference_quota_and_precancelled_initialization_keep_their_categories() {
    let mut cancelled = || true;
    assert!(
        EngineeringDocument::parse_cancellable(
            &[0xff],
            DocumentKind::Scd,
            policy(),
            EngineeringLimits::default(),
            &mut cancelled
        )
        .unwrap_err()
        .is_cancelled()
    );
    let invalid = String::from_utf8(SOURCE.to_vec())
        .unwrap()
        .replace("apName=\"AP1\"", "apName=\"missing\"");
    let error = EngineeringDocument::parse_cancellable(
        invalid.as_bytes(),
        DocumentKind::Scd,
        policy(),
        EngineeringLimits::default(),
        &mut || false,
    )
    .unwrap_err();
    assert_eq!(error.code, "SCL_REFERENCE");
    let limited = EngineeringLimits {
        nodes: 1,
        ..Default::default()
    };
    assert_eq!(
        EngineeringDocument::parse_cancellable(
            SOURCE,
            DocumentKind::Scd,
            policy(),
            limited,
            &mut || false
        )
        .unwrap_err()
        .code,
        "SCL_LIMIT"
    );
    let invalid = String::from_utf8(SOURCE.to_vec())
        .unwrap()
        .replace("http://www.iec.ch/61850/2003/SCL", "urn:wrong");
    assert_eq!(
        EngineeringDocument::parse_cancellable(
            invalid.as_bytes(),
            DocumentKind::Scd,
            policy(),
            EngineeringLimits::default(),
            &mut || false
        )
        .unwrap_err()
        .code,
        "SCL_MODEL"
    );
}

#[test]
fn ethernet_destination_writes_canonical_fields_and_preserves_extensions() {
    use openiec61850_scl::engineering::EthernetDestinationError;
    let document = EngineeringDocument::parse(
        SOURCE,
        DocumentKind::Scd,
        policy(),
        EngineeringLimits::default(),
    )
    .unwrap();
    for mut control in document.communication[0].controls.clone() {
        control
            .address
            .insert("MAC-Address".into(), "01:0c:cd:04:00:01".into());
        control.address.insert("APPID".into(), "a".into());
        control.address.insert("vendor".into(), "unchanged".into());
        let mut dest = control.ethernet_destination().unwrap();
        for (id, priority) in [
            (Some(0xabc), Some(7)),
            (None, Some(0)),
            (Some(0), None),
            (None, None),
        ] {
            dest.vlan_id = id;
            dest.vlan_priority = priority;
            dest.write_address(&mut control.address).unwrap();
            assert_eq!(control.address["vendor"], "unchanged");
            assert_eq!(control.address["APPID"], "000A");
            assert_eq!(control.address["MAC-Address"], "01-0C-CD-04-00-01");
            assert_eq!(
                control.address.get("VLAN-ID").map(String::as_str),
                id.map(|n| if n == 0 { "000" } else { "ABC" })
            );
            assert_eq!(control.ethernet_destination().unwrap(), dest);
        }
        for (id, priority, name) in [(4095, 0, "VLAN-ID"), (0, 8, "VLAN-PRIORITY")] {
            let before = control.address.clone();
            dest.vlan_id = Some(id);
            dest.vlan_priority = Some(priority);
            assert_eq!(
                dest.write_address(&mut control.address),
                Err(EthernetDestinationError::Invalid(name))
            );
            assert_eq!(control.address, before);
        }
    }
}

#[test]
fn setting_group_lookup_can_stop_inside_the_owning_service_declaration() {
    let xml = include_str!("fixtures/v1/ed2_1.cid")
        .replace("</LN0>", r#"<SettingControl numOfSGs="2"/></LN0>"#)
        .replace("</AccessPoint>", r#"<Services><SettingGroups><SGEdit/><ConfSG resvTms="true"/></SettingGroups></Services></AccessPoint>"#);
    let graph = EngineeringDocument::parse(
        xml.as_bytes(),
        DocumentKind::Cid,
        policy(),
        Default::default(),
    )
    .unwrap();
    let read = |work: &mut EngineeringWork<'_>| {
        graph.setting_group_context_at("TestIED", "AP1", "LD0", work)
    };
    let mut never_cancel = || false;
    let mut work = EngineeringWork::new(100_000, &mut never_cancel);
    let context = read(&mut work).unwrap().unwrap();
    assert!(
        context
            .access_point_services
            .unwrap()
            .configure
            .unwrap()
            .supports_reservation_time()
    );
    let mut found = false;
    for limit in 0..work.used() {
        let error = read(&mut EngineeringWork::new(limit, &mut || false)).unwrap_err();
        assert_eq!(error.code, "SCL_LIMIT");
        if &xml[error.span.start..error.span.end] == r#"<ConfSG resvTms="true"/>"# {
            found = true;
            break;
        }
    }
    assert!(
        found,
        "the final operation must have its own budget checkpoint"
    );
}

#[test]
fn multicast_attributes_preserve_omission_and_validate_identity_and_numbers() {
    use openiec61850_scl::engineering::MulticastControlParameters::{Gse, SampledValue};
    let xml = include_str!("fixtures/exchange/device.icd");
    let parse = |text: &str| {
        EngineeringDocument::parse(
            text.as_bytes(),
            DocumentKind::Icd,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
        )
        .unwrap()
    };
    let doc = parse(xml);
    let block = |name: &str| doc.controls.iter().find(|c| c.name == name).unwrap();
    assert_eq!(
        block("goose").multicast_parameters(&doc).unwrap(),
        Gse {
            app_id: Some("events"),
            service_type: Some("GOOSE"),
            conf_rev: Some(1)
        }
    );
    let sv = block("sv");
    assert_eq!(
        sv.multicast_parameters(&doc).unwrap(),
        SampledValue {
            smv_id: Some("stream"),
            multicast: Some(true),
            sample_rate: Some(80),
            sample_mode: None,
            asdu_count: Some(1),
            conf_rev: Some(1)
        }
    );
    let changed = parse(&xml.replace(
        r#"multicast="true" smpRate="80" nofASDU="1""#,
        r#"multicast="0" smpRate=" +000 " smpMod="SmpPerSec""#,
    ));
    assert!(matches!(
        sv.multicast_parameters(&changed).unwrap(),
        SampledValue {
            multicast: Some(false),
            sample_rate: Some(0),
            sample_mode: Some("SmpPerSec"),
            asdu_count: None,
            ..
        }
    ));
    assert!(block("report").multicast_parameters(&doc).is_err());
    for (original, replacement) in [
        (r#"name="sv""#, r#"name="other""#),
        (r#"multicast="true""#, r#"multicast="yes""#),
        (r#"smpRate="80""#, r#"smpRate="-1""#),
        (r#"nofASDU="1""#, r#"nofASDU="4294967296""#),
        (r#"confRev="1""#, r#"confRev="x""#),
    ] {
        let edited = parse(&xml.replace(original, replacement));
        assert!(sv.multicast_parameters(&edited).is_err(), "{replacement}");
    }
}
