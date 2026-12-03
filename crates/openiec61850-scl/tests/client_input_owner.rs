//! Client LN destination ownership must never create a server domain or LD.
use openiec61850_scl::{
    engineering::{EngineeringDocument, EngineeringLimits, InputBindingLimits, InputOwner},
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};
fn document() -> String {
    include_str!("fixtures/v1/ed2_1.cid").replace("</Server>",
        "</Server><LN prefix=\"C\" lnClass=\"XCBR\" inst=\"1\" lnType=\"client\"><Inputs><ExtRef intAddr=\"unbound\"/><ExtRef iedName=\"TestIED\" ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"stVal\" serviceType=\"MMS\" srcCBName=\"report\"/></Inputs></LN>")
        .replace("</DataTypeTemplates>","<LNodeType id=\"client\" lnClass=\"XCBR\"/></DataTypeTemplates>")
}
#[test]
fn extref_requires_a_direct_inputs_child_of_the_logical_node() {
    for misplaced in [
        r#"<ExtRef intAddr="misplaced"/>"#,
        r#"<Wrapper><Inputs><ExtRef intAddr="misplaced"/></Inputs></Wrapper>"#,
        r#"<Inputs><Wrapper><ExtRef intAddr="misplaced"/></Wrapper></Inputs>"#,
    ] {
        let source = document().replace("<DataSet name=", &format!("{misplaced}<DataSet name="));
        let error = EngineeringDocument::parse(
            source.as_bytes(),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            EngineeringLimits::default(),
        )
        .unwrap_err();
        assert_eq!(error.code, "SCL_OWNER");
        assert_eq!(
            &source[error.span.start..error.span.end],
            r#"<ExtRef intAddr="misplaced"/>"#
        );
    }
}

#[test]
fn client_ln_inputs_keep_their_source_and_explicit_non_server_destination() {
    let source = document().replace(
        "</IED>",
        r#"<AccessPoint name="alias"><ServerAt apName="AP1"/></AccessPoint></IED>"#,
    );
    let graph = EngineeringDocument::parse(
        source.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap();
    assert_eq!(graph.inputs.len(), 2);
    for input in &graph.inputs {
        assert_eq!(graph.owner(input.node), None);
        let InputOwner::Client(owner) = &input.owner else {
            panic!("invented server owner")
        };
        assert_eq!(
            (&*owner.ied, &*owner.access_point, &*owner.logical_node),
            ("TestIED", "AP1", "CXCBR1")
        );
        assert_eq!(graph.input_owner(input.node), Some(input.owner.clone()));
        assert!(input.owner.server().is_none());
        assert_eq!(input.owner.client(), Some(owner));
    }
    let bindings = graph
        .resolve_input_bindings(InputBindingLimits::default())
        .unwrap();
    assert!(bindings[0].is_none());
    let binding = bindings[1].as_ref().unwrap();
    assert_eq!(binding.source.access_point, "AP1");
    assert_eq!(binding.source.logical_device, "LD0");
    assert_eq!(binding.source.domain(), "TestIEDLD0");
    let publisher = graph
        .resolve_publisher_bindings(
            openiec61850_scl::engineering::PublisherBindingLimits::default(),
        )
        .unwrap();
    assert!(matches!(
        publisher[0],
        openiec61850_scl::engineering::PublisherInput::Unbound
    ));
    assert!(matches!(
        publisher[1],
        openiec61850_scl::engineering::PublisherInput::Publisher(_)
    ));
    assert_eq!(graph.original(), source.as_bytes());
    assert_eq!(graph.input_owner(usize::MAX), None);
}
#[test]
fn server_destination_stays_server_and_opaque_client_inputs_are_not_interpreted() {
    let source=document().replace("<DataSet name=", "<Inputs><ExtRef intAddr=\"server\"/></Inputs><DataSet name=")
        .replace("<Inputs><ExtRef intAddr=\"unbound\"/>","<Private type=\"opaque\"><Inputs><ExtRef intAddr=\"hidden\"/></Inputs></Private><Inputs><ExtRef intAddr=\"unbound\"/>");
    let graph = EngineeringDocument::parse(
        source.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap();
    assert_eq!(graph.inputs.len(), 3);
    let InputOwner::Server(owner) = &graph.inputs[0].owner else {
        panic!("lost server owner")
    };
    assert_eq!(owner.logical_device, "LD0");
    assert!(graph.inputs[0].owner.client().is_none());
    let hidden = graph
        .nodes
        .iter()
        .position(|node| node.attribute("intAddr") == Some("hidden"))
        .unwrap();
    assert!(graph.nodes[hidden].opaque);
    assert_eq!(graph.input_owner(hidden), None);
}
#[test]
fn nested_ied_cannot_supply_a_client_or_server_owner() {
    let source = document();
    let mut graph = EngineeringDocument::parse(
        source.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap();
    let ied = graph
        .nodes
        .iter()
        .position(|node| node.name == "IED")
        .unwrap();
    let header = graph
        .nodes
        .iter()
        .position(|node| node.name == "Header")
        .unwrap();
    let client = graph
        .nodes
        .iter()
        .position(|node| node.name == "LN")
        .unwrap();
    let server = graph
        .nodes
        .iter()
        .position(|node| node.name == "LN0")
        .unwrap();
    assert!(graph.input_owner(client).unwrap().client().is_some());
    assert!(graph.owner(server).is_some());
    graph.nodes[ied].parent = Some(header);
    assert_eq!(graph.input_owner(client), None);
    assert_eq!(graph.owner(server), None);
}

#[test]
fn invalid_nearest_ln_cannot_borrow_a_valid_outer_server_identity() {
    let source = document();
    let mut graph = EngineeringDocument::parse(
        source.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap();
    let client = graph
        .nodes
        .iter()
        .position(|node| node.name == "LN")
        .unwrap();
    let server = graph
        .nodes
        .iter()
        .position(|node| node.name == "LN0")
        .unwrap();
    graph.nodes[client].parent = Some(server);
    assert_eq!(graph.owner(client), None);
    assert_eq!(graph.input_owner(client), None);
    graph.nodes[client].parent = Some(client);
    assert_eq!(graph.owner(client), None);
    assert_eq!(graph.input_owner(client), None);
}
#[test]
fn declared_empty_duplicate_access_point_remains_visible_but_cannot_admit_a_source() {
    use openiec61850_scl::engineering::AccessPointLookupError;
    let source = document().replace(
        "</AccessPoint>",
        "</AccessPoint><AccessPoint name=\"AP1\"/>",
    );
    let graph = EngineeringDocument::parse(
        source.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap();
    assert_eq!(
        graph.access_point_index().resolve("TestIED", "AP1"),
        Err(AccessPointLookupError::Ambiguous)
    );
    assert_eq!(
        graph.access_point_index().resolve("TestIED", "missing"),
        Err(AccessPointLookupError::Missing)
    );
    let failure = graph
        .resolve_input_bindings(InputBindingLimits::default())
        .unwrap_err();
    assert_eq!(failure.code, "SCL_REFERENCE");
    assert_eq!(failure.span, graph.nodes[graph.inputs[1].node].span);
    assert!(
        failure
            .detail
            .contains("ambiguous external source access point")
    );
    assert!(
        graph
            .resolve_publisher_bindings(
                openiec61850_scl::engineering::PublisherBindingLimits::default()
            )
            .is_err()
    );
}
#[test]
fn access_point_index_separates_ieds_and_ignores_private_declarations() {
    let source=document().replace("</IED>","<Private type=\"ignored\"><AccessPoint name=\"AP1\"/></Private></IED><IED name=\"Other\"><AccessPoint name=\"AP1\"/></IED>");
    let graph = EngineeringDocument::parse(
        source.as_bytes(),
        DocumentKind::Scd,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap();
    let index = graph.access_point_index();
    let first = index.resolve("TestIED", "AP1").unwrap();
    let other = index.resolve("Other", "AP1").unwrap();
    assert_ne!(first, other);
    assert!(!graph.nodes[first].opaque);
    assert!(!graph.nodes[other].opaque);
    assert!(
        graph
            .resolve_input_bindings(InputBindingLimits::default())
            .unwrap()[1]
            .is_some()
    );
}
