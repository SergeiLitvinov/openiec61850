//! Intermediate source-array projection over complete, independently constructed MMS trees.
#![cfg(feature = "scl")]
use openiec61850_mms::{
    data::BorrowedData,
    ied::{
        scl_inputs::SclReportInputs,
        scl_values::{InputProjectionLimits, InputValueProjection},
    },
    runner::OwnedData as V,
    variable_access::type_description::{TypeComponent, TypeDescription as T},
};
use openiec61850_scl::{
    engineering::{
        EngineeringDocument, EngineeringLimits, InputArrayLocation as L, InputArraySelection,
        InputPathArraySelection as Choice, PublisherBinding, PublisherBindingLimits,
        PublisherInput,
    },
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};
fn xml() -> &'static str {
    include_str!("../../openiec61850-scl/tests/fixtures/v1/extref_arrays.cid")
}
fn graph(xml: &str) -> EngineeringDocument {
    EngineeringDocument::parse(
        xml.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap()
}
fn choices() -> [Choice; 3] {
    [
        Choice {
            input: 0,
            location: L::DataObject(1),
            index: 1,
        },
        Choice {
            input: 0,
            location: L::DataAttribute(0),
            index: 2,
        },
        Choice {
            input: 0,
            location: L::DataAttribute(1),
            index: 3,
        },
    ]
}
fn binding(graph: &EngineeringDocument, choices: &[Choice]) -> PublisherBinding {
    let PublisherInput::Publisher(binding) = graph
        .resolve_publisher_bindings_paths(PublisherBindingLimits::default(), choices)
        .unwrap()
        .remove(0)
    else {
        panic!("publisher")
    };
    binding
}
fn field(name: &str, description: T) -> TypeComponent {
    TypeComponent {
        name: Some(name.as_bytes().to_vec()),
        description,
    }
}
fn array(count: u32, element: T) -> T {
    T::Array {
        count,
        element: Box::new(element),
    }
}
fn schema() -> T {
    T::Structure(vec![field(
        "bank",
        array(
            2,
            T::Structure(vec![field("settings", array(3, settings()))]),
        ),
    )])
}
fn settings() -> T {
    T::Structure(vec![field(
        "values",
        array(
            4,
            T::Structure(vec![
                field("flag", T::Boolean),
                field("spare", T::Integer(32)),
            ]),
        ),
    )])
}
fn values() -> V {
    V::Structure(vec![V::Array(
        (0..2)
            .map(|i| {
                V::Structure(vec![V::Array(
                    (0..3)
                        .map(|j| {
                            V::Structure(vec![V::Array(
                                (0..4)
                                    .map(|k| {
                                        V::Structure(vec![
                                            V::Boolean(i == 1 && j == 2 && k == 3),
                                            V::Integer(100 * i + 10 * j + k),
                                        ])
                                    })
                                    .collect(),
                            )])
                        })
                        .collect(),
                )])
            })
            .collect(),
    )])
}
#[test]
fn terminal_sdo_array_in_whole_fc_member_is_selected_after_named_projection() {
    let source = xml().replace(r#" daName="settings.values.flag""#, "");
    let graph = graph(&source);
    let limits = PublisherBindingLimits::default();
    let ordinary = SclReportInputs::from_document(
        &graph,
        &[0],
        &[InputArraySelection { input: 0, index: 1 }],
        Some(1),
        limits,
    )
    .unwrap();
    let paths = SclReportInputs::from_document_paths(
        &graph,
        &[0],
        &[Choice {
            input: 0,
            location: L::DataObject(1),
            index: 1,
        }],
        Some(1),
        limits,
    )
    .unwrap();
    assert_eq!(ordinary.inputs(), paths.inputs());
    assert_eq!(ordinary.inputs()[0].projection, ["bank"]);
    let mut shallow = InputProjectionLimits::default();
    shallow.types.max_depth = 1;
    let diagnostic = InputValueProjection::new_detailed(ordinary.inputs(), &[T::Boolean], shallow)
        .err()
        .expect("terminal index also consumes a projection step");
    assert_eq!(
        diagnostic.reason,
        openiec61850_mms::ied::scl_values::ProjectionReason::Quota
    );
    let element = T::Structure(vec![field("flag", T::Boolean)]);
    let bank = |count| T::Structure(vec![field("bank", array(count, element.clone()))]);
    let mut inconsistent = ordinary.inputs()[0].clone();
    inconsistent.payload_array_index = Some(0);
    assert!(
        InputValueProjection::new(
            &[inconsistent],
            &[bank(2)],
            InputProjectionLimits::default(),
        )
        .is_err()
    );
    let mut missing_count = ordinary.inputs()[0].clone();
    missing_count.payload_array_index = None;
    assert!(
        InputValueProjection::new(
            &[missing_count],
            &[T::Structure(vec![field("bank", element.clone())])],
            InputProjectionLimits::default(),
        )
        .is_err()
    );
    assert!(
        InputValueProjection::new(
            ordinary.inputs(),
            &[bank(3)],
            InputProjectionLimits::default(),
        )
        .is_err()
    );
    let projection = InputValueProjection::new(
        ordinary.inputs(),
        &[bank(2)],
        InputProjectionLimits::default(),
    )
    .unwrap();
    let value = V::Structure(vec![V::Array(vec![
        V::Structure(vec![V::Boolean(false)]),
        V::Structure(vec![V::Boolean(true)]),
    ])]);
    let values = [value];
    let result = projection.project_owned(&values).unwrap();
    let BorrowedData::Structure(selected) = result[0] else {
        panic!("expected selected SDO");
    };
    assert_eq!(selected.iter().next().unwrap(), BorrowedData::Boolean(true));
}

#[test]
fn ordinary_report_plan_projects_nested_sdo_by_name_from_a_whole_fc_member() {
    let source = xml()
        .replace(r#" count="2""#, "")
        .replace(r#" count="3""#, "")
        .replace(r#" count="4""#, "");
    let graph = graph(&source);
    let plan = SclReportInputs::from_document(
        &graph,
        &[0],
        &[],
        Some(1),
        PublisherBindingLimits::default(),
    )
    .unwrap();
    assert_eq!(
        plan.inputs()[0].projection,
        ["bank", "settings", "values", "flag"]
    );
    let schema = T::Structure(vec![
        field("unused", T::Boolean),
        field(
            "bank",
            T::Structure(vec![field(
                "settings",
                T::Structure(vec![field(
                    "values",
                    T::Structure(vec![
                        field("spare", T::Integer(32)),
                        field("flag", T::Boolean),
                    ]),
                )]),
            )]),
        ),
    ]);
    let value = V::Structure(vec![
        V::Boolean(false),
        V::Structure(vec![V::Structure(vec![V::Structure(vec![
            V::Integer(9),
            V::Boolean(true),
        ])])]),
    ]);
    let projection =
        InputValueProjection::new(plan.inputs(), &[schema], InputProjectionLimits::default())
            .unwrap();
    assert_eq!(
        projection.project_owned(&[value]).unwrap(),
        [BorrowedData::Boolean(true)]
    );
}

#[test]
fn do_da_bda_indices_are_interleaved_with_component_steps_and_preserve_source() {
    let graph = graph(xml());
    let binding = binding(&graph, &choices());
    let projection =
        InputValueProjection::new(&[binding], &[schema()], InputProjectionLimits::default())
            .unwrap();
    let value = values();
    let before = value.clone();
    assert_eq!(
        projection
            .project_owned(std::slice::from_ref(&value))
            .unwrap(),
        [BorrowedData::Boolean(true)]
    );
    assert_eq!(value, before);
    let plan = SclReportInputs::from_document_paths(
        &graph,
        &[0],
        &choices(),
        Some(1),
        PublisherBindingLimits::default(),
    )
    .unwrap();
    assert_eq!(plan.inputs()[0].projection_arrays.len(), 3);
    assert_eq!(plan.members(), 1);
}
#[test]
fn root_selected_by_indexed_fcda_is_used_once_while_nested_array_is_selected() {
    let xml = xml()
        .replace(
            "name=\"bank\" type=\"bank\" count=\"2\"",
            "name=\"bank\" type=\"bank\"",
        )
        .replace(
            "doName=\"Mod\" fc=",
            "doName=\"Mod.bank\" daName=\"settings\" ix=\"2\" fc=",
        );
    let graph = graph(&xml);
    let binding = binding(&graph, &choices()[1..]);
    assert_eq!(binding.indexed_array_count, Some(3));
    let projection =
        InputValueProjection::new(&[binding], &[settings()], InputProjectionLimits::default())
            .unwrap();
    let value = V::Structure(vec![V::Array(
        (0..4)
            .map(|i| V::Structure(vec![V::Boolean(i == 3), V::Integer(i)]))
            .collect(),
    )]);
    assert_eq!(
        projection.project_owned(&[value]).unwrap(),
        [BorrowedData::Boolean(true)]
    );
    let plan = SclReportInputs::from_document_paths(
        &graph,
        &[0],
        &choices()[1..],
        Some(1),
        PublisherBindingLimits::default(),
    )
    .unwrap();
    assert_eq!(plan.inputs()[0].indexed_array_count, Some(3));
}
#[test]
fn entire_column_schema_and_values_are_validated_including_unselected_siblings() {
    let binding = binding(&graph(xml()), &choices());
    let mut wrong = binding.clone();
    wrong.projection_arrays[0].count = 3;
    assert!(
        InputValueProjection::new(&[wrong], &[schema()], InputProjectionLimits::default()).is_err()
    );
    let mut wrong = binding.clone();
    wrong.projection_arrays.swap(0, 1);
    assert!(
        InputValueProjection::new(&[wrong], &[schema()], InputProjectionLimits::default()).is_err()
    );
    let mut wrong = binding.clone();
    wrong.projection_arrays[0].before_component = 99;
    assert!(
        InputValueProjection::new(&[wrong], &[schema()], InputProjectionLimits::default()).is_err()
    );
    let projection =
        InputValueProjection::new(&[binding], &[schema()], InputProjectionLimits::default())
            .unwrap();
    let mut bad = values();
    let V::Structure(root) = &mut bad else {
        panic!()
    };
    let V::Array(banks) = &mut root[0] else {
        panic!()
    };
    banks[0] = V::Boolean(false); // Entirely outside the selected bank.
    assert!(projection.project_owned(&[bad]).is_err());
}

#[test]
fn terminal_array_choice_follows_nested_arrays_and_can_remain_whole() {
    let xml = xml()
        .replace(
            "name=\"bank\" type=\"bank\" count=\"2\"",
            "name=\"bank\" type=\"bank\"",
        )
        .replace(
            "name=\"flag\" bType=\"BOOLEAN\"",
            "name=\"flag\" bType=\"BOOLEAN\" count=\"2\"",
        )
        .replace(
            "doName=\"Mod\" fc=",
            "doName=\"Mod.bank\" daName=\"settings\" ix=\"2\" fc=",
        );
    let graph = graph(&xml);
    let mut selected = choices()[1..].to_vec();
    selected.push(Choice {
        input: 0,
        location: L::DataAttribute(2),
        index: 1,
    });
    let schema = T::Structure(vec![field(
        "values",
        array(
            4,
            T::Structure(vec![
                field("flag", array(2, T::Boolean)),
                field("spare", T::Integer(32)),
            ]),
        ),
    )]);
    let values = [V::Structure(vec![V::Array(
        (0..4)
            .map(|i| {
                V::Structure(vec![
                    V::Array(vec![V::Boolean(false), V::Boolean(i == 3)]),
                    V::Integer(i),
                ])
            })
            .collect(),
    )])];
    let plan = InputValueProjection::new(
        &[binding(&graph, &selected)],
        std::slice::from_ref(&schema),
        InputProjectionLimits::default(),
    )
    .unwrap();
    assert_eq!(
        plan.project_owned(&values).unwrap(),
        [BorrowedData::Boolean(true)]
    );
    let plan = InputValueProjection::new(
        &[binding(&graph, &selected[..2])],
        &[schema],
        InputProjectionLimits::default(),
    )
    .unwrap();
    let output = plan.project_owned(&values).unwrap();
    let BorrowedData::Array(elements) = output[0] else {
        panic!("whole terminal array")
    };
    assert_eq!(
        elements.iter().collect::<Vec<_>>(),
        [BorrowedData::Boolean(false), BorrowedData::Boolean(true)]
    );
}
