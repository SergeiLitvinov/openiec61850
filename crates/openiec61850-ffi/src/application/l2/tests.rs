//! Library-owned synthetic SCL/frame contracts; physical capture/GUI acceptance remains external.
use super::*;
use crate::application::*;
use openiec61850_ethernet::{apdu::*, sampled_values::SampleSynchronization, *};
use std::ptr;
fn span(v: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: v.as_ptr(),
        length: v.len(),
    }
}
fn xml(goose: bool) -> String {
    let (kind, service, control) = if goose {
        (
            "GSE",
            "GOOSE",
            r#"<GSEControl name="sv" appID="stream" datSet="set" confRev="4294967295"/>"#,
        )
    } else {
        (
            "SMV",
            "SMV",
            r#"<SampledValueControl name="sv" smvID="stream" datSet="set" confRev="4294967295" nofASDU="2" smpRate="4000" smpMod="SmpPerSec" multicast="true"/>"#,
        )
    };
    format!(
        r#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="B" release="4"><Header id="library-numeric-profile"/>
<Communication><SubNetwork name="network"><ConnectedAP iedName="IED" apName="AP"><{kind} ldInst="LD" cbName="sv"><Address><P type="MAC-Address">01-0c-cd-04-00-01</P><P type="APPID">4001</P><P type="VLAN-ID">007</P></Address></{kind}></ConnectedAP></SubNetwork></Communication>
<IED name="IED"><AccessPoint name="AP"><Server><LDevice inst="LD"><LN0 lnClass="LLN0" inst="" lnType="node"><Inputs><ExtRef iedName="IED" ldInst="LD" lnClass="LLN0" doName="Amp" daName="value" serviceType="{service}" srcCBName="sv"/></Inputs><DataSet name="set"><FCDA ldInst="LD" lnClass="LLN0" doName="Amp" daName="value" fc="MX"/><FCDA ldInst="LD" lnClass="LLN0" doName="Amp" daName="q" fc="MX"/></DataSet>{control}</LN0></LDevice></Server></AccessPoint></IED>
<DataTypeTemplates><LNodeType id="node" lnClass="LLN0"><DO name="Amp" type="measurement"/></LNodeType><DOType id="measurement" cdc="MV"><DA name="value" bType="INT32" fc="MX"/><DA name="q" bType="Quality" fc="MX"/></DOType></DataTypeTemplates></SCL>"#
    )
}
fn plan(goose: bool) -> *mut OpenIec61850SclMulticastInputs {
    let xml = xml(goose);
    let row = 0;
    let mut plan = ptr::null_mut();
    let input = OpenIec61850SclMulticastInput {
        xml: span(xml.as_bytes()),
        kind: span(b"cid"),
        edition: 21,
        rows: &raw const row,
        row_count: 1,
        selections: ptr::null(),
        selection_count: 0,
        endpoint: 0,
    };
    assert_eq!(
        unsafe { openiec61850_scl_multicast_inputs_create(input, &raw mut plan) },
        0
    );
    plan
}
fn policy() -> OpenIec61850SclMulticastPolicy {
    OpenIec61850SclMulticastPolicy {
        interface_index: 7,
        has_source: 1,
        source: [2, 0, 0, 0, 0, 1],
        maximum_ttl_ms: 100,
        accept_simulation: 0,
        accept_needs_commissioning: 0,
        sample_count_wrap: 65536,
        accept_unsynchronized: 0,
        data_set_present: 1,
        sample_types: span(&[3, 10]),
    }
}
fn asdu(count: u16) -> SampledValuesAsdu<'static> {
    SampledValuesAsdu {
        stream_id: "stream",
        data_set: Some("IEDLD/LLN0$set"),
        sample_count: count,
        configuration_revision: u32::MAX,
        reference_time: None,
        synchronization: SampleSynchronization::Global,
        sample_rate: Some(4000),
        sample: &[0, 0, 0, 42, 0xf0, 0x12, 0x34, 0x56],
        sample_mode: Some(1),
    }
}
fn packet(values: &[SampledValuesAsdu<'_>], encoding: SvNumericEncoding) -> Vec<u8> {
    let mut apdu = [0; 1492];
    let n = encode_sampled_values_asdus_with_encoding(
        values,
        &mut apdu,
        ApduLimits::default(),
        encoding,
    )
    .unwrap();
    let mut payload = [0; 1500];
    let n = encode_application_pdu(
        ApplicationPdu {
            app_id: 0x4001,
            reserved_1: 0,
            reserved_2: 0,
            apdu: &apdu[..n],
        },
        &mut payload,
        1492,
    )
    .unwrap();
    let mut bytes = vec![0; 1522];
    let n = encode_ethernet_frame(
        EthernetFrame {
            destination: MacAddress::new([1, 12, 205, 4, 0, 1]),
            source: MacAddress::new([2, 0, 0, 0, 0, 1]),
            vlan: Some(VlanTag {
                priority: VlanPriority::new(0).unwrap(),
                drop_eligible: false,
                vlan_id: VlanId::new(7).unwrap(),
            }),
            ether_type: SAMPLED_VALUES_ETHERTYPE,
            payload: &payload[..n],
        },
        &mut bytes,
        EthernetLimits::default(),
    )
    .unwrap();
    bytes.truncate(n);
    bytes
}
#[derive(Default)]
struct DeliveryState {
    allow: bool,
    counts: Vec<u32>,
    invalid: bool,
    projection: *mut OpenIec61850SclSampleProjection,
    integer: i64,
}
unsafe extern "C" fn accept(
    context: *mut c_void,
    kind: u32,
    count: u32,
    bytes: *const u8,
    length: usize,
) -> u8 {
    let state = unsafe { &mut *context.cast::<DeliveryState>() };
    state.invalid |=
        kind != 2 || unsafe { std::slice::from_raw_parts(bytes, length) } != asdu(0).sample;
    if !state.projection.is_null() {
        let mut values = ptr::null_mut();
        let mut scalar = OpenIec61850ProjectedValue::default();
        let decoded = unsafe {
            openiec61850_scl_sample_projection_decode(
                state.projection,
                OpenIec61850Bytes {
                    data: bytes,
                    length,
                },
                &raw mut values,
            )
        };
        if decoded != 0 {
            state.invalid = true;
            return 0;
        }
        let read = unsafe { openiec61850_projected_values_get(values, 0, &raw mut scalar) };
        unsafe {
            openiec61850_projected_values_destroy(values);
        }
        state.invalid |= read != 0 || scalar.kind != 5;
        state.integer = scalar.integer;
    }
    if state.allow {
        state.counts.push(count);
        1
    } else {
        0
    }
}
fn feed(handle: *mut OpenIec61850L2Subscriber, frame: &[u8], state: &mut DeliveryState) -> i32 {
    unsafe {
        openiec61850_l2_subscriber_feed(
            handle,
            span(frame),
            7,
            0,
            Some(accept),
            ptr::from_mut(state).cast(),
        )
    }
}
#[test]
fn scl_sv_constructor_pins_profile_and_native_admission_preserves_counter_retries() {
    for (selector, encoding) in [
        (0, SvNumericEncoding::BerInteger),
        (1, SvNumericEncoding::FixedWidth),
        (2, SvNumericEncoding::FixedWidthMode8),
    ] {
        for count in [127, 128, 255, 256, 32767, 65535] {
            let plan = plan(false);
            let mut handle = ptr::null_mut();
            assert_eq!(
                unsafe {
                    openiec61850_l2_subscriber_create_from_scl_with_sv_encoding(
                        plan,
                        policy(),
                        selector,
                        0,
                        &raw mut handle,
                    )
                },
                0
            );
            // Handle owns copied engineering; no source XML/plan lifetime is needed for capture.
            unsafe {
                openiec61850_scl_multicast_inputs_destroy(plan);
            }
            let mut state = DeliveryState {
                allow: true,
                ..Default::default()
            };
            let wrong = if selector == 1 {
                SvNumericEncoding::BerInteger
            } else {
                SvNumericEncoding::FixedWidth
            };
            assert_ne!(feed(handle, &packet(&[asdu(count)], wrong), &mut state), 0);
            assert_eq!(
                feed(
                    handle,
                    &packet(
                        &[SampledValuesAsdu {
                            configuration_revision: 1,
                            ..asdu(count)
                        }],
                        encoding
                    ),
                    &mut state
                ),
                0
            );
            assert_eq!(state.counts, Vec::<u32>::new());
            state.allow = false;
            assert_eq!(
                feed(handle, &packet(&[asdu(count)], encoding), &mut state),
                0
            );
            state.allow = true;
            assert_eq!(
                feed(
                    handle,
                    &packet(&[asdu(count), asdu(count.wrapping_add(1))], encoding),
                    &mut state
                ),
                0
            );
            assert_eq!(
                state.counts,
                [u32::from(count), u32::from(count.wrapping_add(1))]
            );
            assert!(!state.invalid);
            unsafe {
                openiec61850_l2_subscriber_destroy(handle);
            }
        }
    }
}
#[test]
fn unknown_sv_selectors_and_goose_options_preserve_output_and_legacy_ber_constructor() {
    let sv = plan(false);
    let goose = plan(true);
    let mut legacy = ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_l2_subscriber_create_from_scl(sv, policy(), 0, &raw mut legacy) },
        0
    );
    let mut sentinel = legacy;
    for selector in [3, u32::MAX] {
        assert_eq!(
            unsafe {
                openiec61850_l2_subscriber_create_from_scl_with_sv_encoding(
                    sv,
                    policy(),
                    selector,
                    0,
                    &raw mut sentinel,
                )
            },
            1
        );
        assert_eq!(sentinel, legacy);
    }
    for selector in [0, 1, 2] {
        assert_eq!(
            unsafe {
                openiec61850_l2_subscriber_create_from_scl_with_sv_encoding(
                    goose,
                    policy(),
                    selector,
                    0,
                    &raw mut sentinel,
                )
            },
            1
        );
        assert_eq!(sentinel, legacy);
    }
    let mut state = DeliveryState {
        allow: true,
        ..Default::default()
    };
    assert_eq!(
        feed(
            legacy,
            &packet(&[asdu(65535), asdu(0)], SvNumericEncoding::BerInteger),
            &mut state
        ),
        0
    );
    assert_eq!(state.counts, [65535, 0]);
    unsafe {
        openiec61850_l2_subscriber_destroy(legacy);
        openiec61850_scl_multicast_inputs_destroy(sv);
        openiec61850_scl_multicast_inputs_destroy(goose);
    }
}
#[test]
fn direct_sv_constructor_supports_fixed_and_rejects_goose_sv_option_without_publishing() {
    let config = OpenIec61850L2Config {
        protocol: 2,
        destination: [1, 12, 205, 4, 0, 1],
        app_id: 0x4001,
        vlan_id: 7,
        revision: u32::MAX,
        interface_index: 7,
        identifier: span(b"stream"),
        data_set: span(b"IEDLD/LLN0$set"),
        entries: 0,
        maximum_ttl_ms: 0,
        sample_count_wrap: 65536,
        sample_types: span(&[3, 10]),
    };
    let mut handle = ptr::null_mut();
    assert_eq!(
        unsafe {
            openiec61850_l2_subscriber_create_with_sv_encoding(config, 1, 0, &raw mut handle)
        },
        0
    );
    let mut state = DeliveryState {
        allow: true,
        ..Default::default()
    };
    assert_eq!(
        feed(
            handle,
            &packet(&[asdu(128)], SvNumericEncoding::FixedWidth),
            &mut state
        ),
        0
    );
    assert_eq!(state.counts, [128]);
    let mut sentinel = handle;
    for config in [
        OpenIec61850L2Config {
            protocol: 1,
            ..config
        },
        config,
    ] {
        assert_eq!(
            unsafe {
                openiec61850_l2_subscriber_create_with_sv_encoding(config, 99, 0, &raw mut sentinel)
            },
            1
        );
        assert_eq!(sentinel, handle);
    }
    assert_eq!(
        unsafe {
            openiec61850_l2_subscriber_create_with_sv_encoding(
                OpenIec61850L2Config {
                    protocol: 1,
                    ..config
                },
                0,
                0,
                &raw mut sentinel,
            )
        },
        1
    );
    assert_eq!(sentinel, handle);
    unsafe {
        openiec61850_l2_subscriber_destroy(handle);
    }
}
#[test]
fn fixed_scl_subscriber_composes_existing_full_column_raw_layout_and_selected_int32_projection() {
    use openiec61850_mms::variable_access::type_description::{
        TypeDescription as T, TypeLimits, encode_type,
    };
    let plan = plan(false);
    let mut schemas = Vec::new();
    for schema in [T::Integer(32), T::BitString(32)] {
        let mut bytes = Vec::new();
        encode_type(&schema, TypeLimits::default(), &mut bytes).unwrap();
        schemas.push(bytes);
    }
    let schemas: Vec<_> = schemas.iter().map(|s| span(s)).collect();
    let mapping = [
        OpenIec61850SampleMapping { kind: 0, value: 0 },
        OpenIec61850SampleMapping { kind: 0, value: 1 },
    ];
    let mut projection = ptr::null_mut();
    assert_eq!(
        unsafe {
            openiec61850_scl_sample_projection_create(
                plan,
                schemas.as_ptr(),
                2,
                span(&[3, 10]),
                mapping.as_ptr(),
                2,
                &raw mut projection,
            )
        },
        0
    );
    let mut subscriber = ptr::null_mut();
    assert_eq!(
        unsafe {
            openiec61850_l2_subscriber_create_from_scl_with_sv_encoding(
                plan,
                policy(),
                1,
                0,
                &raw mut subscriber,
            )
        },
        0
    );
    unsafe {
        openiec61850_scl_multicast_inputs_destroy(plan);
    }
    let mut state = DeliveryState {
        allow: true,
        projection,
        ..Default::default()
    };
    assert_eq!(
        feed(
            subscriber,
            &packet(&[asdu(128)], SvNumericEncoding::FixedWidth),
            &mut state
        ),
        0
    );
    assert_eq!(state.integer, 42);
    assert_eq!(state.counts, [128]);
    assert!(!state.invalid);
    unsafe {
        openiec61850_l2_subscriber_destroy(subscriber);
        openiec61850_scl_sample_projection_destroy(projection);
    }
}
