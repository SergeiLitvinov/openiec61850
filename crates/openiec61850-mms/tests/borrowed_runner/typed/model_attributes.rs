//! Protected schema replies through the same caller-buffer server/client association.
use super::*;
use openiec61850_mms::{server::*, variable_access::type_description::*};
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one handshake verifies response preflight, successful same-ID dispatch and exact schemas across invoke-ID widths"
)]
fn schema_dispatch_preflights_capacity_and_retains_original_invoke_metadata() {
    struct Policy<'a>(&'a core::cell::Cell<usize>);
    impl CallerMmsModelDirectoryPolicy for Policy<'_> {
        fn authorize_variable_attributes(
            &mut self,
            request: CallerMmsVariableAttributesAccess<'_>,
        ) -> bool {
            assert_eq!(request.request.association, 7);
            assert!(!request.attributes.deletable);
            self.0.set(self.0.get() + 1);
            true
        }
    }
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let name = ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id: b"x",
    };
    let schema = BorrowedTypeDescription::Integer(16);
    let mut bytes = [0x85, 1, 1, 0x55];
    let mut rows = [CallerMmsVariable::new(
        name,
        CallerMmsValue::attach(
            &mut bytes,
            3,
            Some(BorrowedType::from_node(&schema)),
            DataLimits::default(),
            TypeLimits::default(),
        )
        .unwrap(),
        true,
    )];
    let model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let calls = core::cell::Cell::new(0);
    let mut policy = Policy(&calls);
    let mut handler = |request: BorrowedServerRequest<'_>, output: &mut [u8]| {
        let BorrowedMmsRequest::GetVariableAccessAttributes {
            name,
            limits: types,
        } = request.value
        else {
            return Err(CallerMmsVariableAttributesError::NotFound);
        };
        model.encode_variable_attributes_authorized_into(
            CallerMmsVariableAttributesRequest {
                invoke_id: request.invoke_id,
                name,
                association: 7,
            },
            CallerMmsVariableAttributesLimits {
                types,
                max_response_bytes: 64,
            },
            &mut policy,
            output,
        )
    };
    let mut adapter = CallerMmsServiceAdapter::new(&mut handler, ServerServiceLimits::default());
    let mut operations = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new(left, &mut operations).unwrap();
    for (index, id) in [127, 128, u32::MAX].into_iter().enumerate() {
        client
            .queue::<Infallible>(
                id,
                50,
                BorrowedMmsRequest::GetVariableAccessAttributes {
                    name,
                    limits: TypeLimits::default(),
                },
                VariableAccessLimits::default(),
            )
            .unwrap();
        let mut wire = drain_acse(client.acse_mut(), 1);
        assert!(matches!(
            super::super::event(&mut right, &mut wire),
            BorrowedMmsEvent::Data(_)
        ));
        assert!(
            right
                .dispatch_received_pdu::<Infallible, _>(&mut [0; 1], &mut adapter)
                .is_err()
        );
        assert_eq!(calls.get(), index);
        assert_eq!(
            client.pending_operation(id),
            Some(MmsOperation::GetVariableAccessAttributes)
        );
        right
            .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut adapter)
            .unwrap();
        assert_eq!(calls.get(), index + 1);
        let mut wire = drain(&mut right, 1);
        assert!(matches!(
            super::typed_event(&mut client, &mut wire),
            BorrowedMmsEvent::Data(_)
        ));
        let response = client
            .accept_response::<Infallible>(1, MmsResponseLimits::default())
            .unwrap();
        assert_eq!(response.invoke_id, id);
        let BorrowedMmsResponseValue::VariableAccessAttributes(attributes) = response.value else {
            panic!("metadata")
        };
        assert_eq!(attributes.description.node(), schema);
        assert!(!attributes.deletable);
        assert_eq!(client.pending_count(), 0);
    }
}
