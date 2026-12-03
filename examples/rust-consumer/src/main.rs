use openiec61850_mms::{
    IedClient,
    data::Data,
    data_reference::DataReference,
    ied::IedClientConfig,
    runner::OwnedData,
    variable_access::{AccessResult, ObjectName, VariableSpecification},
};
use openiec61850_platform::{NeverCancel, OperationContext, SystemMonotonicClock};
use openiec61850_scl::{
    instance_model::{InstanceLimits, generate},
    model::DocumentKind,
    runtime::RuntimeLimits,
    type_model::TypeModelLimits,
    version::{CompatibilityPolicy, SclEdition},
};
use openiec61850_server::{
    fixed_model::FixedModelLimits,
    scl_model::{SclServerSelection, fixed_model_from_instances},
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let instances = generate(
        include_bytes!("../../../crates/openiec61850-server/examples/fixtures/demo.icd"),
        DocumentKind::Icd,
        CompatibilityPolicy::Exact(SclEdition::Edition2_0),
        RuntimeLimits::default(),
        TypeModelLimits::default(),
        InstanceLimits::default(),
    )?;
    let model = fixed_model_from_instances(
        &instances,
        SclServerSelection {
            ied_name: "DemoIED",
            access_point_name: "AP1",
        },
        b"open-libiec61850",
        b"release-consumer",
        b"1",
        FixedModelLimits::default(),
    )?;
    let selection = VariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: b"DemoIEDLD0",
            item_id: b"LLN0$CF$Cfg$setVal",
        },
        alternate_access: None,
    };
    assert_eq!(
        model.read_local(&selection),
        AccessResult::Success(Data::Boolean(false))
    );
    if let Some(address) = std::env::args().nth(1) {
        let address: std::net::SocketAddr = address.parse()?;
        if !address.ip().is_loopback() {
            return Err("release smoke test requires a loopback IED".into());
        }
        let clock = SystemMonotonicClock::new();
        let context = OperationContext::new(5_000, &clock, &NeverCancel);
        let mut client =
            IedClient::connect_unsecured_blocking(address, IedClientConfig::default(), context)?;
        let reference = DataReference::parse("TestIEDLD0/LLN0.Mod.stVal", "ST".parse()?, 256)?;
        assert_eq!(
            client.blocking().read_value(&reference, context)?,
            OwnedData::Boolean(false)
        );
        client.blocking().close(context)?;
    }
    Ok(())
}
