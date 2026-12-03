fn main() {
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    println!("cargo:rerun-if-env-changed=OPENIEC61850_LAB_SV_ASDUS");
    let default_asdus = if cfg!(feature = "sv-multi-asdu") {
        2
    } else {
        1
    };
    let asdus = std::env::var("OPENIEC61850_LAB_SV_ASDUS").map_or(default_asdus, |value| {
        value
            .parse::<u16>()
            .expect("OPENIEC61850_LAB_SV_ASDUS must be an integer")
    });
    assert!(
        (1..=8).contains(&asdus),
        "OPENIEC61850_LAB_SV_ASDUS must be 1..=8"
    );
    println!("cargo:rerun-if-env-changed=OPENIEC61850_LAB_SV_HZ");
    let rate = std::env::var("OPENIEC61850_LAB_SV_HZ").map_or(100, |value| {
        value
            .parse::<u16>()
            .expect("OPENIEC61850_LAB_SV_HZ must be an integer")
    });
    assert!(
        rate >= asdus,
        "SV sample rate must be at least the batch size"
    );
    assert!(
        rate == 100 || (cfg!(feature = "sv-tim2") && rate % asdus == 0),
        "Custom SV rates require sv-tim2 and an integral frame rate"
    );
    std::fs::write(
        out.join("sv_batch.rs"),
        format!("const ASDUS: u16 = {asdus};\npub const SAMPLE_HZ: u16 = {rate};\n"),
    )
    .unwrap();
    #[cfg(feature = "ied-flash")]
    let memory = include_bytes!("memory-ied-flash.x").as_slice();
    #[cfg(all(feature = "ied", not(feature = "ied-flash")))]
    let memory = include_bytes!("memory-ied.x").as_slice();
    #[cfg(not(feature = "ied"))]
    let memory = include_bytes!("memory-multicast.x").as_slice();
    #[cfg(feature = "cold-native")]
    let memory = std::str::from_utf8(memory).unwrap().replace("LENGTH = 1024K", "LENGTH = 256K");
    std::fs::write(out.join("memory.x"), memory).unwrap();
    println!("cargo:rustc-link-search={}", out.display());
    println!("cargo:rustc-link-arg=-Tlink.x");
    println!("cargo:rerun-if-changed=memory-multicast.x");
    println!("cargo:rerun-if-changed=memory-ied.x");
    println!("cargo:rerun-if-changed=memory-ied-flash.x");
    #[cfg(feature = "ied")]
    generate_model(&out);
    #[cfg(any(feature = "ied", feature = "routed-lab"))]
    generate_network(&out);
}

#[cfg(feature = "ied")]
fn generate_model(out: &std::path::Path) {
    use openiec61850_scl::{
        generator::GeneratorLimits,
        model::DocumentKind,
        version::{CompatibilityPolicy, SclEdition},
    };
    use openiec61850_server::{fixed_model::CallerIedPlanLimits, scl_model::*};
    let plan = caller_ied_plan_from_document(
        include_bytes!("ied.icd"),
        SclCallerIedPlanRequest {
            kind: DocumentKind::Icd,
            policy: CompatibilityPolicy::Exact(SclEdition::Edition2_0),
            selection: SclServerSelection {
                ied_name: "F746",
                access_point_name: "A",
            },
            vendor: b"openiec61850",
            model: b"F746 lab",
            revision: b"1",
            build_limits: SclBuildLimits::default(),
            plan_limits: CallerIedPlanLimits::default(),
        },
        |name| {
            matches!(
                name,
                openiec61850_mms::variable_access::ObjectName::DomainSpecific {
                    domain_id: b"F746LD",
                    item_id: b"GGIO1$SP$Set$setVal",
                }
            )
        },
    )
    .expect("authored lab SCL model");
    std::fs::write(
        out.join("ied_model.rs"),
        plan.generate_rust_source(GeneratorLimits::default())
            .unwrap(),
    )
    .unwrap();
    println!("cargo:rerun-if-changed=ied.icd");
}

#[cfg(any(feature = "ied", feature = "routed-lab"))]
fn generate_network(out: &std::path::Path) {
    println!("cargo:rerun-if-env-changed=OPENIEC61850_BOARD_IPV4");
    let network =
        std::env::var("OPENIEC61850_BOARD_IPV4").unwrap_or_else(|_| "192.168.77.2/24".into());
    let (address, prefix) = network
        .split_once('/')
        .expect("board address must be IPv4/prefix");
    let address: std::net::Ipv4Addr = address.parse().expect("numeric board IPv4 address");
    let prefix: u8 = prefix.parse().expect("numeric IPv4 prefix");
    assert!((1..=30).contains(&prefix), "board prefix must be 1..30");
    let host = u32::from(address) & (u32::MAX >> prefix);
    assert!(
        !address.is_unspecified()
            && !address.is_loopback()
            && !address.is_multicast()
            && host != 0
            && host != (u32::MAX >> prefix),
        "board requires a unicast host address"
    );
    std::fs::write(
        out.join("ied_network.rs"),
        format!(
            "pub const ADDRESS: [u8;4] = {:?};\npub const PREFIX: u8 = {prefix};\n",
            address.octets()
        ),
    )
    .unwrap();
    #[cfg(feature = "sntp-lab")]
    {
        println!("cargo:rerun-if-env-changed=OPENIEC61850_SNTP_PEER");
        let peer: std::net::SocketAddrV4 = std::env::var("OPENIEC61850_SNTP_PEER")
            .unwrap_or_else(|_| "192.168.77.1:10123".into())
            .parse()
            .expect("numeric SNTP lab IPv4:port");
        #[cfg(feature="sntp-multi")]
        assert!(peer.port() <= u16::MAX - 2, "three SNTP ports must fit");
        let mask = u32::MAX >> prefix;
        let peer_host = u32::from(*peer.ip()) & mask;
        assert!(
            peer.port() != 0
                && *peer.ip() != address
                && !peer.ip().is_multicast()
                && !peer.ip().is_loopback()
                && u32::from(*peer.ip()) & !mask == u32::from(address) & !mask
                && peer_host != 0
                && peer_host != mask,
            "SNTP lab peer must be a different host on the board subnet"
        );
        std::fs::write(
            out.join("sntp_peer.rs"),
            format!(
                "pub const PEER: [u8; 4] = {:?};\npub const PORT: u16 = {};\n",
                peer.ip().octets(),
                peer.port(),
            ),
        )
        .unwrap();
    }
    #[cfg(feature = "routed-lab")]
    {
        println!("cargo:rerun-if-env-changed=OPENIEC61850_ROUTED_HOST_IPV4");
        let peer: std::net::Ipv4Addr = std::env::var("OPENIEC61850_ROUTED_HOST_IPV4")
            .unwrap_or_else(|_| "192.168.77.1".into())
            .parse()
            .expect("numeric routed lab host IPv4 address");
        #[cfg(feature="sntp-multi")]
        assert!(peer.port() <= u16::MAX - 2, "three SNTP ports must fit");
        let mask = u32::MAX >> prefix;
        let peer_host = u32::from(peer) & mask;
        assert!(
            peer != address
                && u32::from(peer) & !mask == u32::from(address) & !mask
                && peer_host != 0
                && peer_host != mask,
            "routed lab host must be on the same subnet"
        );
        std::fs::write(
            out.join("routed_host.rs"),
            format!("pub const HOST: [u8; 4] = {:?};\n", peer.octets()),
        )
        .unwrap();
    }
}
