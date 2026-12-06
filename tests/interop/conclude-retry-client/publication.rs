// SPDX-License-Identifier: MIT OR Apache-2.0
use iec61850_mms::mms::{
    client::BlockingMmsClient,
    pdu::{
        MmsData as V, ObjectName,
        information_report::{VariableAccessSpec, decode_information_report},
    },
};
use std::time::Duration;
const D: &str = "LD";

fn receive(c: &mut BlockingMmsClient) -> Vec<V> {
    let pdu = c
        .recv_unconfirmed_pdu_with_timeout(Duration::from_secs(3))
        .unwrap()
        .expect("missing report");
    let r = decode_information_report(&pdu).unwrap();
    assert!(
        matches!(r.variable_access_spec,VariableAccessSpec::VariableListName(ObjectName::VmdSpecific(n)) if n=="RPT")
    );
    r.list_of_access_result
}
fn bits(padding: u8, data: &[u8]) -> V {
    V::BitString {
        padding,
        data: data.to_vec(),
    }
}
use iec61850_mms::{
    ClientError,
    mms::pdu::{
        AccessResult, DefineNamedVariableEntry as Member, ErrorClass, ObjectClass,
        TypeSpecification as T,
    },
};
type C = BlockingMmsClient;
fn sync(message: String) {
    println!("{message}");
    let mut ack = String::new();
    assert!(std::io::stdin().read_line(&mut ack).unwrap() > 0 && ack.trim().is_empty());
}
fn members(c: &mut C, set: &str, items: &[&str]) {
    let list = c.get_named_variable_list_attributes(D, set).unwrap();
    assert!(list.mms_deletable);
    assert_eq!(list.list_of_variable.len(), items.len());
    for (entry, item) in list.list_of_variable.iter().zip(items) {
        assert_eq!(
            entry.name,
            ObjectName::DomainSpecific {
                domain_id: D.into(),
                item_id: (*item).into()
            }
        );
        assert!(entry.alt_access.is_none());
    }
}
const LIVE: &str = "GGIO1$ST$live";
const LIST: &str = "LLN0$live";
const OVERLAP: &str = "LLN0$overlap";
fn selections(c: &mut C) {
    use iec61850_mms::mms::pdu::AlternateAccess;
    for (list, indices) in [(LIST, [2, 0]), (OVERLAP, [2, 2])] {
        let entries = indices
            .into_iter()
            .map(|index| {
                let mut entry = Member::domain(D, LIVE);
                entry.alt_access = Some(AlternateAccess::index(index));
                entry
            })
            .collect();
        c.define_named_variable_list(D, list, entries).unwrap();
    }
}
fn selected(c: &mut C, phase: i64, allowed: bool) {
    use iec61850_mms::mms::pdu::WriteOutcome;
    let array = |a, b| V::Array(vec![V::Integer(a), V::Integer(2), V::Integer(b)]);
    assert_eq!(c.read(D, LIVE).unwrap(), array(1, 3));
    let denied = |err: ClientError| {
        assert!(
            matches!(
                err,
                ClientError::ServiceError {
                    error_class: ErrorClass::Access(3),
                    ..
                }
            ),
            "{err:?}"
        )
    };
    let result = c.write_named_variable_list_values(
        D,
        LIST,
        vec![V::Integer(30 + phase), V::Integer(10 + phase)],
    );
    let (a, b) = if allowed {
        assert_eq!(
            result.unwrap(),
            [WriteOutcome::Success, WriteOutcome::Success]
        );
        (10 + phase, 30 + phase)
    } else {
        denied(result.unwrap_err());
        (1, 3)
    };
    assert_eq!(c.read(D, LIVE).unwrap(), array(a, b));
    denied(
        c.write_named_variable_list_values(D, OVERLAP, vec![V::Integer(90), V::Integer(91)])
            .unwrap_err(),
    );
    assert_eq!(c.read(D, LIVE).unwrap(), array(a, b));
    assert_eq!(
        c.read_named_variable_list_values(D, LIST).unwrap(),
        [
            AccessResult::Success(V::Integer(b)),
            AccessResult::Success(V::Integer(a))
        ]
    );
}
fn model(c: &mut C) {
    let enabled = !std::env::args().any(|v| v == "--default-selection");
    let item = "GGIO1$ST$value";
    let set = "LLN0$set";
    let entries = || vec![Member::domain(D, item)];
    c.define_named_variable_list(D, set, entries()).unwrap();
    selections(c);
    for (i, (schema, value)) in [
        (T::Boolean, V::Boolean(true)),
        (T::Integer { width_bits: 16 }, V::Integer(7)),
        (T::Boolean, V::Boolean(false)),
        (T::Integer { width_bits: 32 }, V::Integer(-9)),
    ]
    .into_iter()
    .enumerate()
    {
        selected(c, i as i64 + 1, enabled && i != 1);
        if i == 1 {
            for error in [
                c.write(D, item, V::Integer(99)).unwrap_err(),
                c.define_named_variable_list(D, "LLN0$denied", entries())
                    .unwrap_err(),
                c.delete_named_variable_list(D, set).unwrap_err(),
            ] {
                assert!(
                    matches!(
                        error,
                        ClientError::ServiceError {
                            error_class: ErrorClass::Access(3),
                            ..
                        }
                    ),
                    "{error:?}"
                );
            }
        }
        let (mut domains, more) = c.get_name_list(ObjectClass::Domain, None, None).unwrap();
        domains.sort();
        assert!(!more);
        assert_eq!(domains, if i == 3 { vec![D, "LD2"] } else { vec![D] });
        let (mut vars, more) = c
            .get_name_list(ObjectClass::NamedVariable, Some(D), None)
            .unwrap();
        vars.sort();
        assert!(!more);
        assert_eq!(
            vars,
            match i {
                0 => vec!["GGIO1$ST$array", LIVE, item],
                1 => vec!["GGIO1$ST$extra", LIVE, item],
                _ => vec![LIVE, item],
            }
        );
        assert_eq!(c.get_variable_access_attributes(D, item).unwrap(), schema);
        assert_eq!(c.read(D, item).unwrap(), value);
        members(c, set, &[item]);
        assert_eq!(
            c.read_named_variable_list_values(D, set).unwrap(),
            [AccessResult::Success(value)]
        );
        sync(format!(
            "CLIENT PHASE {} PASS domains={} variables={}",
            i + 1,
            domains.len(),
            vars.len()
        ));
    }
}
const A: &str = "GGIO1$ST$a";
const B: &str = "GGIO1$ST$b";
const N: [&str; 2] = ["first", "second"];
fn mode(m: char) {
    sync(format!("CLIENT MODE {m}"))
}
fn define(c: &mut C, i: usize) {
    let items = if i == 0 { [A, B] } else { [B, A] };
    let set = format!("LLN0${}", N[i]);
    c.define_named_variable_list(
        D,
        &set,
        items.iter().map(|v| Member::domain(D, *v)).collect(),
    )
    .unwrap();
    members(c, &set, &items);
}
fn field(c: &mut C, i: usize, key: &str, v: V) -> Result<(), ClientError> {
    c.write(D, &format!("LLN0$BR${}${key}", N[i]), v)
}
fn enable(c: &mut C, i: usize, on: bool) {
    field(c, i, "RptEna", V::Boolean(on)).unwrap()
}
fn purge(c: &mut C, i: usize) {
    field(c, i, "PurgeBuf", V::Boolean(true)).unwrap();
    enable(c, i, true)
}
fn pair(c: &mut C, n: u64) -> [Vec<V>; 2] {
    mode('c');
    let mut reports = [receive(c), receive(c)];
    if reports[0][0] == V::VisibleString("group-second".into()) {
        reports.swap(0, 1)
    }
    for (i, r) in reports.iter().enumerate() {
        check_report(r, i, n, false);
    }
    reports
}
fn check_report(r: &[V], i: usize, n: u64, recovery: bool) -> u64 {
    let V::BinaryTime(t) = &r[3] else {
        panic!("missing timestamp")
    };
    assert_eq!(t.len(), 6);
    let ms = u32::from_be_bytes(t[..4].try_into().unwrap());
    assert!(ms < 86400000);
    let day = u16::from_be_bytes(t[4..].try_into().unwrap());
    let mut expected = vec![
        V::VisibleString(format!("group-{}", N[i])),
        bits(6, &[0x7b, 0x80]),
        V::Unsigned(if recovery || i == 0 { n } else { 0 }),
        r[3].clone(),
        V::VisibleString(format!("LD/LLN0${}", N[i])),
        V::Boolean(false),
        V::OctetString(([11, 101][i] + n).to_be_bytes().to_vec()),
        V::Unsigned([3, 9][i]),
    ];
    if recovery && n >= 24 {
        expected.extend([
            bits(6, &[192]),
            V::Boolean(false),
            V::Boolean(false),
            bits(2, &[8]),
            bits(2, &[8]),
        ]);
    } else {
        expected.extend([
            bits(6, &[128 >> i]),
            V::Boolean(!recovery || n % 2 == 0),
            bits(2, &[64]),
        ]);
    }
    assert_eq!(r, expected.as_slice());
    u64::from(day) * 86400000 + u64::from(ms)
}
fn recovery(mut c: C, port: u16) {
    setup(&mut c);
    mode('h');
    for n in 0..24 {
        c.write(D, A, V::Boolean(n % 2 == 0)).unwrap();
    }
    mode('d');
    mode('q');
    assert!(
        c.recv_unconfirmed_pdu_with_timeout(Duration::from_millis(10))
            .unwrap()
            .is_none()
    );
    drop(c);
    mode('n');
    let mut c = C::new().unwrap();
    c.connect("127.0.0.1", port).unwrap();
    mode('m');
    assert_eq!(c.read(D, A).unwrap(), V::Boolean(false));
    for (i, m) in ['a', 'b'].into_iter().enumerate() {
        mode(m);
        let V::Structure(fields) = c.read(D, &format!("LLN0$BR${}", N[i])).unwrap() else {
            panic!("missing BRCB")
        };
        assert_eq!(fields[1], V::Boolean(false));
        field(&mut c, i, "EntryID", V::OctetString(vec![0; 8])).unwrap();
        enable(&mut c, i, true);
    }
    mode('t');
    mode('c');
    let mut counts = [0; 2];
    let mut start = [None; 2];
    for _ in 0..52 {
        let r = receive(&mut c);
        let i = usize::from(r[0] == V::VisibleString("group-second".into()));
        let n = counts[i];
        assert!(n < 26);
        let time = check_report(&r, i, n, true);
        assert_eq!(time, *start[i].get_or_insert(time) + n);
        counts[i] += 1;
    }
    assert_eq!(counts, [26, 26]);
    assert!(
        c.recv_unconfirmed_pdu_with_timeout(Duration::from_millis(100))
            .unwrap()
            .is_none()
    );
    println!(
        "INDEPENDENT RECOVERY PASS first=26 second=26 pressure=1 reconnect=1 frozen=1 order=1 stale=1 offline=1"
    );
}
fn setup(c: &mut C) {
    mode('m');
    define(c, 0);
    define(c, 1);
    for (i, m) in ['a', 'b'].into_iter().enumerate() {
        mode(m);
        field(c, i, "ResvTms", V::Integer(60)).unwrap();
        purge(c, i);
    }
    mode('p');
}
fn group(c: &mut C) {
    setup(c);
    c.write(D, A, V::Boolean(true)).unwrap();
    mode('m');
    c.write(D, A, V::Boolean(false)).unwrap();
    let first = pair(c, 0);
    mode('m');
    assert_eq!(
        c.delete_named_variable_list(D, "LLN0$second").unwrap(),
        (1, 1)
    );
    define(c, 1);
    mode('g');
    assert!(matches!(
        c.write(D, A, V::Boolean(true)),
        Err(ClientError::ServiceError {
            error_class: ErrorClass::Access(3),
            ..
        })
    ));
    mode('m');
    assert_eq!(c.read(D, A).unwrap(), V::Boolean(false));
    mode('b');
    enable(c, 1, false);
    purge(c, 1);
    mode('r');
    c.write(D, A, V::Boolean(true)).unwrap();
    let mut next = pair(c, 1);
    mode('a');
    enable(c, 0, false);
    field(c, 0, "EntryID", first[0][6].clone()).unwrap();
    enable(c, 0, true);
    mode('b');
    enable(c, 1, false);
    assert!(matches!(
        field(c, 1, "EntryID", first[0][6].clone()),
        Err(ClientError::DataAccessError(_))
            | Err(ClientError::ServiceError {
                error_class: ErrorClass::Access(3),
                ..
            })
    ));
    field(c, 1, "EntryID", next[1][6].clone()).unwrap();
    enable(c, 1, true);
    mode('c');
    next[0][2] = V::Unsigned(0);
    assert_eq!(receive(c), next[0]);
    assert!(
        c.recv_unconfirmed_pdu_with_timeout(Duration::from_millis(100))
            .unwrap()
            .is_none()
    );
}
mod branches;
fn main() {
    let mut c = C::new().unwrap();
    let port = std::env::args().nth(1).unwrap().parse().unwrap();
    if std::env::args().any(|v| v == "--branches") {
        let (_, runtime) = c.into_parts();
        return runtime.block_on(branches::run(port));
    }
    c.connect("127.0.0.1", port).unwrap();
    if std::env::args().any(|v| v == "--recovery") {
        return recovery(c, port);
    }
    let id = c.association_id();
    assert_ne!(id, 0);
    let result = if std::env::args().any(|v| v == "--group") {
        group(&mut c);
        "GROUP PASS first=3 second=2 frozen=1 stale=1 purge=1 resume=1 isolation=1"
    } else {
        model(&mut c);
        "PUBLICATION PASS connections=1 phases=4"
    };
    assert_eq!(c.association_id(), id);
    println!("INDEPENDENT {result}");
}
