//! Independently enumerated overlap oracle, boundary arithmetic and retained-peer collection.
use openiec61850_sntp::{NtpTimestamp, Observation, Sample, SelectionError, SelectionPolicy};

fn observation(offset: i64, radius: i64) -> Observation {
    Observation {
        received_ms: 100,
        sample: Sample {
            leap: 0,
            stratum: 2,
            reference_id: *b"TEST",
            receive: NtpTimestamp(1),
            transmit: NtpTimestamp(2),
            destination: NtpTimestamp(3),
            offset_q32: offset,
            delay_q32: radius * 2,
            root_delay_q16: 0,
            root_dispersion_q16: 0,
        },
    }
}
fn policy(quorum: usize) -> SelectionPolicy {
    SelectionPolicy {
        min_agree: quorum,
        max_age_ms: 1000,
        max_distance_q32: 1 << 34,
        oscillator_ppm: 0,
    }
}

#[test]
fn overlap_selection_matches_enumerated_integer_oracle_and_permutations() {
    // Half-integer probes distinguish adjacent point intervals from connected regions.
    for a in 0..15 {
        for b in 0..15 {
            for c in 0..15 {
                let shapes = [a, b, c].map(|i| (i / 3 - 2, i % 3));
                let observations = shapes.map(|(o, r)| Some(observation(o, r)));
                let support: Vec<_> = (-8..=8)
                    .map(|p| {
                        shapes
                            .iter()
                            .filter(|&&(o, r)| (2 * (o - r)..=2 * (o + r)).contains(&p))
                            .count()
                    })
                    .collect();
                let peak = *support.iter().max().unwrap();
                let regions = support
                    .iter()
                    .enumerate()
                    .filter(|&(i, v)| *v == peak && (i == 0 || support[i - 1] != peak))
                    .count();
                for quorum in 1..=3 {
                    let result = policy(quorum).select(&observations, 100);
                    if peak < quorum {
                        assert_eq!(result, Err(SelectionError::Disagreement));
                    } else if regions > 1 {
                        assert_eq!(result, Err(SelectionError::Ambiguous));
                    } else {
                        let selected = result.unwrap();
                        assert_eq!(selected.agreeing, peak);
                        assert_eq!(selected.observation, observations[selected.source].unwrap());
                    }
                    let reversed = [observations[2], observations[1], observations[0]];
                    assert_eq!(
                        policy(quorum).select(&reversed, 100).map(|s| s.agreeing),
                        result.map(|s| s.agreeing)
                    );
                }
            }
        }
    }
}

#[test]
fn quality_freshness_growth_quorum_and_wide_offsets_are_explicit() {
    let mut p = policy(2);
    let mut values = [
        Some(observation(10, 4)),
        Some(observation(12, 2)),
        Some(observation(100, 1)),
    ];
    let s = p.select(&values, 100).unwrap();
    assert_eq!((s.source, s.agreeing, s.distance_q32), (1, 2, 2));
    assert_eq!(p.select(&values, 99), Err(SelectionError::ClockRegression));
    assert_eq!(p.select(&values, 1101), Err(SelectionError::Insufficient));
    p.min_agree = 4;
    assert_eq!(p.select(&values, 100), Err(SelectionError::Policy));
    p.min_agree = 2;
    values[1].as_mut().unwrap().sample.root_delay_q16 = -1;
    assert_eq!(p.select(&values, 100), Err(SelectionError::Disagreement));
    values[0].as_mut().unwrap().sample.delay_q32 = -1;
    assert_eq!(p.select(&values, 100), Err(SelectionError::Insufficient));
    let mut growth = policy(1);
    growth.oscillator_ppm = 1;
    let one = [Some(observation(i64::MAX, 0))];
    // At 1 ms and 1 ppm the outward-rounded uncertainty grows by ceil(2^32/1e9)=5.
    assert_eq!(growth.select(&one, 101).unwrap().distance_q32, 5);
    growth.max_distance_q32 = 4;
    assert_eq!(growth.select(&one, 101), Err(SelectionError::Insufficient));
    let extremes = [
        Some(observation(i64::MIN, 0)),
        Some(observation(i64::MAX, 0)),
    ];
    assert_eq!(
        policy(1).select(&extremes, 100),
        Err(SelectionError::Ambiguous)
    );
    let mut huge = policy(1);
    huge.max_age_ms = u64::MAX;
    huge.oscillator_ppm = 1_000_000;
    huge.max_distance_q32 = u64::MAX;
    assert_eq!(
        huge.select(&one, u64::MAX),
        Err(SelectionError::Insufficient)
    );
}

#[test]
fn quality_radius_uses_root_delay_dispersion_and_deterministic_ties() {
    let mut one = observation(0, 1);
    one.sample.root_delay_q16 = 1;
    one.sample.root_dispersion_q16 = 2;
    assert_eq!(
        policy(1).select(&[Some(one)], 100).unwrap().distance_q32,
        1 + 32_768 + 131_072
    );
    let mut values = [Some(observation(0, 1)), Some(observation(0, 1))];
    assert_eq!(policy(2).select(&values, 100).unwrap().source, 0);
    values[1].as_mut().unwrap().sample.stratum = 1;
    assert_eq!(policy(2).select(&values, 100).unwrap().source, 1);
    for field in 0..7 {
        let mut bad = one;
        match field {
            0 => bad.sample.leap = 3,
            1 => bad.sample.stratum = 0,
            2 => bad.sample.receive.0 = 0,
            3 => bad.sample.transmit.0 = 0,
            4 => bad.sample.destination.0 = 0,
            5 => bad.sample.receive.0 = 3,
            _ => bad.sample.transmit.0 = (1 << 62) + 1,
        }
        assert_eq!(
            policy(1).select(&[Some(bad)], 100),
            Err(SelectionError::Insufficient)
        );
    }
    one.sample.receive = NtpTimestamp(u64::MAX - 1);
    one.sample.transmit = NtpTimestamp(1);
    assert!(policy(1).select(&[Some(one)], 100).is_ok());
}
