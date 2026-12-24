//! Generated examples are synthetic; they do not establish actual economic outcomes.
use serde::Deserialize;
use waybook_eval::paired_observations::*;

#[derive(Deserialize)]
struct Pair {
    before: DeliveryObservation,
    after: DeliveryObservation,
}
fn baseline() -> serde_json::Result<Pair> {
    serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/examples/fixtures/paired-fixture.json"
    )))
}
fn from_fixture(
    f: impl FnOnce(&mut DeliveryObservation, &mut DeliveryObservation),
) -> serde_json::Result<Result<ComparablePair, PairGap>> {
    let Pair {
        mut before,
        mut after,
    } = baseline()?;
    f(&mut before, &mut after);
    Ok(compare_pair(&before, &after))
}
macro_rules! compare {
    ($f:expr) => {
        from_fixture($f)?
    };
}
fn amount(r: &mut DeliveryObservation, v: u64) {
    if let Reading::Known { amount, .. } = &mut r.reading {
        *amount = v;
    }
}
#[test]
fn descriptive_delta_retains_population_basis_and_distinct_receipts(
) -> Result<(), Box<dyn std::error::Error>> {
    let p = compare!(|_, _| {}).map_err(|e| format!("expected comparable: {e:?}"))?;
    assert_eq!((p.before, p.after, p.before_minus_after), (20, 15, 5));
    assert_eq!(
        (p.unit, p.population, p.basis),
        (Unit::Minutes, Population::Fixture, Basis::SelfReported)
    );
    assert_ne!(p.before_receipt, p.after_receipt);
    Ok(())
}
#[test]
fn unknown_is_not_a_measured_or_reported_zero() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        compare!(|_, a| a.reading = Reading::Unknown),
        Err(PairGap::UnknownValue)
    );
    assert_eq!(
        compare!(|b, _| b.reading = Reading::Unknown),
        Err(PairGap::UnknownValue)
    );
    assert_eq!(
        compare!(|_, a| amount(a, 0))
            .map_err(|e| format!("expected known zero: {e:?}"))?
            .before_minus_after,
        20
    );
    assert_eq!(
        compare!(|b, a| {
            amount(b, 0);
            amount(a, 4)
        })
        .map_err(|e| format!("expected increase: {e:?}"))?
        .before_minus_after,
        -4
    );
    Ok(())
}
#[test]
fn different_timing_scope_unit_rubric_or_population_blocks_comparison(
) -> Result<(), Box<dyn std::error::Error>> {
    for field in 0..9 {
        assert_eq!(
            compare!(|_, a| match field {
                0 => a.frame.workspace.push('x'),
                1 => a.frame.work_family.push('x'),
                2 => a.frame.input_revision.push('x'),
                3 => a.frame.boundary.push('x'),
                4 => a.frame.period.push('x'),
                5 => a.frame.quality_rubric_revision.push('x'),
                6 => a.frame.unit = Unit::Milliseconds,
                7 => a.frame.population = Population::Operational,
                _ => {
                    a.frame.required_checks.insert("extra".into());
                    a.quality.insert("extra".into(), true);
                }
            }),
            Err(PairGap::FrameMismatch)
        );
    }
    Ok(())
}
#[test]
fn different_currencies_or_exponents_and_bad_denominations(
) -> Result<(), Box<dyn std::error::Error>> {
    for (iso, ex, gap) in [
        ("USD", 2, PairGap::FrameMismatch),
        ("CNY", 0, PairGap::FrameMismatch),
        ("cn", 2, PairGap::InvalidMetadata),
    ] {
        assert_eq!(
            compare!(|b, a| {
                b.frame.unit = Unit::CurrencyMinor {
                    iso: "CNY".into(),
                    exponent: 2,
                };
                a.frame.unit = Unit::CurrencyMinor {
                    iso: iso.into(),
                    exponent: ex,
                };
            }),
            Err(gap)
        );
    }
    Ok(())
}
#[test]
fn no_positive_verdict_on_quality_regression_or_unknown() -> Result<(), Box<dyn std::error::Error>>
{
    assert_eq!(
        compare!(|_, a| {
            a.quality.insert("reviewed".into(), false);
        }),
        Err(PairGap::QualityRegression)
    );
    assert_eq!(
        compare!(|b, a| {
            b.quality.insert("reviewed".into(), false);
            a.quality.insert("reviewed".into(), false);
        }),
        Err(PairGap::UnverifiedQuality)
    );
    assert_eq!(
        compare!(|_, a| {
            a.quality.remove("complete");
        }),
        Err(PairGap::IncompleteQuality)
    );
    Ok(())
}
#[test]
fn duplicate_delivery_reading_or_evidence_cannot_become_two_observations(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        compare!(|b, a| a.delivery_id = b.delivery_id.clone()),
        Err(PairGap::DuplicateObservation)
    );
    assert_eq!(
        compare!(|b, a| a.observation_id = b.observation_id.clone()),
        Err(PairGap::DuplicateObservation)
    );
    assert_eq!(
        compare!(|b, a| a.reading = b.reading.clone()),
        Err(PairGap::DuplicateReceipt)
    );
    assert_eq!(
        compare!(|b, a| a.quality_receipt = b.quality_receipt.clone()),
        Err(PairGap::DuplicateReceipt)
    );
    Ok(())
}
#[test]
fn missing_receipt_mixed_methods_or_bases_are_refused() -> Result<(), Box<dyn std::error::Error>> {
    for (field, gap) in [
        (0, PairGap::MissingReceipt),
        (1, PairGap::BasisOrMethodMismatch),
        (2, PairGap::BasisOrMethodMismatch),
        (3, PairGap::MissingReceipt),
    ] {
        assert_eq!(
            compare!(|_, a| {
                if let Reading::Known {
                    receipt,
                    method,
                    basis,
                    ..
                } = &mut a.reading
                {
                    match field {
                        0 => receipt.clear(),
                        1 => method.push('x'),
                        2 => *basis = Basis::Measured,
                        _ => a.quality_receipt.clear(),
                    }
                }
            }),
            Err(gap)
        );
    }
    Ok(())
}
#[test]
fn signed_delta_does_not_wrap_and_negative_readings_cannot_deserialize(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        compare!(|b, a| {
            amount(b, u64::MAX);
            amount(a, 0);
        }),
        Err(PairGap::DeltaOutOfRange)
    );
    assert_eq!(
        compare!(|b, a| {
            amount(b, 0);
            amount(a, u64::MAX);
        }),
        Err(PairGap::DeltaOutOfRange)
    );
    let bad = r#"{"kind":"known","amount":-5,"basis":"measured","method":"x","receipt":"y"}"#;
    assert!(serde_json::from_str::<Reading>(bad).is_err());
    Ok(())
}
