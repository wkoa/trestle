//! Read-only comparison of two observations of distinct deliveries. A signed difference
//! is descriptive, not a claim of causation, savings, authorization or a bill.
//! Callers resolve provenance from their own records before invoking this function.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unit {
    Minutes,
    Milliseconds,
    Starts,
    /// Exact denomination, including decimal exponent. No FX or unit conversion.
    CurrencyMinor {
        iso: String,
        exponent: u8,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Population {
    Fixture,
    Operational,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Basis {
    Measured,
    SelfReported,
    Estimated,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Reading {
    Unknown,
    Known {
        amount: u64,
        basis: Basis,
        /// Meter, report protocol, or estimation method; comparable only if identical.
        method: String,
        /// The originating measurement record; must differ across deliveries.
        receipt: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Frame {
    pub workspace: String,
    pub work_family: String,
    /// Same input protocol/version, not necessarily the same customer or artifact.
    pub input_revision: String,
    pub boundary: String,
    pub period: String,
    pub unit: Unit,
    pub population: Population,
    pub quality_rubric_revision: String,
    pub required_checks: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryObservation {
    pub frame: Frame,
    pub delivery_id: String,
    pub observation_id: String,
    /// Receipt for the quality outcome, not the measurement itself.
    pub quality_receipt: String,
    pub quality: BTreeMap<String, bool>,
    pub reading: Reading,
}

/// More than one side can be unknown. A gap is not evidence of zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PairGap {
    InvalidMetadata,
    FrameMismatch,
    DuplicateObservation,
    IncompleteQuality,
    QualityRegression,
    UnverifiedQuality,
    UnknownValue,
    BasisOrMethodMismatch,
    MissingReceipt,
    DuplicateReceipt,
    DeltaOutOfRange,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ComparablePair {
    pub before: u64,
    pub after: u64,
    /// Positive means the second reported value was lower, in exactly `unit`.
    pub before_minus_after: i64,
    pub unit: Unit,
    pub population: Population,
    pub basis: Basis,
    pub method: String,
    pub before_receipt: String,
    pub after_receipt: String,
}

pub(crate) fn valid(s: &str) -> bool {
    !s.is_empty() && s.trim() == s && !s.chars().any(char::is_control)
}

fn valid_frame(f: &Frame) -> bool {
    [
        &f.workspace,
        &f.work_family,
        &f.input_revision,
        &f.boundary,
        &f.period,
        &f.quality_rubric_revision,
    ]
    .into_iter()
    .all(|s| valid(s))
        && !f.required_checks.is_empty()
        && f.required_checks.iter().all(|s| valid(s))
        && match &f.unit {
            Unit::CurrencyMinor { iso, exponent } => {
                iso.len() == 3 && iso.bytes().all(|b| b.is_ascii_uppercase()) && *exponent <= 6
            }
            _ => true,
        }
}

/// Compare one matched pair. Does not calculate total costs or aggregate incomparable
/// observations. Tests/fixtures remain labelled as such even when measured.
pub fn compare_pair(
    before: &DeliveryObservation,
    after: &DeliveryObservation,
) -> Result<ComparablePair, PairGap> {
    for o in [before, after] {
        if !valid_frame(&o.frame) || !valid(&o.delivery_id) || !valid(&o.observation_id) {
            return Err(PairGap::InvalidMetadata);
        }
        if !valid(&o.quality_receipt) {
            return Err(PairGap::MissingReceipt);
        }
        if o.quality.len() != o.frame.required_checks.len()
            || !o
                .frame
                .required_checks
                .iter()
                .all(|k| o.quality.contains_key(k))
        {
            return Err(PairGap::IncompleteQuality);
        }
    }
    if before.frame != after.frame {
        return Err(PairGap::FrameMismatch);
    }
    if before.delivery_id == after.delivery_id || before.observation_id == after.observation_id {
        return Err(PairGap::DuplicateObservation);
    }
    if before.quality_receipt == after.quality_receipt {
        return Err(PairGap::DuplicateReceipt);
    }
    if before
        .quality
        .iter()
        .any(|(k, &v)| v && after.quality.get(k) == Some(&false))
    {
        return Err(PairGap::QualityRegression);
    }
    if after.quality.values().any(|&v| !v) {
        return Err(PairGap::UnverifiedQuality);
    }
    let Reading::Known {
        amount: a,
        basis,
        method,
        receipt,
    } = &before.reading
    else {
        return Err(PairGap::UnknownValue);
    };
    let Reading::Known {
        amount: b,
        basis: b_basis,
        method: b_method,
        receipt: b_receipt,
    } = &after.reading
    else {
        return Err(PairGap::UnknownValue);
    };
    if !valid(receipt) || !valid(b_receipt) || !valid(method) || !valid(b_method) {
        return Err(PairGap::MissingReceipt);
    }
    if receipt == b_receipt {
        return Err(PairGap::DuplicateReceipt);
    }
    if basis != b_basis || method != b_method {
        return Err(PairGap::BasisOrMethodMismatch);
    }
    let delta =
        i64::try_from(i128::from(*a) - i128::from(*b)).map_err(|_| PairGap::DeltaOutOfRange)?;
    Ok(ComparablePair {
        before: *a,
        after: *b,
        before_minus_after: delta,
        unit: before.frame.unit.clone(),
        population: before.frame.population,
        basis: *basis,
        method: method.clone(),
        before_receipt: receipt.clone(),
        after_receipt: b_receipt.clone(),
    })
}
