//! Illustrative synthetic fixtures only. No data access or grants.
use serde::Deserialize;
use std::collections::BTreeSet;
use waybook_eval::{
    governed_replay::{self as replay, BoundedEdit, FrozenContract, Ref, RunObservation},
    paired_observations::{self as pair, DeliveryObservation},
};

#[derive(Deserialize)]
struct Pair {
    before: DeliveryObservation,
    after: DeliveryObservation,
}
#[derive(Deserialize)]
struct Dataset {
    contract: FrozenContract,
    edit: BoundedEdit,
    available: BTreeSet<Ref>,
    observations: Vec<RunObservation>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let p: Pair = serde_json::from_str(include_str!("fixtures/paired-fixture.json"))?;
    let d: Dataset = serde_json::from_str(include_str!("fixtures/replay-fixture.json"))?;
    let matched = pair::compare_pair(&p.before, &p.after);
    let preview = replay::preview(
        &d.contract,
        &d.contract,
        &d.edit,
        &d.available,
        &d.observations,
    );
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "evidence_kind":"synthetic_fixture_only", "measurement":matched,
            "candidate_replay":preview, "action_taken":false
        }))?
    );
    Ok(())
}
