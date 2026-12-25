# Read-only governed replay and paired observations

The two additive APIs are pure Rust; neither invokes a model, activates a rule,
records a human decision, calculates a bill, or changes any live state.

Run the synthetic example:

    cargo run --offline --locked -p waybook-eval --example offline_governance_preview

The before/after fixture is **self-reported** 20/15 minutes under one matched
boundary, protocol, period and quality rubric. A difference of +5 means only
that the second reported number is five lower. It is not measured savings.
Replays use correction, independent holdout and history fixtures. A positive
outcome means **eligible for human review only**. The JSON includes
evidence_kind: synthetic_fixture_only and action_taken: false.

## Workdeck integration contract (proposed, not wired to production)

- **Round history → comparable observations**, read-only: build each
  paired_observations::DeliveryObservation from an authenticated source
  record. Check access, scope, unique delivery, units, receipt existence and
  revision in the host. Never accept a client-declared Measured or Operational
  tag as proof. A frame describes a single metric, a precise timing/measurement
  boundary and matched population. Compare only pairs with the same reviewed
  rubric (including the complete set of quality checks). Pass Reading::Unknown
  when no number is known. Show the returned basis, both receipts, and
  before_minus_after with its unit; if comparison fails, show the gap, not
  zero. Preserve the existing separate count of actual starts and minutes
  self-reported by the owner. Do not bill, meter customers, convert currency
  or infer time/cost from token estimates.
- **Review → candidate preview**, read-only: use governed_replay::FrozenContract
  loaded from the independently approved snapshot, not from a candidate
  string/prompt. Resolve its current actual context separately. Compute the
  concrete candidate edit in trusted host code and map it to one previously
  approved, non-executable option ID and revision; arbitrary textual or code
  edits cannot claim to be safe merely by being labelled as one of these
  options. Host-supplied cases must use stable, canonical family IDs (different
  rewrites of a correction are not a holdout). Freeze both the case roster
  and its partition before predictions; per-case evidence is restricted to the
  declared allowed set. Rebuild the current visible reference set after
  withdrawals/replacements, covering source versions **and** goal, optional
  parent, grant, budget, dataset and chosen option revisions. Supply both
  before/after scores collected independently of candidate claims. The preview
  checks exact unchanged contractual context, complete cases and required
  checks, history and holdout, and delegates metric comparison to
  improvement::compare_replays.
- Render all three outcomes: insufficient_evidence, rejected (explain
  the reason/blockers), and eligible_for_human_review_only. No outcome
  writes an acceptance receipt, changes a live workflow or starts execution.
  Do not read or send raw private material to produce this demo. Gate any later
  real-world review or policy activation separately; this package does not
  implement or authorize it.

The caller is the trust boundary. This library cannot authenticate users,
prove source independence from raw language, verify an external receipt,
prove that a model followed a policy, measure a machine, or establish real
benefit. Synthetic success is not human approval or commercial evidence.
