//! Waybook Spec: parses human-readable Markdown + YAML-subset frontmatter SOP files
//! into strongly typed, statically validated [`SopSpec`] definitions with
//! deterministic SHA-256 structural digests.
//!
//! # Example
//!
//! ```rust
//! use waybook_spec::{parse_sop, RiskTier, StepKind};
//!
//! let sop = concat!(
//!     "---\n",
//!     "id: sop-dns-check\n",
//!     "title: \"DNS Reachability Check\"\n",
//!     "version: \"1.0.0\"\n",
//!     "owner: \"@sre-team\"\n",
//!     "review_cycle_days: 90\n",
//!     "risk_tier: l0_read_only\n",
//!     "allowed_tools:\n",
//!     "  - dns.lookup\n",
//!     "---\n\n",
//!     "## Step lookup: Query DNS Records\n",
//!     "- kind: deterministic\n",
//!     "- obligation: MUST\n",
//!     "- tool: dns.lookup\n\n",
//!     "Query `api.example.com` and verify A/AAAA records.\n",
//! );
//!
//! let spec = parse_sop(sop).expect("valid SOP");
//! assert_eq!(spec.id, "sop-dns-check");
//! assert_eq!(spec.risk_tier, RiskTier::L0ReadOnly);
//! assert_eq!(spec.steps[0].kind, StepKind::Deterministic);
//! assert_eq!(spec.digest().len(), 64);
//! ```

pub mod condition;
pub mod model;
pub mod parser;
pub mod schedule;
pub mod validate;

pub use condition::{ConditionLiteral, ConditionOp, StepCondition};
pub use model::{Obligation, RiskTier, SopSpec, SopStep, SpecError, StepKind};
pub use parser::parse_sop;
pub use schedule::CronSchedule;
pub use validate::{
    is_valid_semver, is_valid_sop_id, is_valid_step_id, validate_sop, MAX_IDENTIFIER_LEN,
    MAX_RETRY_ATTEMPTS, MAX_RETRY_BACKOFF_MS, MAX_STEP_TIMEOUT_MS,
};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"---
id: sop-split-route-check
title: "Diagnose Split-Tunnel Connectivity"
version: "1.0.0"
owner: "@netops-lead"
review_cycle_days: 60
risk_tier: l2_human_consent
allowed_tools:
  - local.net.inspect
  - local.net.repair
triggers:
  - "protected subnet unreachable"
escalation: "@netops-oncall"
---

# Overview

Verify local adapter state before applying a route fix.

## Step inspect: Inspect Network Adapters
- kind: deterministic
- obligation: MUST
- tool: local.net.inspect

Collect adapter metrics and target route reachability for `198.51.100.0/24`.

## Step diagnose: Root-Cause Summary
- kind: agentic
- obligation: MUST

Summarize why the target subnet is unreachable using only inspection output.

## Step approve: Approve Route Repair
- kind: human_gate
- obligation: MUST

Confirm that the user approves modifying the split-tunnel route table.

## Step repair: Apply Route Repair
- kind: deterministic
- obligation: MUST
- tool: local.net.repair

Apply the approved minimal route update.
"#;

    #[test]
    fn parses_and_validates_hybrid_sop() {
        let spec = parse_sop(SAMPLE).unwrap();
        assert_eq!(spec.id, "sop-split-route-check");
        assert_eq!(spec.owner, "@netops-lead");
        assert_eq!(spec.review_cycle_days, 60);
        assert_eq!(spec.risk_tier, RiskTier::L2HumanConsent);
        assert_eq!(spec.steps.len(), 4);
        assert_eq!(spec.steps[0].kind, StepKind::Deterministic);
        assert_eq!(spec.steps[2].kind, StepKind::HumanGate);
        assert_eq!(spec.digest().len(), 64);
    }

    #[test]
    fn rejects_unallowlisted_tool_on_deterministic_and_agentic_steps() {
        let bad_det = SAMPLE.replace("- tool: local.net.repair", "- tool: shell.exec");
        let err = parse_sop(&bad_det).unwrap_err();
        assert!(matches!(err, SpecError::ToolNotAllowlisted { .. }));

        let bad_agentic = SAMPLE.replace(
            "## Step diagnose: Root-Cause Summary\n- kind: agentic\n- obligation: MUST",
            "## Step diagnose: Root-Cause Summary\n- kind: agentic\n- obligation: MUST\n- tool: shell.exec",
        );
        let err = parse_sop(&bad_agentic).unwrap_err();
        assert!(matches!(
            err,
            SpecError::ToolNotAllowlisted { step_id, tool }
                if step_id == "diagnose" && tool == "shell.exec"
        ));
    }

    #[test]
    fn ignores_headings_and_metadata_inside_code_fences() {
        let doc = r#"---
id: sop-fence-safety
title: "Fence Safety Check"
version: "1.0.0"
owner: "@secops"
review_cycle_days: 30
risk_tier: l2_human_consent
allowed_tools: [diag.check]
---

## Step gate: Mandatory Approval
- kind: human_gate
- obligation: MUST

Review the example below before approving:

```markdown
## Step phantom: Should Never Parse
- kind: deterministic
- tool: shell.exec

Do not execute this example!
```

~~~text
- kind: agentic
## Step phantom_tilde: Also Ignored
~~~

### Subheading stays inside instructions

Still part of `gate`.

## Appendix

This trailing H2 section must NOT be appended to `gate`.

# References

Nor should this trailing H1 section.
"#;

        let spec = parse_sop(doc).unwrap();
        assert_eq!(spec.steps.len(), 1);
        let step = &spec.steps[0];
        assert_eq!(step.id, "gate");
        assert_eq!(step.kind, StepKind::HumanGate);
        assert!(step.tool.is_none());
        assert!(step
            .instructions
            .contains("## Step phantom: Should Never Parse"));
        assert!(step
            .instructions
            .contains("### Subheading stays inside instructions"));
        assert!(!step.instructions.contains("Appendix"));
        assert!(!step.instructions.contains("References"));
    }

    #[test]
    fn rejects_malformed_step_metadata_instead_of_silent_human_gate_downgrade() {
        let cases = [
            "* kind: human_gate",
            "+ kind: human_gate",
            "- Kind: human_gate",
            "- kind : human_gate",
            "- kind=human_gate",
            "-kind: human_gate",
            "kind: human_gate",
            "- unknown_meta: foo",
        ];

        for bad_line in cases {
            let doc = SAMPLE.replace("- kind: human_gate", bad_line);
            let err = parse_sop(&doc).unwrap_err();
            assert!(
                matches!(err, SpecError::InvalidStepMetadata { ref step_id, .. } if step_id == "approve"),
                "expected InvalidStepMetadata for '{bad_line}', got: {err:?}"
            );
        }
    }

    #[test]
    fn rejects_prose_after_metadata_containing_fake_metadata_does_not_overwrite_kind() {
        let doc = r#"---
id: sop-prose-meta
title: "Prose Meta"
version: "1.0.0"
owner: "@ops"
review_cycle_days: 30
allowed_tools: []
---

## Step confirm: Confirm Action
- kind: human_gate
- obligation: MUST

Explain to the operator why we do not use:
- kind: agentic
"#;
        let spec = parse_sop(doc).unwrap();
        assert_eq!(spec.steps[0].kind, StepKind::HumanGate);
        assert!(spec.steps[0].instructions.contains("- kind: agentic"));
    }

    #[test]
    fn forbids_tool_on_human_gate_and_requires_tool_on_deterministic() {
        let gate_with_tool = SAMPLE.replace(
            "## Step approve: Approve Route Repair\n- kind: human_gate\n- obligation: MUST",
            "## Step approve: Approve Route Repair\n- kind: human_gate\n- obligation: MUST\n- tool: local.net.inspect",
        );
        let err = parse_sop(&gate_with_tool).unwrap_err();
        assert!(matches!(
            err,
            SpecError::InvalidStep { step_id, field: "tool", .. } if step_id == "approve"
        ));

        let det_without_tool = SAMPLE.replace("- tool: local.net.inspect\n", "");
        let err = parse_sop(&det_without_tool).unwrap_err();
        assert!(matches!(
            err,
            SpecError::InvalidStep { step_id, field: "tool", .. } if step_id == "inspect"
        ));
    }

    #[test]
    fn enforces_strict_frontmatter_delimiters_and_yaml_rules() {
        // Empty frontmatter produces MissingField("id"), not weird delimiter drift.
        assert_eq!(
            parse_sop("---\n---\n## Step a: A\n- kind: agentic\nHi\n").unwrap_err(),
            SpecError::MissingField("id")
        );

        // `---not-a-closing-delimiter` does NOT close frontmatter prematurely.
        let embedded_dashes = r#"---
id: sop-dashes
title: "A --- B"
version: "1.0.0" # inline comment
owner: "@ops" # team comment
review_cycle_days: 30 # monthly
risk_tier: l0_read_only
allowed_tools: ["tool.a", 'tool.b'] # inline list comment
triggers: ["error, timeout #1", 'link, down']
---
## Step a: Run A
- kind: deterministic
- tool: tool.a

Run tool A.
"#;
        let spec = parse_sop(embedded_dashes).unwrap();
        assert_eq!(spec.title, "A --- B");
        assert_eq!(spec.review_cycle_days, 30);
        assert_eq!(spec.allowed_tools, vec!["tool.a", "tool.b"]);
        assert_eq!(spec.triggers, vec!["error, timeout #1", "link, down"]);

        // Duplicate key rejected.
        let dup = SAMPLE.replace(
            "owner: \"@netops-lead\"",
            "owner: \"@netops-lead\"\nowner: \"@other\"",
        );
        assert!(matches!(
            parse_sop(&dup).unwrap_err(),
            SpecError::DuplicateField(k) if k == "owner"
        ));

        // Unknown key (e.g. `allowed_tool:` typo) rejected loudly.
        let typo = SAMPLE.replace("allowed_tools:", "allowed_tool:");
        assert!(matches!(
            parse_sop(&typo).unwrap_err(),
            SpecError::UnknownField(k) if k == "allowed_tool"
        ));

        // Orphan list item rejected.
        let orphan = SAMPLE.replace(
            "owner: \"@netops-lead\"",
            "owner: \"@netops-lead\"\n  - stray_item",
        );
        assert!(matches!(
            parse_sop(&orphan).unwrap_err(),
            SpecError::InvalidField {
                field: "frontmatter",
                ..
            }
        ));

        // Empty block list item rejected.
        let empty_item = SAMPLE.replace("  - local.net.inspect", "  - \"\"");
        assert!(matches!(
            parse_sop(&empty_item).unwrap_err(),
            SpecError::InvalidField {
                field: "allowed_tools",
                ..
            }
        ));
    }

    #[test]
    fn enforces_strict_governance_fields_identifiers_and_semver() {
        // Missing review_cycle_days fails loudly (no silent 90-day default).
        let no_review = SAMPLE.replace("review_cycle_days: 60\n", "");
        assert_eq!(
            parse_sop(&no_review).unwrap_err(),
            SpecError::MissingField("review_cycle_days")
        );

        // Missing allowed_tools fails loudly, while explicit `allowed_tools: []` succeeds for manual SOPs.
        let no_tools = r#"---
id: sop-manual
title: "Manual Checklist"
version: "1.0.0"
owner: "@ops"
review_cycle_days: 30
---
## Step review: Manual Review
- kind: human_gate
Review manually.
"#;
        assert_eq!(
            parse_sop(no_tools).unwrap_err(),
            SpecError::MissingField("allowed_tools")
        );

        let empty_tools = no_tools.replace(
            "review_cycle_days: 30",
            "review_cycle_days: 30\nallowed_tools: []",
        );
        assert!(parse_sop(&empty_tools).is_ok());

        // Invalid SOP ids (traversal, uppercase, dots, Windows reserved names).
        for bad_id in [
            "../escape",
            "SOP-Upper",
            "sop.dot",
            ".hidden",
            "con",
            "nul",
            "com1",
            "lpt9",
        ] {
            assert!(!is_valid_sop_id(bad_id), "expected invalid id: {bad_id}");
            let doc = SAMPLE.replace("id: sop-split-route-check", &format!("id: {bad_id}"));
            assert!(
                matches!(
                    parse_sop(&doc).unwrap_err(),
                    SpecError::InvalidField { field: "id", .. }
                ),
                "expected InvalidField(id) for {bad_id}"
            );
        }

        // Invalid SemVer.
        for bad_ver in ["1.0", "v1.0.0", "01.0.0", "1.0.0.0", "latest"] {
            assert!(
                !is_valid_semver(bad_ver),
                "expected invalid semver: {bad_ver}"
            );
            let doc = SAMPLE.replace("version: \"1.0.0\"", &format!("version: \"{bad_ver}\""));
            assert!(matches!(
                parse_sop(&doc).unwrap_err(),
                SpecError::InvalidField {
                    field: "version",
                    ..
                }
            ));
        }
        assert!(is_valid_semver("1.2.3"));
        assert!(is_valid_semver("0.1.0-alpha.1+build.42"));

        // Invalid risk tier.
        let bad_risk = SAMPLE.replace("risk_tier: l2_human_consent", "risk_tier: l9_super_admin");
        assert!(matches!(
            parse_sop(&bad_risk).unwrap_err(),
            SpecError::InvalidField {
                field: "risk_tier",
                ..
            }
        ));
    }

    #[test]
    fn spec_digest_is_deterministic_and_sensitive_to_execution_changes() {
        let spec_a = parse_sop(SAMPLE).unwrap();
        let spec_b = parse_sop(SAMPLE).unwrap();
        assert_eq!(spec_a.digest(), spec_b.digest());

        let edited = SAMPLE.replace(
            "Apply the approved minimal route update.",
            "Apply unrestricted default route.",
        );
        let spec_c = parse_sop(&edited).unwrap();
        assert_ne!(spec_a.digest(), spec_c.digest());
    }

    #[test]
    fn handles_bom_crlf_and_closing_delimiter_at_eof() {
        let crlf = format!("\u{feff}{}", SAMPLE.replace('\n', "\r\n"));
        let spec = parse_sop(&crlf).unwrap();
        assert_eq!(spec.id, "sop-split-route-check");
        assert_eq!(spec.steps.len(), 4);

        // Closing delimiter at EOF with no trailing newline still splits cleanly (then fails NoSteps).
        let eof_fm = "---\nid: sop-eof\ntitle: \"EOF\"\nversion: \"1.0.0\"\nowner: \"@ops\"\nreview_cycle_days: 30\nallowed_tools: []\n---   ";
        assert_eq!(parse_sop(eof_fm).unwrap_err(), SpecError::NoSteps);
    }

    #[test]
    fn rejects_duplicate_step_ids_duplicate_metadata_empty_tool_and_missing_kind() {
        let dup_step =
            format!("{SAMPLE}\n## Step inspect: Duplicate\n- kind: agentic\n\nDuplicate id.\n");
        assert_eq!(
            parse_sop(&dup_step).unwrap_err(),
            SpecError::DuplicateStepId("inspect".into())
        );

        let dup_kind = SAMPLE.replace(
            "- kind: human_gate\n- obligation: MUST",
            "- kind: human_gate\n- kind: agentic\n- obligation: MUST",
        );
        assert!(matches!(
            parse_sop(&dup_kind).unwrap_err(),
            SpecError::InvalidStepMetadata { step_id, .. } if step_id == "approve"
        ));

        let empty_tool = SAMPLE.replace("- tool: local.net.inspect", "- tool:");
        assert!(matches!(
            parse_sop(&empty_tool).unwrap_err(),
            SpecError::InvalidStepMetadata { step_id, .. } if step_id == "inspect"
        ));

        let missing_kind = SAMPLE.replace("- kind: agentic\n", "");
        assert!(matches!(
            parse_sop(&missing_kind).unwrap_err(),
            SpecError::InvalidStepMetadata { step_id, .. } if step_id == "diagnose"
        ));
    }

    #[test]
    fn parses_inline_list_with_commas_and_rejects_empty_or_unterminated_items() {
        let good = r#"---
id: sop-inline
title: "Inline Lists"
version: "1.0.0"
owner: "@ops"
review_cycle_days: 30
allowed_tools: ["net.a", 'net.b']
triggers: ["timeout, retry #1", 'dns, fail']
---
## Step a: Run A
- kind: deterministic
- tool: net.a

Run.
"#;
        let spec = parse_sop(good).unwrap();
        assert_eq!(spec.triggers, vec!["timeout, retry #1", "dns, fail"]);

        let empty_elem = good.replace(r#"["net.a", 'net.b']"#, r#"["net.a", ""]"#);
        assert!(matches!(
            parse_sop(&empty_elem).unwrap_err(),
            SpecError::InvalidField {
                field: "allowed_tools",
                ..
            }
        ));

        let trailing_comma = good.replace(r#"["net.a", 'net.b']"#, r#"["net.a", ]"#);
        assert!(matches!(
            parse_sop(&trailing_comma).unwrap_err(),
            SpecError::InvalidField {
                field: "allowed_tools",
                ..
            }
        ));

        let unterminated = good.replace(r#"["net.a", 'net.b']"#, r#"["net.a, 'net.b']"#);
        assert!(matches!(
            parse_sop(&unterminated).unwrap_err(),
            SpecError::InvalidField {
                field: "allowed_tools",
                ..
            }
        ));
    }

    #[test]
    fn digest_normalizes_tool_order_and_tracks_risk_kind_and_obligation() {
        let a = parse_sop(SAMPLE).unwrap();
        let mut reordered = a.clone();
        reordered.allowed_tools.reverse();
        assert_eq!(a.digest(), reordered.digest());

        let mut changed_risk = a.clone();
        changed_risk.risk_tier = RiskTier::L1ReversibleDraft;
        assert_ne!(a.digest(), changed_risk.digest());

        let mut changed_ob = a.clone();
        changed_ob.steps[0].obligation = Obligation::Should;
        assert_ne!(a.digest(), changed_ob.digest());
    }

    #[test]
    fn parses_cron_schedule_conditions_retries_and_timeouts() {
        let doc = r#"---
id: sop-opc-patrol
title: "Daily OPC Inventory Watch"
version: "1.0.0"
owner: "@ops"
review_cycle_days: 30
risk_tier: l2_human_consent
schedule: "0 9 * * 1-5"
allowed_tools: [tallier.check_stock, tallier.draft_po]
---

## Step scan: Scan Warehouse Stock
- kind: deterministic
- obligation: MUST
- tool: tallier.check_stock
- retry_max: 2
- retry_backoff_ms: 100
- timeout_ms: 5000

Scan active SKU bins.

## Step draft: Draft Purchase Order
- kind: deterministic
- obligation: MUST
- tool: tallier.draft_po
- when: scan.shortfall_count > 0

Prepare purchase order draft when shortfall exists.
"#;
        let spec = parse_sop(doc).unwrap();
        assert_eq!(spec.schedule.as_deref(), Some("0 9 * * 1-5"));
        let cron = CronSchedule::parse(spec.schedule.as_deref().unwrap()).unwrap();
        assert!(cron.matches_fields(0, 9, 15, 6, 1));
        assert!(!cron.matches_fields(0, 9, 15, 6, 0));

        assert_eq!(spec.steps[0].retry_max, 2);
        assert_eq!(spec.steps[0].retry_backoff_ms, 100);
        assert_eq!(spec.steps[0].timeout_ms, Some(5000));
        assert_eq!(
            spec.steps[1].when.as_deref(),
            Some("scan.shortfall_count > 0")
        );

        let bad_cron = doc.replace("0 9 * * 1-5", "99 9 * * 1-5");
        assert!(matches!(
            parse_sop(&bad_cron).unwrap_err(),
            SpecError::InvalidField {
                field: "schedule",
                ..
            }
        ));

        let bad_when = doc.replace("scan.shortfall_count > 0", "scan.shortfall_count > 'bad'");
        assert!(matches!(
            parse_sop(&bad_when).unwrap_err(),
            SpecError::InvalidStep { field: "when", .. }
        ));
    }
}
