//! Runnable Workgraph demo: builds a dual-representation workspace document,
//! applies an optimistic-concurrency agent block patch, renders Markdown, and
//! emits a validated HITL approval interactive card.

use std::process::ExitCode;

use chrono::{Duration, Utc};
use workgraph_schema::{
    ActionStyle, Block, BlockKind, CalloutTone, CardAction, CardPayload, Document, DocumentPatch,
    EntityKind, EntityRef, InteractiveCard, PatchOp,
};

fn main() -> ExitCode {
    match run_demo() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ERROR: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_demo() -> Result<(), String> {
    let run_ref =
        EntityRef::parse_uri("workgraph://sop_run/run-2026-001").map_err(|e| e.to_string())?;
    let sop_ref =
        EntityRef::parse_uri("workgraph://sop/sop-net-diagnose").map_err(|e| e.to_string())?;
    let approval_ref =
        EntityRef::new(EntityKind::Approval, "approval-007").map_err(|e| e.to_string())?;

    let mut doc = Document::new(
        "doc-incident-42",
        "Remote Connectivity Incident #42",
        vec![
            Block::new(
                "heading-1",
                BlockKind::Heading {
                    level: 2,
                    text: "Automated Triage".into(),
                },
            )
            .map_err(|e| e.to_string())?,
            Block::new(
                "check-1",
                BlockKind::ChecklistItem {
                    checked: false,
                    text: "Inspect route prefix 198.51.100.0/24".into(),
                },
            )
            .map_err(|e| e.to_string())?,
            Block::new(
                "embed-1",
                BlockKind::EntityEmbed {
                    target: run_ref.clone(),
                    caption: "Active Diagnostic Run".into(),
                },
            )
            .map_err(|e| e.to_string())?,
        ],
    )
    .map_err(|e| e.to_string())?;

    let patch = DocumentPatch {
        expected_revision: 1,
        author: "triage-agent".into(),
        summary: "Mark inspection done and record recommendation".into(),
        ops: vec![
            PatchOp::ToggleChecklist {
                block_id: "check-1".into(),
                checked: true,
            },
            PatchOp::InsertAfter {
                after_block_id: Some("embed-1".into()),
                block: Block::new(
                    "callout-1",
                    BlockKind::Callout {
                        tone: CalloutTone::Warning,
                        text: "Human approval required before applying split-route repair.".into(),
                    },
                )
                .map_err(|e| e.to_string())?,
            },
        ],
    };

    let rev = doc.apply_patch(&patch).map_err(|e| e.to_string())?;
    println!("Document {} updated to revision {rev}:", doc.doc_ref);
    println!("{}", doc.render_markdown());

    let now = Utc::now();
    let progress_card = InteractiveCard {
        card_id: "card-sop-42".into(),
        title: "Diagnostic Run Paused at Human Gate".into(),
        summary: "Awaiting operator decision for split-route repair.".into(),
        created_at: now,
        payload: CardPayload::SopProgress {
            run_ref,
            sop_ref,
            completed_steps: 3,
            total_steps: 5,
            suspended_step: Some("human_confirm".into()),
        },
        actions: vec![CardAction {
            id: "approve-gate".into(),
            label: "Approve & Continue".into(),
            style: ActionStyle::Primary,
            action_name: "waybook.resume".into(),
            requires_confirmation: true,
        }],
    };
    progress_card.validate().map_err(|e| e.to_string())?;

    let approval_card = InteractiveCard {
        card_id: "card-approval-42".into(),
        title: "L2 Human Consent Required".into(),
        summary: "Confirm action local.net.repair on 198.51.100.0/24".into(),
        created_at: now,
        payload: CardPayload::ApprovalRequest {
            approval_ref,
            action: "local.net.repair".into(),
            risk_tier: "l2_human_consent".into(),
            params_digest: "e3b0c44298fc1c149afbf4c8996fb924".into(),
            principal_id: "alice@example.com".into(),
            expires_at: now + Duration::seconds(120),
        },
        actions: vec![
            CardAction {
                id: "approve".into(),
                label: "Sign & Approve".into(),
                style: ActionStyle::Primary,
                action_name: "cordon.consent.approve".into(),
                requires_confirmation: true,
            },
            CardAction {
                id: "reject".into(),
                label: "Deny".into(),
                style: ActionStyle::Danger,
                action_name: "cordon.consent.reject".into(),
                requires_confirmation: false,
            },
        ],
    };
    approval_card.validate().map_err(|e| e.to_string())?;

    println!(
        "\nValidated interactive cards: '{}', '{}'",
        progress_card.card_id, approval_card.card_id
    );
    Ok(())
}
