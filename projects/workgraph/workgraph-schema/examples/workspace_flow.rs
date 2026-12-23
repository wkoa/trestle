//! Runnable Workgraph demo: demonstrates canonical entity URIs, bidirectional
//! `Document::from_markdown` / `render_markdown` round-trips, optimistic-concurrency
//! block patching, interactive card validation, and `WorkspaceGraph` backlink queries.

use std::process::ExitCode;

use chrono::{Duration, Utc};
use workgraph_schema::{
    ActionStyle, Block, BlockKind, CalloutTone, CardAction, CardPayload, Document, DocumentPatch,
    EntityKind, EntityRef, InteractiveCard, PatchOp, WorkspaceGraph,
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
    let endpoint_ref =
        EntityRef::new(EntityKind::Endpoint, "edge-node-01").map_err(|e| e.to_string())?;

    // 1. Parse human-authored Markdown with optional block anchors into a structured Document.
    let initial_md = concat!(
        "# Remote Connectivity Incident #42\n\n",
        "<!-- wg:block:heading-1 -->\n",
        "## Automated Triage\n\n",
        "<!-- wg:block:check-1 -->\n",
        "- [ ] Inspect route prefix 198.51.100.0/24\n\n",
        "<!-- wg:block:snippet-1 -->\n",
        "````markdown\n",
        "```text\n",
        "route 198.51.100.0/24 via 192.0.2.1\n",
        "```\n",
        "````\n\n",
        "<!-- wg:block:embed-1 -->\n",
        "> Embedded [Active Diagnostic Run \\(Primary\\)](workgraph://sop_run/run-2026-001)"
    );

    let parsed_doc =
        Document::from_markdown("doc-incident-42", initial_md).map_err(|e| e.to_string())?;

    // Verify lossless bidirectional Markdown round-trip.
    let rendered = parsed_doc.render_markdown();
    let reparsed =
        Document::from_markdown("doc-incident-42", &rendered).map_err(|e| e.to_string())?;
    if reparsed.render_markdown() != rendered {
        return Err("bidirectional Markdown round-trip diverged".into());
    }
    println!(
        "Parsed {} ({} blocks) with verified Markdown round-trip.",
        parsed_doc.doc_ref,
        parsed_doc.blocks.len()
    );

    // 2. Index document and interactive cards inside WorkspaceGraph.
    let mut graph = WorkspaceGraph::new();
    let doc_ref = graph
        .insert_document(parsed_doc)
        .map_err(|e| e.to_string())?;

    // 3. Apply an atomic optimistic-concurrency patch through WorkspaceGraph.
    let patch = DocumentPatch {
        expected_revision: 1,
        author: "triage-agent".into(),
        summary: "Mark route check complete, append warning callout, and link managed endpoint"
            .into(),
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
                        text: "Human approval required before applying split-route repair.\nTarget prefix: 198.51.100.0/24".into(),
                    },
                )
                .map_err(|e| e.to_string())?,
            },
            PatchOp::InsertAfter {
                after_block_id: Some("callout-1".into()),
                block: Block::new(
                    "embed-endpoint",
                    BlockKind::EntityEmbed {
                        target: endpoint_ref.clone(),
                        caption: "Affected Endpoint (edge-node-01)".into(),
                    },
                )
                .map_err(|e| e.to_string())?,
            },
        ],
    };

    let rev = graph
        .apply_document_patch(&doc_ref, &patch)
        .map_err(|e| e.to_string())?;
    println!("\nDocument {doc_ref} atomically updated to revision {rev}:");
    if let Some(updated_doc) = graph.get_document(&doc_ref) {
        println!("{}", updated_doc.render_markdown());
    }

    // Confirm stale revision fails closed without mutating the graph.
    if graph.apply_document_patch(&doc_ref, &patch).is_ok() {
        return Err("stale revision patch unexpectedly succeeded".into());
    }

    // 4. Create, validate, and index Agent-Native interactive collaboration cards.
    let now = Utc::now();
    let progress_card = InteractiveCard {
        card_id: "card-sop-42".into(),
        title: "Diagnostic Run Paused at Human Gate".into(),
        summary: "Awaiting operator decision for split-route repair.".into(),
        created_at: now,
        payload: CardPayload::SopProgress {
            run_ref: run_ref.clone(),
            sop_ref: sop_ref.clone(),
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
    let progress_ref = graph
        .insert_card(progress_card)
        .map_err(|e| e.to_string())?;

    let approval_card = InteractiveCard {
        card_id: "card-approval-42".into(),
        title: "L2 Human Consent Required".into(),
        summary: "Confirm action local.net.apply_split_route on 198.51.100.0/24".into(),
        created_at: now,
        payload: CardPayload::ApprovalRequest {
            approval_ref: approval_ref.clone(),
            action: "local.net.apply_split_route".into(),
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
    let approval_card_ref = graph
        .insert_card(approval_card)
        .map_err(|e| e.to_string())?;

    let proposal_card = InteractiveCard {
        card_id: "card-proposal-42".into(),
        title: "Post-Repair Runbook Update".into(),
        summary: "Propose appending final verification block after L2 approval.".into(),
        created_at: now,
        payload: CardPayload::AgentProposal {
            target_doc: doc_ref.clone(),
            base_revision: rev,
            op_count: 1,
            rationale: "Record post-repair connectivity check output.".into(),
        },
        actions: vec![CardAction {
            id: "apply-patch".into(),
            label: "Apply Patch".into(),
            style: ActionStyle::Primary,
            action_name: "workgraph.doc.apply_patch".into(),
            requires_confirmation: false,
        }],
    };
    let proposal_card_ref = graph
        .insert_card(proposal_card)
        .map_err(|e| e.to_string())?;

    // 5. Query bidirectional backlinks across documents and cards.
    println!(
        "\nIndexed workspace graph: {} document(s), {} card(s)",
        graph.document_count(),
        graph.card_count()
    );
    println!("Cards indexed: {progress_ref}, {approval_card_ref}, {proposal_card_ref}");
    println!(
        "Outgoing refs from {doc_ref}: {:?}",
        graph.outgoing_refs(&doc_ref)
    );
    println!(
        "Incoming backlinks to {run_ref}: {:?}",
        graph.incoming_refs(&run_ref)
    );
    println!(
        "Incoming backlinks to {doc_ref}: {:?}",
        graph.incoming_refs(&doc_ref)
    );
    println!(
        "Incoming backlinks to {approval_ref}: {:?}",
        graph.incoming_refs(&approval_ref)
    );
    println!(
        "Incoming backlinks to {sop_ref}: {:?}",
        graph.incoming_refs(&sop_ref)
    );
    Ok(())
}
