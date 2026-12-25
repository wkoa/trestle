//! Workgraph Schema: clean-room entity graph URIs (`workgraph://<kind>/<id>`),
//! bidirectional dual-representation Markdown/Block documents with optimistic
//! revision locking, Agent-Native interactive collaboration card schemas, and
//! an in-memory [`WorkspaceGraph`] backlink index.
//!
//! # Architecture
//!
//! - [`entity`]: Canonical [`EntityKind`] and [`EntityRef`] URI parser/formatter with
//!   strict identifier hardening (path-traversal, dot, and Windows reserved-name rejection).
//! - [`document`]: Dual-representation [`Document`], [`Block`], [`BlockKind`], atomic
//!   optimistic-concurrency [`DocumentPatch`], safe Markdown rendering, and deterministic
//!   [`Document::from_markdown`] parsing with optional `<!-- wg:block:<id> -->` anchor preservation.
//! - [`card`]: Validated [`InteractiveCard`] payloads for HITL approvals, SOP progress,
//!   and agent document edit proposals.
//! - [`graph`]: Pure-Rust [`WorkspaceGraph`] store maintaining atomic patch updates and
//!   bidirectional `outgoing_refs` / `incoming_refs` indices across documents and cards.
//! - [`authority_log`]: Cryptographic detached anti-rollback authority log with SHA-256
//!   hash-chained records, domain-separated Ed25519 [`authority_log::SignedAuthorityHead`]
//!   verification, rollback protection, and verified projections into
//!   [`revocation_graph::RevocationGraph`] and [`goal_chain::GoalWatermark`].
//! - [`revocation_graph`]: Read-only, metadata-only source-lineage and transitive withdrawal
//!   projection over a contiguous journal.
//! - [`goal_chain`]: Read-only G0–G5 goal-hierarchy and owner-review verification kernel.
//!
//! # Quick Example
//!
//! ```
//! use workgraph_schema::{
//!     Block, BlockKind, CalloutTone, Document, DocumentPatch, EntityKind, EntityRef, PatchOp,
//!     WorkspaceGraph,
//! };
//!
//! let run_ref = EntityRef::new(EntityKind::SopRun, "run-2026-001").unwrap();
//! let md = "# Network Triage\n\n## Findings\n\n- [ ] Probe `198.51.100.10`\n\n> Embedded [Live Run](workgraph://sop_run/run-2026-001)";
//!
//! let doc = Document::from_markdown("inc-42", md).unwrap();
//! assert_eq!(doc.render_markdown(), md);
//!
//! let mut graph = WorkspaceGraph::new();
//! let doc_ref = graph.insert_document(doc).unwrap();
//! assert!(graph.incoming_refs(&run_ref).contains(&doc_ref));
//!
//! let patch = DocumentPatch {
//!     expected_revision: 1,
//!     author: "triage-agent".into(),
//!     summary: "Mark probe complete and append note".into(),
//!     ops: vec![
//!         PatchOp::ToggleChecklist {
//!             block_id: "b2".into(),
//!             checked: true,
//!         },
//!         PatchOp::InsertAfter {
//!             after_block_id: Some("b3".into()),
//!             block: Block::new(
//!                 "b4",
//!                 BlockKind::Callout {
//!                     tone: CalloutTone::Info,
//!                     text: "Prefix 198.51.100.0/24 verified.\nNo route drift detected.".into(),
//!                 },
//!             )
//!             .unwrap(),
//!         },
//!     ],
//! };
//!
//! let rev = graph.apply_document_patch(&doc_ref, &patch).unwrap();
//! assert_eq!(rev, 2);
//! ```

pub mod authority_log;
pub mod card;
pub mod document;
pub mod entity;
pub mod error;
pub mod goal_chain;
pub mod graph;
pub mod intent;
pub mod provenance;
pub mod revocation_graph;

pub use card::{ActionStyle, CardAction, CardPayload, InteractiveCard, VALID_RISK_TIERS};
pub use document::{Block, BlockKind, CalloutTone, Document, DocumentPatch, PatchOp};
pub use entity::{validate_entity_id, EntityKind, EntityRef, ENTITY_URI_SCHEME, MAX_ENTITY_ID_LEN};
pub use error::SchemaError;
pub use graph::WorkspaceGraph;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeSet;

    use chrono::{Duration, Utc};

    use super::*;

    #[test]
    fn entity_ref_parses_formats_and_rejects_traversal() {
        let parsed: EntityRef = "workgraph://sop_run/run-2026-001".parse().unwrap();
        assert_eq!(parsed.kind, EntityKind::SopRun);
        assert_eq!(parsed.id, "run-2026-001");
        assert_eq!(parsed.to_uri(), "workgraph://sop_run/run-2026-001");

        let card_ref: EntityRef = "workgraph://card/card-1".parse().unwrap();
        assert_eq!(card_ref.kind, EntityKind::Card);
        assert_eq!(card_ref.to_string(), "workgraph://card/card-1");

        assert_eq!(
            EntityRef::parse_uri("https://example.com/doc/1"),
            Err(SchemaError::InvalidScheme)
        );
        assert_eq!(
            EntityRef::parse_uri("workgraph://unknown/abc"),
            Err(SchemaError::UnknownEntityKind("unknown".into()))
        );
        assert!(matches!(
            EntityRef::parse_uri("workgraph://document/a..b"),
            Err(SchemaError::InvalidEntityId(_))
        ));
        assert_eq!(
            EntityRef::parse_uri("workgraph://document/a/b"),
            Err(SchemaError::MalformedUri)
        );
    }

    #[test]
    fn entity_id_rejects_dots_and_windows_reserved_names() {
        for bad in [
            "", ".doc", "doc.", "a.b.", "a..b", "Doc1", "doc 1", "doc\n1", "con", "prn", "aux",
            "nul", "com1", "com9", "lpt1", "lpt9", "con.txt", "nul.json", "com3.log", "lpt7.bak",
        ] {
            assert!(
                matches!(
                    validate_entity_id(bad),
                    Err(SchemaError::InvalidEntityId(_))
                ),
                "expected '{bad}' to be rejected"
            );
        }

        let too_long = "a".repeat(MAX_ENTITY_ID_LEN + 1);
        assert!(matches!(
            validate_entity_id(&too_long),
            Err(SchemaError::InvalidEntityId(_))
        ));

        for good in [
            "doc-1", "doc_1.v2", "console", "com10", "lpt0", "b1", "0-abc",
        ] {
            assert!(
                validate_entity_id(good).is_ok(),
                "expected '{good}' to be accepted"
            );
        }
    }

    #[test]
    fn document_new_rejects_invalid_titles_and_duplicate_blocks() {
        for bad_title in ["", "   ", "\t", "Line 1\nLine 2", "Line 1\rLine 2", "bad\0"] {
            let res = Document::new("doc-1", bad_title, Vec::new());
            assert!(
                matches!(res, Err(SchemaError::InvalidTitle(_))),
                "expected title {bad_title:?} to fail"
            );
        }

        let b1 = Block::new("dup", BlockKind::Paragraph { text: "one".into() }).unwrap();
        let b2 = Block::new("dup", BlockKind::Paragraph { text: "two".into() }).unwrap();
        assert_eq!(
            Document::new("doc-1", "Valid Title", vec![b1, b2]),
            Err(SchemaError::DuplicateBlockId("dup".into()))
        );
    }

    #[test]
    fn document_validate_rejects_tampered_deserialized_doc() {
        let mut doc = Document::new("doc-1", "Valid", Vec::new()).unwrap();
        doc.revision = 0;
        assert!(matches!(
            doc.validate(),
            Err(SchemaError::InvalidDocument(_))
        ));

        doc.revision = 1;
        doc.doc_ref = EntityRef::new(EntityKind::Task, "task-1").unwrap();
        assert!(matches!(
            doc.validate(),
            Err(SchemaError::InvalidDocument(_))
        ));
    }

    #[test]
    fn block_kind_validate_enforces_single_line_and_safe_code_fence_language() {
        assert_eq!(
            BlockKind::Heading {
                level: 0,
                text: "Bad".into(),
            }
            .validate(),
            Err(SchemaError::InvalidHeadingLevel(0))
        );
        assert_eq!(
            BlockKind::Heading {
                level: 7,
                text: "Bad".into(),
            }
            .validate(),
            Err(SchemaError::InvalidHeadingLevel(7))
        );
        assert!(matches!(
            BlockKind::Heading {
                level: 2,
                text: "Line 1\nLine 2".into(),
            }
            .validate(),
            Err(SchemaError::InvalidBlock(_))
        ));
        assert!(matches!(
            BlockKind::ChecklistItem {
                checked: false,
                text: "Task\nInjected".into(),
            }
            .validate(),
            Err(SchemaError::InvalidBlock(_))
        ));
        assert!(matches!(
            BlockKind::EntityEmbed {
                target: EntityRef::new(EntityKind::SopRun, "run-1").unwrap(),
                caption: "Line 1\nLine 2".into(),
            }
            .validate(),
            Err(SchemaError::InvalidBlock(_))
        ));

        for bad_lang in ["rust extra", "rs`injected", "rust\nsh", "rs\tfoo"] {
            assert!(
                matches!(
                    BlockKind::CodeFence {
                        language: bad_lang.into(),
                        code: "let x = 1;".into(),
                    }
                    .validate(),
                    Err(SchemaError::InvalidBlock(_))
                ),
                "expected language {bad_lang:?} to be rejected"
            );
        }

        assert!(BlockKind::CodeFence {
            language: String::new(),
            code: "plain".into(),
        }
        .validate()
        .is_ok());
        assert!(BlockKind::CodeFence {
            language: "c++".into(),
            code: "int main() {}".into(),
        }
        .validate()
        .is_ok());
    }

    #[test]
    fn dual_representation_document_patches_atomically_and_renders_markdown() {
        let run_ref = EntityRef::new(EntityKind::SopRun, "run-101").unwrap();
        let mut doc = Document::new(
            "inc-42",
            "Split-Tunnel Triage",
            vec![
                Block::new(
                    "b1",
                    BlockKind::Heading {
                        level: 2,
                        text: "Summary".into(),
                    },
                )
                .unwrap(),
                Block::new(
                    "b2",
                    BlockKind::ChecklistItem {
                        checked: false,
                        text: "Verify probe endpoint 198.51.100.10".into(),
                    },
                )
                .unwrap(),
                Block::new(
                    "b3",
                    BlockKind::EntityEmbed {
                        target: run_ref.clone(),
                        caption: "Live Diagnostic Trace".into(),
                    },
                )
                .unwrap(),
            ],
        )
        .unwrap();

        let patch = DocumentPatch {
            expected_revision: 1,
            author: "ops-agent".into(),
            summary: "Check off probe item and append resolution note".into(),
            ops: vec![
                PatchOp::ToggleChecklist {
                    block_id: "b2".into(),
                    checked: true,
                },
                PatchOp::InsertAfter {
                    after_block_id: Some("b3".into()),
                    block: Block::new(
                        "b4",
                        BlockKind::Callout {
                            tone: CalloutTone::Info,
                            text: "Route prefix 198.51.100.0/24 healthy.".into(),
                        },
                    )
                    .unwrap(),
                },
            ],
        };

        let next_rev = doc.apply_patch(&patch).unwrap();
        assert_eq!(next_rev, 2);
        assert_eq!(doc.embedded_entities(), vec![run_ref]);

        let md = doc.render_markdown();
        assert!(md.contains("# Split-Tunnel Triage"));
        assert!(md.contains("- [x] Verify probe endpoint 198.51.100.10"));
        assert!(md.contains("workgraph://sop_run/run-101"));
        assert!(md.contains("> [!NOTE] Route prefix 198.51.100.0/24 healthy."));

        // Stale revision must be rejected without mutating state.
        assert_eq!(
            doc.apply_patch(&patch),
            Err(SchemaError::RevisionConflict {
                expected: 1,
                actual: 2,
            })
        );

        // Atomic rollback if a later operation in a batch fails.
        let failing_batch = DocumentPatch {
            expected_revision: 2,
            author: "ops-agent".into(),
            summary: "Bad batch".into(),
            ops: vec![
                PatchOp::DeleteBlock {
                    block_id: "b4".into(),
                },
                PatchOp::DeleteBlock {
                    block_id: "missing-block".into(),
                },
            ],
        };
        assert_eq!(
            doc.apply_patch(&failing_batch),
            Err(SchemaError::BlockNotFound("missing-block".into()))
        );
        assert_eq!(doc.revision, 2);
        assert_eq!(doc.blocks.len(), 4);
    }

    #[test]
    fn document_patch_rejects_empty_ops_blank_metadata_and_revision_overflow() {
        let mut doc = Document::new(
            "inc-99",
            "Overflow Check",
            vec![Block::new(
                "b1",
                BlockKind::Paragraph {
                    text: "hello".into(),
                },
            )
            .unwrap()],
        )
        .unwrap();

        let empty_ops = DocumentPatch {
            expected_revision: 1,
            author: "alice@example.com".into(),
            summary: "Nothing".into(),
            ops: Vec::new(),
        };
        assert_eq!(doc.apply_patch(&empty_ops), Err(SchemaError::EmptyPatch));

        let blank_author = DocumentPatch {
            expected_revision: 1,
            author: "   ".into(),
            summary: "Valid summary".into(),
            ops: vec![PatchOp::DeleteBlock {
                block_id: "b1".into(),
            }],
        };
        assert!(matches!(
            doc.apply_patch(&blank_author),
            Err(SchemaError::InvalidPatch(_))
        ));

        let blank_summary = DocumentPatch {
            expected_revision: 1,
            author: "alice@example.com".into(),
            summary: "\t ".into(),
            ops: vec![PatchOp::DeleteBlock {
                block_id: "b1".into(),
            }],
        };
        assert!(matches!(
            doc.apply_patch(&blank_summary),
            Err(SchemaError::InvalidPatch(_))
        ));

        doc.revision = u64::MAX;
        let overflow_patch = DocumentPatch {
            expected_revision: u64::MAX,
            author: "alice@example.com".into(),
            summary: "Attempt revision overflow".into(),
            ops: vec![PatchOp::DeleteBlock {
                block_id: "b1".into(),
            }],
        };
        assert_eq!(
            doc.apply_patch(&overflow_patch),
            Err(SchemaError::RevisionOverflow)
        );
        assert_eq!(doc.revision, u64::MAX);
        assert_eq!(doc.blocks.len(), 1);
    }

    #[test]
    fn code_fence_dynamically_computes_backtick_fence_length_and_round_trips() {
        let nested_markdown = "```rust\nfn main() {}\n```\n````\ninner four\n````";
        let doc = Document::new(
            "code-doc",
            "Nested Fences",
            vec![
                Block::new(
                    "c1",
                    BlockKind::CodeFence {
                        language: "markdown".into(),
                        code: nested_markdown.into(),
                    },
                )
                .unwrap(),
                Block::new(
                    "c2",
                    BlockKind::CodeFence {
                        language: String::new(),
                        code: String::new(),
                    },
                )
                .unwrap(),
            ],
        )
        .unwrap();

        let rendered = doc.render_markdown();
        // Inner code has a run of 4 backticks, so outer fence MUST use 5 backticks.
        assert!(rendered.contains("`````markdown\n"));
        assert!(rendered.contains("\n`````"));

        let reparsed = Document::from_markdown("code-doc", &rendered).unwrap();
        assert_eq!(reparsed.blocks.len(), 2);
        assert_eq!(reparsed.blocks[0].kind, doc.blocks[0].kind);
        assert_eq!(reparsed.blocks[1].kind, doc.blocks[1].kind);
        assert_eq!(reparsed.render_markdown(), rendered);
    }

    #[test]
    fn multiline_callout_rendering_and_gfm_parsing_round_trip() {
        let doc = Document::new(
            "callout-doc",
            "Callout Rendering",
            vec![
                Block::new(
                    "k1",
                    BlockKind::Callout {
                        tone: CalloutTone::Info,
                        text: "first line\nsecond line".into(),
                    },
                )
                .unwrap(),
                Block::new(
                    "k2",
                    BlockKind::Callout {
                        tone: CalloutTone::Warning,
                        text: "line one\n\nline three".into(),
                    },
                )
                .unwrap(),
                Block::new(
                    "k3",
                    BlockKind::Callout {
                        tone: CalloutTone::Critical,
                        text: "single line critical".into(),
                    },
                )
                .unwrap(),
            ],
        )
        .unwrap();

        let md = doc.render_markdown();
        assert!(md.contains("> [!NOTE] first line\n> second line"));
        assert!(md.contains("> [!WARNING] line one\n>\n> line three"));
        assert!(md.contains("> [!CAUTION] single line critical"));

        let reparsed = Document::from_markdown("callout-doc", &md).unwrap();
        assert_eq!(reparsed.blocks[0].kind, doc.blocks[0].kind);
        assert_eq!(reparsed.blocks[1].kind, doc.blocks[1].kind);
        assert_eq!(reparsed.blocks[2].kind, doc.blocks[2].kind);
        assert_eq!(reparsed.render_markdown(), md);

        // Standard GFM style with tag on its own first line also parses cleanly.
        let gfm = "# GFM Alert\n\n> [!WARNING]\n> Line A\n> Line B";
        let gfm_doc = Document::from_markdown("gfm-doc", gfm).unwrap();
        assert_eq!(
            gfm_doc.blocks[0].kind,
            BlockKind::Callout {
                tone: CalloutTone::Warning,
                text: "Line A\nLine B".into(),
            }
        );
    }

    #[test]
    fn entity_embed_caption_escapes_markdown_link_injection_and_round_trips() {
        let target = EntityRef::new(EntityKind::SopRun, "run-77").unwrap();
        let injected_caption = "Click [here](https://evil.example) \\ (safe)";
        let doc = Document::new(
            "embed-doc",
            "Safe Embeds",
            vec![Block::new(
                "e1",
                BlockKind::EntityEmbed {
                    target: target.clone(),
                    caption: injected_caption.into(),
                },
            )
            .unwrap()],
        )
        .unwrap();

        let md = doc.render_markdown();
        // Brackets and parentheses inside caption must be escaped so target URI stays intact.
        assert!(md.contains(
            "> Embedded [Click \\[here\\]\\(https://evil.example\\) \\\\ \\(safe\\)](workgraph://sop_run/run-77)"
        ));

        let reparsed = Document::from_markdown("embed-doc", &md).unwrap();
        assert_eq!(
            reparsed.blocks[0].kind,
            BlockKind::EntityEmbed {
                target,
                caption: injected_caption.into(),
            }
        );
        assert_eq!(reparsed.render_markdown(), md);
    }

    #[test]
    fn from_markdown_full_bidirectional_round_trip_without_anchors() {
        let run_ref = EntityRef::new(EntityKind::SopRun, "run-500").unwrap();
        let doc = Document::new(
            "full-doc",
            "Full Dual Representation",
            vec![
                Block::new(
                    "h2",
                    BlockKind::Heading {
                        level: 2,
                        text: "Overview".into(),
                    },
                )
                .unwrap(),
                Block::new(
                    "p1",
                    BlockKind::Paragraph {
                        text: "First line of paragraph.\nSecond wrapped line.".into(),
                    },
                )
                .unwrap(),
                Block::new(
                    "c1",
                    BlockKind::ChecklistItem {
                        checked: false,
                        text: "Run read-only probe".into(),
                    },
                )
                .unwrap(),
                Block::new(
                    "c2",
                    BlockKind::ChecklistItem {
                        checked: true,
                        text: "Verify route 198.51.100.0/24".into(),
                    },
                )
                .unwrap(),
                Block::new(
                    "code1",
                    BlockKind::CodeFence {
                        language: "bash".into(),
                        code: "echo ```fence```".into(),
                    },
                )
                .unwrap(),
                Block::new(
                    "cal1",
                    BlockKind::Callout {
                        tone: CalloutTone::Critical,
                        text: "Require Ed25519 consent.\nNever auto-approve.".into(),
                    },
                )
                .unwrap(),
                Block::new(
                    "emb1",
                    BlockKind::EntityEmbed {
                        target: run_ref,
                        caption: "Run Trace (Primary)".into(),
                    },
                )
                .unwrap(),
            ],
        )
        .unwrap();

        let rendered = doc.render_markdown();
        let reparsed = Document::from_markdown("full-doc", &rendered).unwrap();

        assert_eq!(reparsed.doc_ref, doc.doc_ref);
        assert_eq!(reparsed.title, doc.title);
        assert_eq!(reparsed.revision, 1);

        let orig_kinds: Vec<&BlockKind> = doc.blocks.iter().map(|b| &b.kind).collect();
        let reparsed_kinds: Vec<&BlockKind> = reparsed.blocks.iter().map(|b| &b.kind).collect();
        assert_eq!(reparsed_kinds, orig_kinds);

        let ids: Vec<&str> = reparsed.blocks.iter().map(|b| b.id.as_str()).collect();
        assert_eq!(ids, vec!["b1", "b2", "b3", "b4", "b5", "b6", "b7"]);
        assert_eq!(reparsed.render_markdown(), rendered);
    }

    #[test]
    fn from_markdown_preserves_block_anchor_ids_and_avoids_auto_id_collisions() {
        let doc = Document::new(
            "anchored-doc",
            "Anchored Doc",
            vec![
                Block::new(
                    "heading-summary",
                    BlockKind::Heading {
                        level: 2,
                        text: "Summary".into(),
                    },
                )
                .unwrap(),
                Block::new(
                    "check-route",
                    BlockKind::ChecklistItem {
                        checked: true,
                        text: "Verified 203.0.113.0/24".into(),
                    },
                )
                .unwrap(),
            ],
        )
        .unwrap();

        let anchored_md = doc.render_markdown_with_anchors();
        let exact = Document::from_markdown("anchored-doc", &anchored_md).unwrap();
        assert_eq!(exact, doc);

        // Explicit anchor `b1` on second block must not collide with auto-ID for first block.
        let mixed = "# Mixed Anchors\n\nFirst paragraph\n\n<!-- wg:block:b1 -->\nSecond paragraph";
        let mixed_doc = Document::from_markdown("mixed-doc", mixed).unwrap();
        assert_eq!(mixed_doc.blocks[0].id, "b2");
        assert_eq!(mixed_doc.blocks[1].id, "b1");

        // Duplicate, invalid, consecutive, and dangling anchors fail closed.
        let dup = "# Dup\n\n<!-- wg:block:same -->\nOne\n\n<!-- wg:block:same -->\nTwo";
        assert_eq!(
            Document::from_markdown("d1", dup),
            Err(SchemaError::DuplicateBlockId("same".into()))
        );

        let bad_anchor = "# Bad\n\n<!-- wg:block:con -->\nOne";
        assert!(matches!(
            Document::from_markdown("d2", bad_anchor),
            Err(SchemaError::InvalidEntityId(_))
        ));

        let consecutive = "# Bad\n\n<!-- wg:block:a1 -->\n<!-- wg:block:a2 -->\nOne";
        assert!(matches!(
            Document::from_markdown("d3", consecutive),
            Err(SchemaError::InvalidMarkdown(_))
        ));

        let dangling = "# Bad\n\nOne\n\n<!-- wg:block:a1 -->";
        assert!(matches!(
            Document::from_markdown("d4", dangling),
            Err(SchemaError::InvalidMarkdown(_))
        ));
    }

    #[test]
    fn from_markdown_rejects_malformed_inputs_and_accepts_crlf() {
        assert!(matches!(
            Document::from_markdown("d1", ""),
            Err(SchemaError::InvalidMarkdown(_))
        ));
        assert!(matches!(
            Document::from_markdown("d1", "## Missing H1\n\nBody"),
            Err(SchemaError::InvalidMarkdown(_))
        ));
        assert!(matches!(
            Document::from_markdown("d1", "# Title\n\n```rust\nfn unclosed() {}"),
            Err(SchemaError::InvalidMarkdown(_))
        ));
        assert_eq!(
            Document::from_markdown("d1", "# Title\n\n> Embedded [Bad](https://example.com/x)"),
            Err(SchemaError::InvalidScheme)
        );
        assert!(matches!(
            Document::from_markdown("d1", "# Title\rBare CR"),
            Err(SchemaError::InvalidMarkdown(_))
        ));

        let crlf = "# Windows File\r\n\r\n- [X] Done item\r\n";
        let doc = Document::from_markdown("win-doc", crlf).unwrap();
        assert_eq!(doc.title, "Windows File");
        assert_eq!(
            doc.blocks[0].kind,
            BlockKind::ChecklistItem {
                checked: true,
                text: "Done item".into(),
            }
        );
    }

    #[test]
    fn interactive_card_approval_request_validates_risk_tier_hex_digest_and_expiry() {
        let now = Utc::now();
        let make_card = |risk_tier: &str, digest: &str, expires_at| InteractiveCard {
            card_id: "card-approval-1".into(),
            title: "Approve Split-Tunnel Repair".into(),
            summary: "Agent requested L2 action local.net.repair".into(),
            created_at: now,
            payload: CardPayload::ApprovalRequest {
                approval_ref: EntityRef::new(EntityKind::Approval, "req-9").unwrap(),
                action: "local.net.repair".into(),
                risk_tier: risk_tier.into(),
                params_digest: digest.into(),
                principal_id: "alice@example.com".into(),
                expires_at,
            },
            actions: vec![CardAction {
                id: "approve".into(),
                label: "Approve Once".into(),
                style: ActionStyle::Primary,
                action_name: "cordon.consent.approve".into(),
                requires_confirmation: true,
            }],
        };

        for tier in VALID_RISK_TIERS {
            let valid = make_card(tier, "abc123def456", now + Duration::seconds(60));
            assert!(valid.validate().is_ok(), "tier {tier} should be valid");
        }

        // Invalid risk tier rejected.
        assert!(matches!(
            make_card("l9_unknown", "abc123def456", now + Duration::seconds(60)).validate(),
            Err(SchemaError::InvalidCard(_))
        ));

        // Non-hex, whitespace, and control chars in params_digest rejected.
        for bad_digest in ["", "not-hex!", "abc123 def", "abc123\n"] {
            assert!(
                matches!(
                    make_card("l2_human_consent", bad_digest, now + Duration::seconds(60))
                        .validate(),
                    Err(SchemaError::InvalidCard(_))
                ),
                "digest {bad_digest:?} should be rejected"
            );
        }

        // Expiry at or before created_at rejected.
        assert!(matches!(
            make_card("l2_human_consent", "abc123def456", now).validate(),
            Err(SchemaError::InvalidCard(_))
        ));
        assert!(matches!(
            make_card(
                "l2_human_consent",
                "abc123def456",
                now - Duration::seconds(5)
            )
            .validate(),
            Err(SchemaError::InvalidCard(_))
        ));
    }

    #[test]
    fn interactive_card_agent_proposal_and_sop_progress_invariants() {
        let now = Utc::now();

        let bad_rev_proposal = InteractiveCard {
            card_id: "card-prop-1".into(),
            title: "Proposed Edit".into(),
            summary: "Zero base revision".into(),
            created_at: now,
            payload: CardPayload::AgentProposal {
                target_doc: EntityRef::new(EntityKind::Document, "doc-1").unwrap(),
                base_revision: 0,
                op_count: 1,
                rationale: "Fix checklist".into(),
            },
            actions: Vec::new(),
        };
        assert!(matches!(
            bad_rev_proposal.validate(),
            Err(SchemaError::InvalidCard(_))
        ));

        let good_proposal = InteractiveCard {
            payload: CardPayload::AgentProposal {
                target_doc: EntityRef::new(EntityKind::Document, "doc-1").unwrap(),
                base_revision: 1,
                op_count: 2,
                rationale: "Update verification status".into(),
            },
            ..bad_rev_proposal
        };
        assert!(good_proposal.validate().is_ok());

        let blank_suspended = InteractiveCard {
            card_id: "card-sop-1".into(),
            title: "SOP Progress".into(),
            summary: "Blank suspended step".into(),
            created_at: now,
            payload: CardPayload::SopProgress {
                run_ref: EntityRef::new(EntityKind::SopRun, "run-1").unwrap(),
                sop_ref: EntityRef::new(EntityKind::Sop, "sop-net").unwrap(),
                completed_steps: 2,
                total_steps: 4,
                suspended_step: Some("   ".into()),
            },
            actions: Vec::new(),
        };
        assert!(matches!(
            blank_suspended.validate(),
            Err(SchemaError::InvalidCard(_))
        ));

        let overflow_steps = InteractiveCard {
            payload: CardPayload::SopProgress {
                run_ref: EntityRef::new(EntityKind::SopRun, "run-1").unwrap(),
                sop_ref: EntityRef::new(EntityKind::Sop, "sop-net").unwrap(),
                completed_steps: 5,
                total_steps: 3,
                suspended_step: None,
            },
            ..blank_suspended
        };
        assert!(matches!(
            overflow_steps.validate(),
            Err(SchemaError::InvalidCard(_))
        ));
    }

    #[test]
    fn interactive_card_json_round_trip_and_duplicate_actions() {
        let now = Utc::now();
        let card = InteractiveCard {
            card_id: "card-dup-test".into(),
            title: "Approve Action".into(),
            summary: "Summary".into(),
            created_at: now,
            payload: CardPayload::ApprovalRequest {
                approval_ref: EntityRef::new(EntityKind::Approval, "req-1").unwrap(),
                action: "local.net.repair".into(),
                risk_tier: "l2_human_consent".into(),
                params_digest: "deadbeef01234567".into(),
                principal_id: "alice@example.com".into(),
                expires_at: now + Duration::seconds(120),
            },
            actions: vec![
                CardAction {
                    id: "approve".into(),
                    label: "Approve".into(),
                    style: ActionStyle::Primary,
                    action_name: "cordon.consent.approve".into(),
                    requires_confirmation: true,
                },
                CardAction {
                    id: "reject".into(),
                    label: "Reject".into(),
                    style: ActionStyle::Danger,
                    action_name: "cordon.consent.reject".into(),
                    requires_confirmation: false,
                },
            ],
        };
        assert!(card.validate().is_ok());

        let json = serde_json::to_string(&card).unwrap();
        let restored: InteractiveCard = serde_json::from_str(&json).unwrap();
        assert_eq!(restored, card);

        let mut dup_card = card;
        dup_card.actions[1].id = "approve".into();
        assert!(matches!(
            dup_card.validate(),
            Err(SchemaError::InvalidCard(_))
        ));
    }

    #[test]
    fn workspace_graph_indexes_document_embeds_and_card_backlinks() {
        let now = Utc::now();
        let run_ref = EntityRef::new(EntityKind::SopRun, "run-2026-001").unwrap();
        let sop_ref = EntityRef::new(EntityKind::Sop, "sop-net").unwrap();
        let approval_ref = EntityRef::new(EntityKind::Approval, "appr-1").unwrap();

        let doc = Document::new(
            "inc-42",
            "Incident 42",
            vec![Block::new(
                "emb-1",
                BlockKind::EntityEmbed {
                    target: run_ref.clone(),
                    caption: "Active Run".into(),
                },
            )
            .unwrap()],
        )
        .unwrap();

        let progress_card = InteractiveCard {
            card_id: "card-progress-42".into(),
            title: "Run Paused".into(),
            summary: "Awaiting confirmation".into(),
            created_at: now,
            payload: CardPayload::SopProgress {
                run_ref: run_ref.clone(),
                sop_ref: sop_ref.clone(),
                completed_steps: 3,
                total_steps: 5,
                suspended_step: Some("human_confirm".into()),
            },
            actions: Vec::new(),
        };

        let approval_card = InteractiveCard {
            card_id: "card-approval-42".into(),
            title: "Approve Repair".into(),
            summary: "L2 consent required".into(),
            created_at: now,
            payload: CardPayload::ApprovalRequest {
                approval_ref: approval_ref.clone(),
                action: "local.net.apply_split_route".into(),
                risk_tier: "l2_human_consent".into(),
                params_digest: "0123456789abcdef".into(),
                principal_id: "alice@example.com".into(),
                expires_at: now + Duration::seconds(60),
            },
            actions: Vec::new(),
        };

        let mut graph = WorkspaceGraph::new();
        let doc_ref = graph.insert_document(doc).unwrap();
        let progress_ref = graph.insert_card(progress_card).unwrap();
        let approval_card_ref = graph.insert_card(approval_card).unwrap();

        let proposal_card = InteractiveCard {
            card_id: "card-proposal-42".into(),
            title: "Agent Edit Proposal".into(),
            summary: "Add resolution note".into(),
            created_at: now,
            payload: CardPayload::AgentProposal {
                target_doc: doc_ref.clone(),
                base_revision: 1,
                op_count: 1,
                rationale: "Record verified prefix".into(),
            },
            actions: Vec::new(),
        };
        let proposal_ref = graph.insert_card(proposal_card).unwrap();

        assert_eq!(graph.document_count(), 1);
        assert_eq!(graph.card_count(), 3);
        assert!(graph.get_document(&doc_ref).is_some());
        assert!(graph.get_card("card-progress-42").is_some());

        // `run_ref` has backlinks from BOTH the incident document AND the SOP progress card.
        assert_eq!(
            graph.incoming_refs(&run_ref),
            BTreeSet::from([doc_ref.clone(), progress_ref.clone()])
        );
        assert_eq!(
            graph.outgoing_refs(&progress_ref),
            BTreeSet::from([run_ref, sop_ref.clone()])
        );
        assert_eq!(
            graph.incoming_refs(&sop_ref),
            BTreeSet::from([progress_ref])
        );
        assert_eq!(
            graph.incoming_refs(&approval_ref),
            BTreeSet::from([approval_card_ref])
        );
        assert_eq!(
            graph.incoming_refs(&doc_ref),
            BTreeSet::from([proposal_ref])
        );
    }

    #[test]
    fn workspace_graph_apply_document_patch_updates_backlinks_atomically() {
        let run_old = EntityRef::new(EntityKind::SopRun, "run-old").unwrap();
        let run_new = EntityRef::new(EntityKind::SopRun, "run-new").unwrap();
        let endpoint = EntityRef::new(EntityKind::Endpoint, "host-01").unwrap();

        let doc = Document::new(
            "inc-50",
            "Patch Backlinks",
            vec![Block::new(
                "e1",
                BlockKind::EntityEmbed {
                    target: run_old.clone(),
                    caption: "Initial Run".into(),
                },
            )
            .unwrap()],
        )
        .unwrap();

        let mut graph = WorkspaceGraph::new();
        let doc_ref = graph.insert_document(doc).unwrap();
        assert_eq!(
            graph.incoming_refs(&run_old),
            BTreeSet::from([doc_ref.clone()])
        );

        // Patch replaces run_old with run_new and adds an endpoint embed.
        let patch = DocumentPatch {
            expected_revision: 1,
            author: "ops-agent".into(),
            summary: "Switch run embed and link endpoint".into(),
            ops: vec![
                PatchOp::ReplaceBlock {
                    block_id: "e1".into(),
                    kind: BlockKind::EntityEmbed {
                        target: run_new.clone(),
                        caption: "Retry Run".into(),
                    },
                },
                PatchOp::InsertAfter {
                    after_block_id: Some("e1".into()),
                    block: Block::new(
                        "e2",
                        BlockKind::EntityEmbed {
                            target: endpoint.clone(),
                            caption: "Managed Host".into(),
                        },
                    )
                    .unwrap(),
                },
            ],
        };

        let rev = graph.apply_document_patch(&doc_ref, &patch).unwrap();
        assert_eq!(rev, 2);
        assert!(graph.incoming_refs(&run_old).is_empty());
        assert_eq!(
            graph.incoming_refs(&run_new),
            BTreeSet::from([doc_ref.clone()])
        );
        assert_eq!(
            graph.incoming_refs(&endpoint),
            BTreeSet::from([doc_ref.clone()])
        );
        assert_eq!(
            graph.outgoing_refs(&doc_ref),
            BTreeSet::from([run_new.clone(), endpoint.clone()])
        );

        // Stale patch leaves both document and reference index untouched.
        assert_eq!(
            graph.apply_document_patch(&doc_ref, &patch),
            Err(SchemaError::RevisionConflict {
                expected: 1,
                actual: 2,
            })
        );
        assert_eq!(
            graph.outgoing_refs(&doc_ref),
            BTreeSet::from([run_new, endpoint])
        );
    }

    #[test]
    fn workspace_graph_remove_and_missing_doc_cleanup() {
        let run_ref = EntityRef::new(EntityKind::SopRun, "run-clean").unwrap();
        let missing = EntityRef::new(EntityKind::Document, "missing-doc").unwrap();
        let mut graph = WorkspaceGraph::new();

        let dummy_patch = DocumentPatch {
            expected_revision: 1,
            author: "ops-agent".into(),
            summary: "Patch missing".into(),
            ops: vec![PatchOp::DeleteBlock {
                block_id: "b1".into(),
            }],
        };
        assert_eq!(
            graph.apply_document_patch(&missing, &dummy_patch),
            Err(SchemaError::DocumentNotFound(missing.to_uri()))
        );

        let doc = Document::new(
            "inc-clean",
            "Cleanup Doc",
            vec![Block::new(
                "e1",
                BlockKind::EntityEmbed {
                    target: run_ref.clone(),
                    caption: "Run".into(),
                },
            )
            .unwrap()],
        )
        .unwrap();
        let doc_ref = graph.insert_document(doc).unwrap();

        let now = Utc::now();
        let card = InteractiveCard {
            card_id: "card-clean".into(),
            title: "Progress".into(),
            summary: "Active".into(),
            created_at: now,
            payload: CardPayload::SopProgress {
                run_ref: run_ref.clone(),
                sop_ref: EntityRef::new(EntityKind::Sop, "sop-1").unwrap(),
                completed_steps: 1,
                total_steps: 2,
                suspended_step: None,
            },
            actions: Vec::new(),
        };
        let card_ref = graph.insert_card(card).unwrap();
        assert_eq!(
            graph.incoming_refs(&run_ref),
            BTreeSet::from([doc_ref.clone(), card_ref])
        );

        assert!(graph.remove_document(&doc_ref).is_some());
        assert_eq!(graph.incoming_refs(&run_ref).len(), 1);

        assert!(graph.remove_card("card-clean").is_some());
        assert!(graph.incoming_refs(&run_ref).is_empty());
        assert_eq!(graph.document_count(), 0);
        assert_eq!(graph.card_count(), 0);
    }

    #[test]
    fn patch_insert_at_head_and_rejects_toggle_on_non_checklist_block() {
        let mut doc = Document::new(
            "inc-head",
            "Head Insertion",
            vec![Block::new(
                "p1",
                BlockKind::Paragraph {
                    text: "Existing body".into(),
                },
            )
            .unwrap()],
        )
        .unwrap();

        let toggle_err = DocumentPatch {
            expected_revision: 1,
            author: "ops-agent".into(),
            summary: "Wrong block type".into(),
            ops: vec![PatchOp::ToggleChecklist {
                block_id: "p1".into(),
                checked: true,
            }],
        };
        assert_eq!(
            doc.apply_patch(&toggle_err),
            Err(SchemaError::NotChecklistBlock("p1".into()))
        );

        let prepend = DocumentPatch {
            expected_revision: 1,
            author: "ops-agent".into(),
            summary: "Insert heading at start".into(),
            ops: vec![PatchOp::InsertAfter {
                after_block_id: None,
                block: Block::new(
                    "h1",
                    BlockKind::Heading {
                        level: 2,
                        text: "Preamble".into(),
                    },
                )
                .unwrap(),
            }],
        };
        assert_eq!(doc.apply_patch(&prepend).unwrap(), 2);
        assert_eq!(doc.blocks[0].id, "h1");
        assert_eq!(doc.blocks[1].id, "p1");
    }
}
