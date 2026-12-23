//! Dual-representation Markdown/Block documents with bidirectional parsing,
//! safe Markdown rendering, and atomic optimistic-concurrency patching.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::entity::{validate_entity_id, EntityKind, EntityRef};
use crate::error::SchemaError;

/// Visual tone for structured callout blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CalloutTone {
    /// Informational note (`[!NOTE]`).
    Info,
    /// Non-fatal caution or operational warning (`[!WARNING]`).
    Warning,
    /// High-severity critical alert (`[!CAUTION]`).
    Critical,
}

impl CalloutTone {
    /// Returns the GitHub-Flavored Markdown alert tag for this tone.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Info => "NOTE",
            Self::Warning => "WARNING",
            Self::Critical => "CAUTION",
        }
    }

    fn from_label(label: &str) -> Option<Self> {
        match label {
            "NOTE" => Some(Self::Info),
            "WARNING" => Some(Self::Warning),
            "CAUTION" => Some(Self::Critical),
            _ => None,
        }
    }
}

/// Typed content variant of a single dual-representation document block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BlockKind {
    /// Markdown heading (`level` in `1..=6`, single-line non-empty text).
    Heading {
        /// Heading depth between `1` and `6`.
        level: u8,
        /// Single-line heading label.
        text: String,
    },
    /// Plain or soft-wrapped Markdown paragraph.
    Paragraph {
        /// Paragraph text body.
        text: String,
    },
    /// Task checklist item (`- [ ]` or `- [x]`).
    ChecklistItem {
        /// Completion state of the checklist item.
        checked: bool,
        /// Single-line checklist description.
        text: String,
    },
    /// Fenced code block rendered with dynamic backtick fence length.
    CodeFence {
        /// Optional language tag (no whitespace, backticks, or control chars).
        language: String,
        /// Raw code content.
        code: String,
    },
    /// Single- or multi-line GitHub-Flavored Markdown callout block.
    Callout {
        /// Visual alert tone.
        tone: CalloutTone,
        /// Callout body (lines separated by `\n`).
        text: String,
    },
    /// Embedded link referencing another workspace [`EntityRef`].
    EntityEmbed {
        /// Target workspace entity.
        target: EntityRef,
        /// Single-line human-readable link caption (escaped on Markdown render).
        caption: String,
    },
}

impl BlockKind {
    /// Validates all structural and rendering safety invariants for this block variant.
    pub fn validate(&self) -> Result<(), SchemaError> {
        match self {
            Self::Heading { level, text } => {
                if !(1..=6).contains(level) {
                    return Err(SchemaError::InvalidHeadingLevel(*level));
                }
                if text.contains(['\n', '\r']) {
                    return Err(SchemaError::InvalidBlock(
                        "heading text must not contain newlines".into(),
                    ));
                }
                if text.trim().is_empty() {
                    return Err(SchemaError::InvalidBlock(
                        "heading text must not be empty".into(),
                    ));
                }
                Ok(())
            }
            Self::Paragraph { text } => {
                if text.trim().is_empty() {
                    return Err(SchemaError::InvalidBlock(
                        "paragraph text must not be empty".into(),
                    ));
                }
                Ok(())
            }
            Self::ChecklistItem { text, .. } => {
                if text.contains(['\n', '\r']) {
                    return Err(SchemaError::InvalidBlock(
                        "checklist item text must not contain newlines".into(),
                    ));
                }
                if text.trim().is_empty() {
                    return Err(SchemaError::InvalidBlock(
                        "checklist item text must not be empty".into(),
                    ));
                }
                Ok(())
            }
            Self::CodeFence { language, .. } => {
                if language
                    .chars()
                    .any(|c| c.is_whitespace() || c == '`' || c.is_control())
                {
                    return Err(SchemaError::InvalidBlock(
                        "code fence language must not contain whitespace, backticks, or control characters".into(),
                    ));
                }
                Ok(())
            }
            Self::Callout { text, .. } => {
                if text.trim().is_empty() {
                    return Err(SchemaError::InvalidBlock(
                        "callout text must not be empty".into(),
                    ));
                }
                Ok(())
            }
            Self::EntityEmbed { target, caption } => {
                validate_entity_id(&target.id)?;
                if caption.contains(['\n', '\r']) {
                    return Err(SchemaError::InvalidBlock(
                        "entity embed caption must not contain newlines".into(),
                    ));
                }
                if caption.trim().is_empty() {
                    return Err(SchemaError::InvalidBlock(
                        "entity embed caption must not be empty".into(),
                    ));
                }
                Ok(())
            }
        }
    }

    /// Deterministically renders this block into valid Markdown.
    pub fn render_markdown(&self) -> String {
        match self {
            Self::Heading { level, text } => {
                let hashes = "#".repeat(usize::from(*level));
                format!("{hashes} {text}")
            }
            Self::Paragraph { text } => text.clone(),
            Self::ChecklistItem { checked, text } => {
                let mark = if *checked { "x" } else { " " };
                format!("- [{mark}] {text}")
            }
            Self::CodeFence { language, code } => {
                let fence_len = max_backtick_run(code).max(2) + 1;
                let fence = "`".repeat(fence_len);
                if code.is_empty() {
                    format!("{fence}{language}\n{fence}")
                } else {
                    format!("{fence}{language}\n{code}\n{fence}")
                }
            }
            Self::Callout { tone, text } => {
                let label = tone.label();
                let mut lines = text.split('\n');
                let first = lines.next().unwrap_or_default();
                let mut out = if first.is_empty() {
                    format!("> [!{label}]")
                } else {
                    format!("> [!{label}] {first}")
                };
                for line in lines {
                    out.push('\n');
                    if line.is_empty() {
                        out.push('>');
                    } else {
                        out.push_str("> ");
                        out.push_str(line);
                    }
                }
                out
            }
            Self::EntityEmbed { target, caption } => {
                let escaped = escape_embed_caption(caption);
                let uri = target.to_uri();
                format!("> Embedded [{escaped}]({uri})")
            }
        }
    }
}

/// Single addressable block inside a dual-representation [`Document`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    /// Stable block identifier unique within its parent document.
    pub id: String,
    /// Typed content payload for this block.
    pub kind: BlockKind,
}

impl Block {
    /// Creates and validates a block with a stable identifier.
    pub fn new(id: impl Into<String>, kind: BlockKind) -> Result<Self, SchemaError> {
        let id = id.into();
        validate_entity_id(&id)?;
        kind.validate()?;
        Ok(Self { id, kind })
    }

    /// Re-validates this block's identifier and content invariants.
    pub fn validate(&self) -> Result<(), SchemaError> {
        validate_entity_id(&self.id)?;
        self.kind.validate()
    }
}

/// Single surgical block-level edit operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PatchOp {
    /// Inserts `block` at the start of the document (`None`) or after `after_block_id`.
    InsertAfter {
        /// Anchor block ID, or `None` to insert at index 0.
        after_block_id: Option<String>,
        /// New block to insert.
        block: Block,
    },
    /// Replaces the content of `block_id` while preserving its stable ID and position.
    ReplaceBlock {
        /// Target block identifier.
        block_id: String,
        /// Replacement block content.
        kind: BlockKind,
    },
    /// Toggles the `checked` flag of an existing `ChecklistItem` block.
    ToggleChecklist {
        /// Target checklist block identifier.
        block_id: String,
        /// New completion state.
        checked: bool,
    },
    /// Deletes an existing block by identifier.
    DeleteBlock {
        /// Target block identifier to remove.
        block_id: String,
    },
}

/// Optimistic-concurrency batch of block operations proposed by a human or agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentPatch {
    /// Document revision that this patch expects to apply against.
    pub expected_revision: u64,
    /// Non-empty, single-line identifier of the human or agent authoring this patch.
    pub author: String,
    /// Non-empty human-readable description of the change.
    pub summary: String,
    /// Non-empty ordered list of block operations applied atomically.
    pub ops: Vec<PatchOp>,
}

impl DocumentPatch {
    /// Validates patch metadata and non-emptiness prior to applying operations.
    pub fn validate(&self) -> Result<(), SchemaError> {
        if self.ops.is_empty() {
            return Err(SchemaError::EmptyPatch);
        }
        if self.author.trim().is_empty() || self.author.contains(['\n', '\r']) {
            return Err(SchemaError::InvalidPatch(
                "patch author must be non-empty and single-line".into(),
            ));
        }
        if self.summary.trim().is_empty() {
            return Err(SchemaError::InvalidPatch(
                "patch summary must not be empty".into(),
            ));
        }
        Ok(())
    }
}

/// Dual-representation workspace document (structured blocks + bidirectional Markdown view).
///
/// # Examples
///
/// ```
/// use workgraph_schema::Document;
///
/// let md = "# Incident Notes\n\n## Triage\n\n- [ ] Check route `198.51.100.0/24`";
/// let doc = Document::from_markdown("inc-10", md).unwrap();
/// assert_eq!(doc.title, "Incident Notes");
/// assert_eq!(doc.blocks.len(), 2);
/// assert_eq!(doc.render_markdown(), md);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Document {
    /// Canonical `workgraph://document/<id>` reference for this document.
    pub doc_ref: EntityRef,
    /// Single-line non-empty document title (rendered as `# <title>`).
    pub title: String,
    /// Monotonically increasing revision number (starts at `1`).
    pub revision: u64,
    /// Ordered list of uniquely identified blocks.
    pub blocks: Vec<Block>,
}

impl Document {
    /// Creates a validated revision-1 document.
    pub fn new(
        id: impl Into<String>,
        title: impl Into<String>,
        blocks: Vec<Block>,
    ) -> Result<Self, SchemaError> {
        let doc = Self {
            doc_ref: EntityRef::new(EntityKind::Document, id)?,
            title: title.into(),
            revision: 1,
            blocks,
        };
        doc.validate()?;
        Ok(doc)
    }

    /// Validates all document metadata and block invariants (useful after deserialization).
    pub fn validate(&self) -> Result<(), SchemaError> {
        if self.doc_ref.kind != EntityKind::Document {
            return Err(SchemaError::InvalidDocument(format!(
                "document ref must have kind 'document', got '{}'",
                self.doc_ref.kind
            )));
        }
        validate_entity_id(&self.doc_ref.id)?;
        validate_title(&self.title)?;
        if self.revision == 0 {
            return Err(SchemaError::InvalidDocument(
                "document revision must be at least 1".into(),
            ));
        }
        let mut seen = BTreeSet::new();
        for block in &self.blocks {
            block.validate()?;
            if !seen.insert(block.id.as_str()) {
                return Err(SchemaError::DuplicateBlockId(block.id.clone()));
            }
        }
        Ok(())
    }

    /// Atomically validates and applies `patch` against this document, bumping `revision` on success.
    ///
    /// On any validation, concurrency, overflow, or operation failure, `self` is left completely unchanged.
    pub fn apply_patch(&mut self, patch: &DocumentPatch) -> Result<u64, SchemaError> {
        patch.validate()?;
        self.validate()?;

        if patch.expected_revision != self.revision {
            return Err(SchemaError::RevisionConflict {
                expected: patch.expected_revision,
                actual: self.revision,
            });
        }

        let next_revision = self
            .revision
            .checked_add(1)
            .ok_or(SchemaError::RevisionOverflow)?;

        let mut staged = self.blocks.clone();
        for op in &patch.ops {
            apply_single_op(&mut staged, op)?;
        }

        self.blocks = staged;
        self.revision = next_revision;
        Ok(self.revision)
    }

    /// Extracts every embedded [`EntityRef`] referenced by `EntityEmbed` blocks in document order.
    pub fn embedded_entities(&self) -> Vec<EntityRef> {
        let mut refs = Vec::new();
        for block in &self.blocks {
            if let BlockKind::EntityEmbed { target, .. } = &block.kind {
                refs.push(target.clone());
            }
        }
        refs
    }

    /// Deterministically renders the structured document into human-readable Markdown.
    pub fn render_markdown(&self) -> String {
        let mut sections = Vec::with_capacity(self.blocks.len() + 1);
        sections.push(format!("# {}", self.title));
        for block in &self.blocks {
            sections.push(block.kind.render_markdown());
        }
        sections.join("\n\n")
    }

    /// Renders Markdown with `<!-- wg:block:<id> -->` HTML comments preceding every block
    /// so [`Document::from_markdown`] can preserve exact block identifiers across round-trips.
    pub fn render_markdown_with_anchors(&self) -> String {
        let mut sections = Vec::with_capacity(self.blocks.len() + 1);
        sections.push(format!("# {}", self.title));
        for block in &self.blocks {
            sections.push(format!(
                "<!-- wg:block:{} -->\n{}",
                block.id,
                block.kind.render_markdown()
            ));
        }
        sections.join("\n\n")
    }

    /// Deterministically parses Markdown into a validated revision-1 [`Document`].
    ///
    /// Supports:
    /// - Top-level `# <title>` document title.
    /// - Headings (`#`..=`######`), checklists (`- [ ]` / `- [x]`), fenced code blocks
    ///   (3+ backticks with optional language), multi-line GFM callouts
    ///   (`> [!NOTE]`, `> [!WARNING]`, `> [!CAUTION]`), entity embeds
    ///   (`> Embedded [caption](workgraph://<kind>/<id>)`), and paragraphs.
    /// - Stable sequential block identifiers (`b1`, `b2`, ...) OR exact identifier
    ///   preservation when `<!-- wg:block:<id> -->` anchor comments precede blocks.
    pub fn from_markdown(id: impl Into<String>, markdown: &str) -> Result<Self, SchemaError> {
        let normalized = markdown.replace("\r\n", "\n");
        if normalized.contains('\r') {
            return Err(SchemaError::InvalidMarkdown(
                "bare carriage returns are not supported".into(),
            ));
        }

        let lines: Vec<&str> = normalized.split('\n').collect();
        let mut idx = 0;

        while idx < lines.len() && lines[idx].trim().is_empty() {
            idx += 1;
        }
        if idx >= lines.len() {
            return Err(SchemaError::InvalidMarkdown(
                "document must start with a top-level '# <title>' heading".into(),
            ));
        }

        let title_line = lines[idx];
        let Some(raw_title) = title_line.strip_prefix("# ") else {
            return Err(SchemaError::InvalidMarkdown(
                "document must start with a top-level '# <title>' heading".into(),
            ));
        };
        validate_title(raw_title)?;
        let title = raw_title.to_string();
        idx += 1;

        let mut parsed: Vec<(Option<String>, BlockKind)> = Vec::new();
        let mut pending_anchor: Option<String> = None;

        while idx < lines.len() {
            let line = lines[idx];
            if line.trim().is_empty() {
                idx += 1;
                continue;
            }

            if let Some(anchor_res) = parse_block_anchor(line) {
                let anchor_id = anchor_res?;
                if pending_anchor.is_some() {
                    return Err(SchemaError::InvalidMarkdown(
                        "consecutive block anchors without an intervening block".into(),
                    ));
                }
                pending_anchor = Some(anchor_id);
                idx += 1;
                continue;
            }

            if let Some((fence_len, language)) = parse_fence_open(line) {
                idx += 1;
                let mut code_lines = Vec::new();
                let mut closed = false;
                while idx < lines.len() {
                    if is_fence_close(lines[idx], fence_len) {
                        idx += 1;
                        closed = true;
                        break;
                    }
                    code_lines.push(lines[idx]);
                    idx += 1;
                }
                if !closed {
                    return Err(SchemaError::InvalidMarkdown(
                        "unclosed fenced code block".into(),
                    ));
                }
                let kind = BlockKind::CodeFence {
                    language: language.to_string(),
                    code: code_lines.join("\n"),
                };
                kind.validate()?;
                parsed.push((pending_anchor.take(), kind));
                continue;
            }

            if let Some((level, text)) = parse_heading(line) {
                let kind = BlockKind::Heading {
                    level,
                    text: text.to_string(),
                };
                kind.validate()?;
                parsed.push((pending_anchor.take(), kind));
                idx += 1;
                continue;
            }

            if let Some((checked, text)) = parse_checklist_item(line) {
                let kind = BlockKind::ChecklistItem {
                    checked,
                    text: text.to_string(),
                };
                kind.validate()?;
                parsed.push((pending_anchor.take(), kind));
                idx += 1;
                continue;
            }

            if let Some((tone, first_text)) = parse_callout_start(line) {
                idx += 1;
                let mut cont_lines = Vec::new();
                while idx < lines.len()
                    && lines[idx].starts_with('>')
                    && parse_callout_start(lines[idx]).is_none()
                    && !lines[idx].starts_with("> Embedded [")
                {
                    let stripped = lines[idx]
                        .strip_prefix("> ")
                        .or_else(|| lines[idx].strip_prefix('>'))
                        .unwrap_or_default();
                    cont_lines.push(stripped);
                    idx += 1;
                }
                let text = match first_text {
                    Some(first) => {
                        let mut all = Vec::with_capacity(1 + cont_lines.len());
                        all.push(first);
                        all.extend(cont_lines);
                        all.join("\n")
                    }
                    None => cont_lines.join("\n"),
                };
                let kind = BlockKind::Callout { tone, text };
                kind.validate()?;
                parsed.push((pending_anchor.take(), kind));
                continue;
            }

            if line.starts_with("> Embedded [") {
                let (target, caption) = parse_entity_embed(line)?;
                let kind = BlockKind::EntityEmbed { target, caption };
                kind.validate()?;
                parsed.push((pending_anchor.take(), kind));
                idx += 1;
                continue;
            }

            // Paragraph: collect contiguous lines until blank line or another block starter.
            let mut para_lines = vec![line];
            idx += 1;
            while idx < lines.len()
                && !lines[idx].trim().is_empty()
                && !is_block_starter(lines[idx])
            {
                para_lines.push(lines[idx]);
                idx += 1;
            }
            let kind = BlockKind::Paragraph {
                text: para_lines.join("\n"),
            };
            kind.validate()?;
            parsed.push((pending_anchor.take(), kind));
        }

        if pending_anchor.is_some() {
            return Err(SchemaError::InvalidMarkdown(
                "dangling block anchor at end of document".into(),
            ));
        }

        let mut reserved = BTreeSet::new();
        for (opt_id, _) in &parsed {
            if let Some(anchor_id) = opt_id {
                if !reserved.insert(anchor_id.clone()) {
                    return Err(SchemaError::DuplicateBlockId(anchor_id.clone()));
                }
            }
        }

        let mut next_auto: usize = 1;
        let mut blocks = Vec::with_capacity(parsed.len());
        for (opt_id, kind) in parsed {
            let block_id = match opt_id {
                Some(anchor_id) => anchor_id,
                None => loop {
                    let candidate = format!("b{next_auto}");
                    next_auto += 1;
                    if reserved.insert(candidate.clone()) {
                        break candidate;
                    }
                },
            };
            blocks.push(Block::new(block_id, kind)?);
        }

        Self::new(id, title, blocks)
    }
}

fn validate_title(title: &str) -> Result<(), SchemaError> {
    if title.trim().is_empty() {
        return Err(SchemaError::InvalidTitle("title must not be empty".into()));
    }
    if title
        .chars()
        .any(|c| c == '\n' || c == '\r' || c.is_control())
    {
        return Err(SchemaError::InvalidTitle(
            "title must not contain newlines or control characters".into(),
        ));
    }
    Ok(())
}

fn max_backtick_run(text: &str) -> usize {
    let mut best = 0usize;
    let mut current = 0usize;
    for b in text.bytes() {
        if b == b'`' {
            current += 1;
            if current > best {
                best = current;
            }
        } else {
            current = 0;
        }
    }
    best
}

fn escape_embed_caption(caption: &str) -> String {
    let mut out = String::with_capacity(caption.len());
    for ch in caption.chars() {
        if matches!(ch, '\\' | '[' | ']' | '(' | ')') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn parse_block_anchor(line: &str) -> Option<Result<String, SchemaError>> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix("<!-- wg:block:")?;
    let Some(raw_id) = rest.strip_suffix("-->") else {
        return Some(Err(SchemaError::InvalidMarkdown(
            "unclosed block anchor comment".into(),
        )));
    };
    let id = raw_id.trim();
    match validate_entity_id(id) {
        Ok(()) => Some(Ok(id.to_string())),
        Err(err) => Some(Err(err)),
    }
}

fn parse_fence_open(line: &str) -> Option<(usize, &str)> {
    let fence_len = line.bytes().take_while(|&b| b == b'`').count();
    if fence_len < 3 {
        return None;
    }
    let language = line[fence_len..].trim_end_matches([' ', '\t']);
    Some((fence_len, language))
}

fn is_fence_close(line: &str, min_len: usize) -> bool {
    let trimmed = line.trim_end_matches([' ', '\t']);
    trimmed.len() >= min_len && trimmed.bytes().all(|b| b == b'`')
}

fn parse_heading(line: &str) -> Option<(u8, &str)> {
    let hashes = line.bytes().take_while(|&b| b == b'#').count();
    if !(1..=6).contains(&hashes) {
        return None;
    }
    let rest = line[hashes..].strip_prefix(' ')?;
    let level = u8::try_from(hashes).ok()?;
    Some((level, rest))
}

fn parse_checklist_item(line: &str) -> Option<(bool, &str)> {
    if let Some(rest) = line.strip_prefix("- [ ] ") {
        return Some((false, rest));
    }
    if let Some(rest) = line
        .strip_prefix("- [x] ")
        .or_else(|| line.strip_prefix("- [X] "))
    {
        return Some((true, rest));
    }
    None
}

fn parse_callout_start(line: &str) -> Option<(CalloutTone, Option<&str>)> {
    let rest = line.strip_prefix("> [!")?;
    let (label, after) = rest.split_once(']')?;
    let tone = CalloutTone::from_label(label)?;
    if after.is_empty() {
        Some((tone, None))
    } else if let Some(text) = after.strip_prefix(' ') {
        Some((tone, Some(text)))
    } else {
        None
    }
}

fn parse_entity_embed(line: &str) -> Result<(EntityRef, String), SchemaError> {
    let Some(rest) = line.strip_prefix("> Embedded [") else {
        return Err(SchemaError::InvalidMarkdown(
            "expected entity embed prefix '> Embedded ['".into(),
        ));
    };
    let Some(without_close) = rest.strip_suffix(')') else {
        return Err(SchemaError::InvalidMarkdown(
            "entity embed must end with ')'".into(),
        ));
    };

    let mut caption = String::new();
    let mut chars = without_close.char_indices().peekable();
    let mut uri_start = None;

    while let Some((_, ch)) = chars.next() {
        if ch == '\\' {
            let Some((_, escaped)) = chars.next() else {
                return Err(SchemaError::InvalidMarkdown(
                    "dangling escape in entity embed caption".into(),
                ));
            };
            if matches!(escaped, '\\' | '[' | ']' | '(' | ')') {
                caption.push(escaped);
            } else {
                caption.push('\\');
                caption.push(escaped);
            }
        } else if ch == ']' {
            if let Some(&(next_idx, '(')) = chars.peek() {
                uri_start = Some(next_idx + 1);
                break;
            }
            return Err(SchemaError::InvalidMarkdown(
                "unescaped ']' in entity embed caption".into(),
            ));
        } else {
            caption.push(ch);
        }
    }

    let Some(start) = uri_start else {
        return Err(SchemaError::InvalidMarkdown(
            "missing '](' separator in entity embed".into(),
        ));
    };

    let raw_uri = &without_close[start..];
    let target = EntityRef::parse_uri(raw_uri)?;
    Ok((target, caption))
}

fn is_block_starter(line: &str) -> bool {
    parse_block_anchor(line).is_some()
        || parse_fence_open(line).is_some()
        || parse_heading(line).is_some()
        || parse_checklist_item(line).is_some()
        || parse_callout_start(line).is_some()
        || line.starts_with("> Embedded [")
}

fn apply_single_op(blocks: &mut Vec<Block>, op: &PatchOp) -> Result<(), SchemaError> {
    match op {
        PatchOp::InsertAfter {
            after_block_id,
            block,
        } => {
            block.validate()?;
            if blocks.iter().any(|existing| existing.id == block.id) {
                return Err(SchemaError::DuplicateBlockId(block.id.clone()));
            }
            match after_block_id {
                None => blocks.insert(0, block.clone()),
                Some(anchor) => {
                    let Some(pos) = blocks.iter().position(|b| &b.id == anchor) else {
                        return Err(SchemaError::BlockNotFound(anchor.clone()));
                    };
                    blocks.insert(pos + 1, block.clone());
                }
            }
            Ok(())
        }
        PatchOp::ReplaceBlock { block_id, kind } => {
            kind.validate()?;
            let Some(slot) = blocks.iter_mut().find(|b| &b.id == block_id) else {
                return Err(SchemaError::BlockNotFound(block_id.clone()));
            };
            slot.kind = kind.clone();
            Ok(())
        }
        PatchOp::ToggleChecklist { block_id, checked } => {
            let Some(slot) = blocks.iter_mut().find(|b| &b.id == block_id) else {
                return Err(SchemaError::BlockNotFound(block_id.clone()));
            };
            match &mut slot.kind {
                BlockKind::ChecklistItem { checked: flag, .. } => {
                    *flag = *checked;
                    Ok(())
                }
                _ => Err(SchemaError::NotChecklistBlock(block_id.clone())),
            }
        }
        PatchOp::DeleteBlock { block_id } => {
            let Some(pos) = blocks.iter().position(|b| &b.id == block_id) else {
                return Err(SchemaError::BlockNotFound(block_id.clone()));
            };
            blocks.remove(pos);
            Ok(())
        }
    }
}
