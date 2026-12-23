//! Markdown + YAML-subset frontmatter parser for Waybook executable SOPs.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use crate::model::{Obligation, RiskTier, SopSpec, SopStep, SpecError, StepKind};
use crate::validate::validate_sop;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KnownKey {
    Id,
    Title,
    Version,
    Owner,
    ReviewCycleDays,
    RiskTier,
    Schedule,
    Escalation,
    AllowedTools,
    Triggers,
}

impl KnownKey {
    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "id" => Some(Self::Id),
            "title" => Some(Self::Title),
            "version" => Some(Self::Version),
            "owner" => Some(Self::Owner),
            "review_cycle_days" => Some(Self::ReviewCycleDays),
            "risk_tier" => Some(Self::RiskTier),
            "schedule" => Some(Self::Schedule),
            "escalation" => Some(Self::Escalation),
            "allowed_tools" => Some(Self::AllowedTools),
            "triggers" => Some(Self::Triggers),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Id => "id",
            Self::Title => "title",
            Self::Version => "version",
            Self::Owner => "owner",
            Self::ReviewCycleDays => "review_cycle_days",
            Self::RiskTier => "risk_tier",
            Self::Schedule => "schedule",
            Self::Escalation => "escalation",
            Self::AllowedTools => "allowed_tools",
            Self::Triggers => "triggers",
        }
    }

    fn is_list(self) -> bool {
        matches!(self, Self::AllowedTools | Self::Triggers)
    }
}

/// Parses and statically validates a Markdown + YAML frontmatter SOP document.
pub fn parse_sop(markdown: &str) -> Result<SopSpec, SpecError> {
    let (frontmatter, body) = split_frontmatter(markdown)?;
    let (scalars, lists) = parse_yaml_subset(frontmatter)?;

    let id = required_scalar(&scalars, "id")?;
    let title = required_scalar(&scalars, "title")?;
    let version = required_scalar(&scalars, "version")?;
    let owner = required_scalar(&scalars, "owner")?;

    let review_cycle_raw = required_scalar(&scalars, "review_cycle_days")?;
    let review_cycle_days =
        review_cycle_raw
            .parse::<u32>()
            .map_err(|_| SpecError::InvalidField {
                field: "review_cycle_days",
                detail: format!("expected positive integer, got '{review_cycle_raw}'"),
            })?;
    if review_cycle_days == 0 {
        return Err(SpecError::InvalidField {
            field: "review_cycle_days",
            detail: "must be greater than 0".into(),
        });
    }

    let risk_tier = match scalars.get("risk_tier") {
        Some(raw) => RiskTier::from_str(raw)?,
        None => RiskTier::L0ReadOnly,
    };

    let allowed_tools = lists
        .get("allowed_tools")
        .cloned()
        .ok_or(SpecError::MissingField("allowed_tools"))?;
    let triggers = lists.get("triggers").cloned().unwrap_or_default();
    let schedule = scalars.get("schedule").cloned();
    let escalation = scalars.get("escalation").cloned();

    let steps = parse_steps(body)?;
    if steps.is_empty() {
        return Err(SpecError::NoSteps);
    }

    let spec = SopSpec {
        id,
        title,
        version,
        owner,
        review_cycle_days,
        risk_tier,
        allowed_tools,
        triggers,
        schedule,
        escalation,
        steps,
    };
    validate_sop(&spec)?;
    Ok(spec)
}

fn split_frontmatter(input: &str) -> Result<(&str, &str), SpecError> {
    let normalized = input.trim_start_matches('\u{feff}');
    let Some(first_nl) = normalized.find('\n') else {
        return Err(SpecError::MissingFrontmatter);
    };
    let open_line = &normalized[..first_nl];
    if open_line.trim_end_matches([' ', '\t', '\r']) != "---" {
        return Err(SpecError::MissingFrontmatter);
    }

    let rest = &normalized[first_nl + 1..];
    let mut pos = 0;
    while pos <= rest.len() {
        let slice = &rest[pos..];
        let (line, next_pos, at_eof) = match slice.find('\n') {
            Some(rel) => (&slice[..rel], pos + rel + 1, false),
            None => (slice, rest.len(), true),
        };
        if line.trim_end_matches([' ', '\t', '\r']) == "---" {
            let fm = &rest[..pos];
            let body = &rest[next_pos..];
            return Ok((fm, body));
        }
        if at_eof {
            break;
        }
        pos = next_pos;
    }

    Err(SpecError::MissingFrontmatter)
}

type ParsedFrontmatter = (
    BTreeMap<&'static str, String>,
    BTreeMap<&'static str, Vec<String>>,
);

fn parse_yaml_subset(fm: &str) -> Result<ParsedFrontmatter, SpecError> {
    let mut scalars: BTreeMap<&'static str, String> = BTreeMap::new();
    let mut lists: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    let mut seen_keys: BTreeSet<&'static str> = BTreeSet::new();
    let mut current_list_key: Option<KnownKey> = None;

    for raw_line in fm.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        if let Some(item_rest) = strip_yaml_list_marker(trimmed) {
            let Some(list_key) = current_list_key else {
                return Err(SpecError::InvalidField {
                    field: "frontmatter",
                    detail: format!("orphan list item outside any list key: '{trimmed}'"),
                });
            };
            let cleaned = strip_inline_comment(item_rest, list_key.as_str())?;
            let value = parse_scalar_value(list_key.as_str(), cleaned)?;
            if value.is_empty() {
                return Err(SpecError::InvalidField {
                    field: list_key.as_str(),
                    detail: "empty list item is not allowed".into(),
                });
            }
            lists.entry(list_key.as_str()).or_default().push(value);
            continue;
        }

        current_list_key = None;
        let Some((raw_key, raw_val)) = trimmed.split_once(':') else {
            return Err(SpecError::InvalidField {
                field: "frontmatter",
                detail: format!("unparseable frontmatter line: '{trimmed}'"),
            });
        };
        let key_str = raw_key.trim();
        if key_str.is_empty() || key_str.chars().any(char::is_whitespace) {
            return Err(SpecError::InvalidField {
                field: "frontmatter",
                detail: format!("invalid frontmatter key: '{key_str}'"),
            });
        }

        let Some(known) = KnownKey::parse(key_str) else {
            return Err(SpecError::UnknownField(key_str.to_string()));
        };
        let field = known.as_str();
        if !seen_keys.insert(field) {
            return Err(SpecError::DuplicateField(field.to_string()));
        }

        let val = strip_inline_comment(raw_val.trim(), field)?;
        if known.is_list() {
            if val.is_empty() {
                current_list_key = Some(known);
                lists.insert(field, Vec::new());
            } else if val.starts_with('[') {
                let items = parse_inline_list(field, val)?;
                lists.insert(field, items);
            } else {
                return Err(SpecError::InvalidField {
                    field,
                    detail: format!("expected YAML list ('[...]' or block list), got '{val}'"),
                });
            }
        } else {
            if val.is_empty() {
                return Err(SpecError::InvalidField {
                    field,
                    detail: "scalar value must not be empty".into(),
                });
            }
            if val.starts_with('[') {
                return Err(SpecError::InvalidField {
                    field,
                    detail: "expected scalar value, got inline list".into(),
                });
            }
            let parsed = parse_scalar_value(field, val)?;
            if parsed.is_empty() {
                return Err(SpecError::InvalidField {
                    field,
                    detail: "scalar value must not be empty".into(),
                });
            }
            scalars.insert(field, parsed);
        }
    }

    Ok((scalars, lists))
}

fn strip_yaml_list_marker(trimmed: &str) -> Option<&str> {
    if trimmed == "-" {
        Some("")
    } else if let Some(rest) = trimmed.strip_prefix("- ") {
        Some(rest)
    } else {
        trimmed.strip_prefix("-\t")
    }
}

fn strip_inline_comment<'a>(input: &'a str, field: &'static str) -> Result<&'a str, SpecError> {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut prev_is_ws = true;

    for (idx, ch) in input.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            prev_is_ws = false;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            prev_is_ws = false;
            continue;
        }

        match ch {
            '"' => {
                in_double = true;
                prev_is_ws = false;
            }
            '\'' => {
                in_single = true;
                prev_is_ws = false;
            }
            '#' if prev_is_ws => {
                return Ok(input[..idx].trim_end());
            }
            c if c.is_whitespace() => {
                prev_is_ws = true;
            }
            _ => {
                prev_is_ws = false;
            }
        }
    }

    if in_single || in_double {
        return Err(SpecError::InvalidField {
            field,
            detail: "unterminated quoted string".into(),
        });
    }

    Ok(input.trim_end())
}

fn parse_scalar_value(field: &'static str, raw: &str) -> Result<String, SpecError> {
    let s = raw.trim();
    if let Some(after_open) = s.strip_prefix('"') {
        let mut out = String::with_capacity(after_open.len());
        let mut chars = after_open.chars();
        let mut closed = false;
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                let Some(next) = chars.next() else {
                    return Err(SpecError::InvalidField {
                        field,
                        detail: "dangling escape inside double-quoted string".into(),
                    });
                };
                match next {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    'r' => out.push('\r'),
                    other => {
                        out.push('\\');
                        out.push(other);
                    }
                }
            } else if ch == '"' {
                closed = true;
                break;
            } else {
                out.push(ch);
            }
        }
        if !closed {
            return Err(SpecError::InvalidField {
                field,
                detail: "unterminated double-quoted string".into(),
            });
        }
        if !chars.as_str().trim().is_empty() {
            return Err(SpecError::InvalidField {
                field,
                detail: format!(
                    "unexpected trailing characters after closing quote: '{}'",
                    chars.as_str().trim()
                ),
            });
        }
        return Ok(out);
    }

    if let Some(after_open) = s.strip_prefix('\'') {
        let mut out = String::with_capacity(after_open.len());
        let mut chars = after_open.chars().peekable();
        let mut closed = false;
        while let Some(ch) = chars.next() {
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    let _ = chars.next();
                    out.push('\'');
                } else {
                    closed = true;
                    break;
                }
            } else {
                out.push(ch);
            }
        }
        if !closed {
            return Err(SpecError::InvalidField {
                field,
                detail: "unterminated single-quoted string".into(),
            });
        }
        let remainder: String = chars.collect();
        if !remainder.trim().is_empty() {
            return Err(SpecError::InvalidField {
                field,
                detail: format!(
                    "unexpected trailing characters after closing quote: '{}'",
                    remainder.trim()
                ),
            });
        }
        return Ok(out);
    }

    Ok(s.to_string())
}

fn parse_inline_list(field: &'static str, raw: &str) -> Result<Vec<String>, SpecError> {
    let Some(inner) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return Err(SpecError::InvalidField {
            field,
            detail: format!("malformed inline list: '{raw}'"),
        });
    };

    if inner.trim().is_empty() {
        return Ok(Vec::new());
    }

    let mut items = Vec::new();
    let mut start = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for (idx, ch) in inner.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            ',' => {
                let raw_item = inner[start..idx].trim();
                let parsed = parse_inline_list_item(field, raw_item)?;
                items.push(parsed);
                start = idx + 1;
            }
            _ => {}
        }
    }

    if in_single || in_double {
        return Err(SpecError::InvalidField {
            field,
            detail: "unterminated quoted string in inline list".into(),
        });
    }

    let last_raw = inner[start..].trim();
    items.push(parse_inline_list_item(field, last_raw)?);
    Ok(items)
}

fn parse_inline_list_item(field: &'static str, raw_item: &str) -> Result<String, SpecError> {
    if raw_item.is_empty() {
        return Err(SpecError::InvalidField {
            field,
            detail: "empty item in inline list is not allowed".into(),
        });
    }
    let parsed = parse_scalar_value(field, raw_item)?;
    if parsed.is_empty() {
        return Err(SpecError::InvalidField {
            field,
            detail: "empty item in inline list is not allowed".into(),
        });
    }
    Ok(parsed)
}

fn required_scalar(
    map: &BTreeMap<&'static str, String>,
    key: &'static str,
) -> Result<String, SpecError> {
    map.get(key)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or(SpecError::MissingField(key))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CodeFence {
    marker: char,
    len: usize,
}

/// Updates CommonMark fenced code block state (` ``` ` or `~~~`).
/// Returns `true` if `line` itself opened or closed a fence.
fn update_code_fence(line: &str, state: &mut Option<CodeFence>) -> bool {
    let stripped = strip_up_to_three_spaces(line.trim_end_matches('\r'));
    let mut chars = stripped.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if first != '`' && first != '~' {
        return false;
    }
    let mut count = 1usize;
    let mut rest_idx = first.len_utf8();
    for ch in chars {
        if ch == first {
            count += 1;
            rest_idx += ch.len_utf8();
        } else {
            break;
        }
    }
    if count < 3 {
        return false;
    }
    let rest = &stripped[rest_idx..];

    if let Some(open) = *state {
        if open.marker == first && count >= open.len && rest.trim().is_empty() {
            *state = None;
            return true;
        }
        return false;
    }

    if first == '`' && rest.contains('`') {
        return false;
    }
    *state = Some(CodeFence {
        marker: first,
        len: count,
    });
    true
}

fn strip_up_to_three_spaces(s: &str) -> &str {
    let mut stripped = s;
    for _ in 0..3 {
        if let Some(next) = stripped.strip_prefix(' ') {
            stripped = next;
        } else {
            break;
        }
    }
    stripped
}

fn is_non_step_h1_or_h2(line: &str) -> bool {
    let s = strip_up_to_three_spaces(line.trim_end_matches('\r'));
    s == "#" || s.starts_with("# ") || s == "##" || s.starts_with("## ")
}

fn parse_steps(body: &str) -> Result<Vec<SopStep>, SpecError> {
    let mut steps = Vec::new();
    let mut current: Option<(String, String, Vec<String>)> = None;
    let mut fence: Option<CodeFence> = None;

    for raw_line in body.lines() {
        let line = raw_line.trim_end_matches('\r');
        let fence_toggled = update_code_fence(line, &mut fence);
        let in_fence = fence.is_some() || fence_toggled;

        if !in_fence {
            let trimmed = strip_up_to_three_spaces(line).trim_end();
            if let Some(header) = trimmed.strip_prefix("## Step ") {
                if let Some((id, title, lines)) = current.take() {
                    steps.push(build_step(id, title, &lines)?);
                }
                let Some((id_part, title_part)) = header.split_once(':') else {
                    return Err(SpecError::InvalidStep {
                        step_id: header.trim().to_string(),
                        field: "header",
                        detail: "expected '## Step <id>: <title>'".into(),
                    });
                };
                let id = id_part.trim().to_string();
                let title = title_part.trim().to_string();
                current = Some((id, title, Vec::new()));
                continue;
            }

            if is_non_step_h1_or_h2(line) {
                if let Some((id, title, lines)) = current.take() {
                    steps.push(build_step(id, title, &lines)?);
                }
                continue;
            }
        }

        if let Some((_, _, ref mut lines)) = current {
            lines.push(line.to_string());
        }
    }

    if let Some((id, title, lines)) = current {
        steps.push(build_step(id, title, &lines)?);
    }

    Ok(steps)
}

fn build_step(id: String, title: String, lines: &[String]) -> Result<SopStep, SpecError> {
    let mut kind: Option<StepKind> = None;
    let mut obligation = Obligation::Must;
    let mut tool: Option<String> = None;
    let mut when: Option<String> = None;
    let mut retry_max: u32 = 0;
    let mut retry_backoff_ms: u64 = 0;
    let mut timeout_ms: Option<u64> = None;
    let mut seen_meta: BTreeSet<&'static str> = BTreeSet::new();
    let mut in_metadata = true;
    let mut saw_any_metadata = false;
    let mut fence: Option<CodeFence> = None;
    let mut body_lines: Vec<&str> = Vec::new();

    for line in lines {
        if in_metadata {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                if saw_any_metadata {
                    in_metadata = false;
                }
                continue;
            }

            if update_code_fence(line, &mut fence) {
                in_metadata = false;
                body_lines.push(line.as_str());
                continue;
            }

            if let Some(val) = trimmed.strip_prefix("- kind:") {
                ensure_unique_meta(&id, trimmed, "kind", &mut seen_meta)?;
                let cleaned = parse_step_meta_value(&id, trimmed, "kind", val)?;
                kind = Some(match cleaned.as_str() {
                    "deterministic" => StepKind::Deterministic,
                    "agentic" => StepKind::Agentic,
                    "human_gate" => StepKind::HumanGate,
                    other => {
                        return Err(SpecError::InvalidStep {
                            step_id: id,
                            field: "kind",
                            detail: format!("unknown kind '{other}'"),
                        });
                    }
                });
                saw_any_metadata = true;
                continue;
            }

            if let Some(val) = trimmed.strip_prefix("- obligation:") {
                ensure_unique_meta(&id, trimmed, "obligation", &mut seen_meta)?;
                let cleaned = parse_step_meta_value(&id, trimmed, "obligation", val)?;
                obligation = match cleaned.to_ascii_uppercase().as_str() {
                    "MUST" => Obligation::Must,
                    "SHOULD" => Obligation::Should,
                    "MAY" => Obligation::May,
                    other => {
                        return Err(SpecError::InvalidStep {
                            step_id: id,
                            field: "obligation",
                            detail: format!("unknown obligation '{other}'"),
                        });
                    }
                };
                saw_any_metadata = true;
                continue;
            }

            if let Some(val) = trimmed.strip_prefix("- tool:") {
                ensure_unique_meta(&id, trimmed, "tool", &mut seen_meta)?;
                let cleaned = parse_step_meta_value(&id, trimmed, "tool", val)?;
                if cleaned.is_empty() {
                    return Err(SpecError::InvalidStepMetadata {
                        step_id: id,
                        line: trimmed.to_string(),
                        detail: "'- tool:' value must not be empty".into(),
                    });
                }
                tool = Some(cleaned);
                saw_any_metadata = true;
                continue;
            }

            if let Some(val) = trimmed.strip_prefix("- when:") {
                ensure_unique_meta(&id, trimmed, "when", &mut seen_meta)?;
                let cleaned = parse_step_meta_value(&id, trimmed, "when", val)?;
                if cleaned.is_empty() {
                    return Err(SpecError::InvalidStepMetadata {
                        step_id: id,
                        line: trimmed.to_string(),
                        detail: "'- when:' value must not be empty".into(),
                    });
                }
                when = Some(cleaned);
                saw_any_metadata = true;
                continue;
            }

            if let Some(val) = trimmed.strip_prefix("- retry_max:") {
                ensure_unique_meta(&id, trimmed, "retry_max", &mut seen_meta)?;
                let cleaned = parse_step_meta_value(&id, trimmed, "retry_max", val)?;
                retry_max = cleaned
                    .parse::<u32>()
                    .map_err(|_| SpecError::InvalidStep {
                        step_id: id.clone(),
                        field: "retry_max",
                        detail: format!("expected non-negative integer, got '{cleaned}'"),
                    })?;
                saw_any_metadata = true;
                continue;
            }

            if let Some(val) = trimmed.strip_prefix("- retry_backoff_ms:") {
                ensure_unique_meta(&id, trimmed, "retry_backoff_ms", &mut seen_meta)?;
                let cleaned = parse_step_meta_value(&id, trimmed, "retry_backoff_ms", val)?;
                retry_backoff_ms = cleaned
                    .parse::<u64>()
                    .map_err(|_| SpecError::InvalidStep {
                        step_id: id.clone(),
                        field: "retry_backoff_ms",
                        detail: format!("expected non-negative integer, got '{cleaned}'"),
                    })?;
                saw_any_metadata = true;
                continue;
            }

            if let Some(val) = trimmed.strip_prefix("- timeout_ms:") {
                ensure_unique_meta(&id, trimmed, "timeout_ms", &mut seen_meta)?;
                let cleaned = parse_step_meta_value(&id, trimmed, "timeout_ms", val)?;
                let parsed = cleaned
                    .parse::<u64>()
                    .map_err(|_| SpecError::InvalidStep {
                        step_id: id.clone(),
                        field: "timeout_ms",
                        detail: format!("expected positive integer, got '{cleaned}'"),
                    })?;
                timeout_ms = Some(parsed);
                saw_any_metadata = true;
                continue;
            }

            if let Some(detail) = detect_malformed_metadata_line(trimmed, saw_any_metadata) {
                return Err(SpecError::InvalidStepMetadata {
                    step_id: id,
                    line: trimmed.to_string(),
                    detail,
                });
            }

            in_metadata = false;
            body_lines.push(line.as_str());
        } else {
            let _ = update_code_fence(line, &mut fence);
            body_lines.push(line.as_str());
        }
    }

    let Some(kind) = kind else {
        return Err(SpecError::InvalidStepMetadata {
            step_id: id,
            line: String::new(),
            detail: "missing required '- kind:' metadata directive at top of step".into(),
        });
    };

    Ok(SopStep {
        id,
        title,
        kind,
        obligation,
        tool,
        when,
        retry_max,
        retry_backoff_ms,
        timeout_ms,
        instructions: body_lines.join("\n").trim().to_string(),
    })
}

fn ensure_unique_meta(
    step_id: &str,
    line: &str,
    key: &'static str,
    seen: &mut BTreeSet<&'static str>,
) -> Result<(), SpecError> {
    if !seen.insert(key) {
        return Err(SpecError::InvalidStepMetadata {
            step_id: step_id.to_string(),
            line: line.to_string(),
            detail: format!("duplicate '- {key}:' directive"),
        });
    }
    Ok(())
}

fn parse_step_meta_value(
    step_id: &str,
    line: &str,
    field: &'static str,
    raw: &str,
) -> Result<String, SpecError> {
    let cleaned =
        strip_inline_comment(raw.trim(), field).map_err(|err| SpecError::InvalidStepMetadata {
            step_id: step_id.to_string(),
            line: line.to_string(),
            detail: err.to_string(),
        })?;
    parse_scalar_value(field, cleaned).map_err(|err| SpecError::InvalidStepMetadata {
        step_id: step_id.to_string(),
        line: line.to_string(),
        detail: err.to_string(),
    })
}

fn detect_malformed_metadata_line(trimmed: &str, saw_any_metadata: bool) -> Option<String> {
    if let Some((bullet, rest)) = split_list_bullet(trimmed) {
        if let Some((lhs, sep)) = split_key_separator(rest) {
            let key = lhs.trim();
            if is_single_key_token(key) {
                if bullet != '-' {
                    return Some(format!(
                        "step metadata must use '-' bullet marker, not '{bullet}'"
                    ));
                }
                if sep == '=' {
                    return Some("step metadata must use ':' separator, not '='".into());
                }
                if lhs != key {
                    return Some(
                        "unexpected whitespace around metadata key before ':' (use '- kind: ...')"
                            .into(),
                    );
                }
                let lower = key.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "kind"
                        | "obligation"
                        | "tool"
                        | "when"
                        | "retry_max"
                        | "retry_backoff_ms"
                        | "timeout_ms"
                ) {
                    if key != lower {
                        return Some(format!(
                            "metadata key '{key}' must be lowercase ('- {lower}:')"
                        ));
                    }
                    return Some(format!(
                        "malformed spacing around '- {lower}:'; use exact '- {lower}: <value>'"
                    ));
                }
                return Some(format!(
                    "unknown step metadata key '{key}'; allowed keys are 'kind', 'obligation', 'tool', 'when', 'retry_max', 'retry_backoff_ms', 'timeout_ms'"
                ));
            }
        }
        if saw_any_metadata {
            return Some(
                "unexpected list item inside step metadata block; separate prose instructions with a blank line"
                    .into(),
            );
        }
    } else if let Some((lhs, _)) = split_key_separator(trimmed) {
        let lower = lhs.trim().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "kind"
                | "obligation"
                | "tool"
                | "tools"
                | "when"
                | "retry_max"
                | "retry_backoff_ms"
                | "timeout_ms"
        ) {
            return Some(format!(
                "step metadata directives must be prefixed with '- ' (e.g. '- {lower}: ...')"
            ));
        }
    }

    None
}

fn split_list_bullet(trimmed: &str) -> Option<(char, &str)> {
    let mut chars = trimmed.chars();
    let bullet = chars.next()?;
    if !matches!(bullet, '-' | '*' | '+') {
        return None;
    }
    let rest = chars.as_str();
    if rest.starts_with(' ') || rest.starts_with('\t') {
        return Some((bullet, rest.trim_start()));
    }
    // Also catch typo like `-kind: human_gate` or `*kind: human_gate`.
    if rest.contains(':') || rest.contains('=') {
        return Some((bullet, rest));
    }
    None
}

fn split_key_separator(s: &str) -> Option<(&str, char)> {
    for (idx, ch) in s.char_indices() {
        if ch == ':' || ch == '=' {
            return Some((&s[..idx], ch));
        }
    }
    None
}

fn is_single_key_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
