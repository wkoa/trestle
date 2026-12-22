//! Waybook Spec: parses human-readable Markdown + YAML frontmatter SOP files
//! into strongly typed, statically validated [`SopSpec`] definitions.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// RFC 2119 requirement level for an SOP step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Obligation {
    Must,
    Should,
    May,
}

/// Execution mode of an SOP step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepKind {
    /// Fixed deterministic tool call executed directly without LLM improvisation.
    Deterministic,
    /// Bounded LLM reasoning/synthesis step constrained by allowed tools and schema.
    Agentic,
    /// Mandatory human approval / decision checkpoint that suspends execution.
    HumanGate,
}

/// Parsed step definition from a `## Step <id>: <title>` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SopStep {
    pub id: String,
    pub title: String,
    pub kind: StepKind,
    pub obligation: Obligation,
    pub tool: Option<String>,
    pub instructions: String,
}

/// Validated executable SOP specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SopSpec {
    pub id: String,
    pub title: String,
    pub version: String,
    pub owner: String,
    pub review_cycle_days: u32,
    pub risk_tier: String,
    pub allowed_tools: Vec<String>,
    pub triggers: Vec<String>,
    pub escalation: Option<String>,
    pub steps: Vec<SopStep>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SpecError {
    #[error("missing YAML frontmatter delimited by '---'")]
    MissingFrontmatter,
    #[error("missing required frontmatter field: '{0}'")]
    MissingField(&'static str),
    #[error("invalid frontmatter value for '{field}': {detail}")]
    InvalidField { field: &'static str, detail: String },
    #[error("SOP must contain at least one '## Step <id>: <title>' section")]
    NoSteps,
    #[error("duplicate step id: '{0}'")]
    DuplicateStepId(String),
    #[error("step '{step_id}' has invalid field '{field}': {detail}")]
    InvalidStep {
        step_id: String,
        field: &'static str,
        detail: String,
    },
    #[error("step '{step_id}' invokes tool '{tool}' which is not in allowed_tools")]
    ToolNotAllowlisted { step_id: String, tool: String },
}

/// Parses and validates a Markdown + YAML frontmatter SOP document.
pub fn parse_sop(markdown: &str) -> Result<SopSpec, SpecError> {
    let (frontmatter, body) = split_frontmatter(markdown)?;
    let (scalars, lists) = parse_yaml_subset(frontmatter)?;

    let id = required_scalar(&scalars, "id")?;
    let title = required_scalar(&scalars, "title")?;
    let version = required_scalar(&scalars, "version")?;
    let owner = required_scalar(&scalars, "owner")?;
    let risk_tier = scalars
        .get("risk_tier")
        .cloned()
        .unwrap_or_else(|| "l0_read_only".into());
    let review_cycle_days = match scalars.get("review_cycle_days") {
        Some(raw) => raw.parse::<u32>().map_err(|_| SpecError::InvalidField {
            field: "review_cycle_days",
            detail: format!("expected positive integer, got '{raw}'"),
        })?,
        None => 90,
    };
    if review_cycle_days == 0 {
        return Err(SpecError::InvalidField {
            field: "review_cycle_days",
            detail: "must be greater than 0".into(),
        });
    }

    let allowed_tools = lists.get("allowed_tools").cloned().unwrap_or_default();
    let triggers = lists.get("triggers").cloned().unwrap_or_default();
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
        escalation,
        steps,
    };
    validate_sop(&spec)?;
    Ok(spec)
}

/// Performs static governance and allowlist validation on an [`SopSpec`].
pub fn validate_sop(spec: &SopSpec) -> Result<(), SpecError> {
    if spec.owner.trim().is_empty() {
        return Err(SpecError::MissingField("owner"));
    }
    let allowed: BTreeSet<&str> = spec.allowed_tools.iter().map(String::as_str).collect();
    let mut seen_ids = BTreeSet::new();

    for step in &spec.steps {
        if !seen_ids.insert(step.id.as_str()) {
            return Err(SpecError::DuplicateStepId(step.id.clone()));
        }
        if step.kind == StepKind::Deterministic && step.tool.is_none() {
            return Err(SpecError::InvalidStep {
                step_id: step.id.clone(),
                field: "tool",
                detail: "deterministic steps must declare a tool".into(),
            });
        }
        if let Some(tool) = &step.tool {
            if !allowed.contains(tool.as_str()) {
                return Err(SpecError::ToolNotAllowlisted {
                    step_id: step.id.clone(),
                    tool: tool.clone(),
                });
            }
        }
    }
    Ok(())
}

fn split_frontmatter(input: &str) -> Result<(&str, &str), SpecError> {
    let normalized = input.trim_start_matches('\u{feff}');
    let rest = normalized
        .strip_prefix("---\r\n")
        .or_else(|| normalized.strip_prefix("---\n"))
        .ok_or(SpecError::MissingFrontmatter)?;

    if let Some(idx) = rest.find("\n---") {
        let fm = &rest[..idx];
        let after = &rest[idx + 4..];
        let body = after
            .strip_prefix("\r\n")
            .or_else(|| after.strip_prefix('\n'))
            .unwrap_or(after);
        return Ok((fm, body));
    }
    Err(SpecError::MissingFrontmatter)
}

type ParsedFrontmatter = (BTreeMap<String, String>, BTreeMap<String, Vec<String>>);

fn parse_yaml_subset(fm: &str) -> Result<ParsedFrontmatter, SpecError> {
    let mut scalars = BTreeMap::new();
    let mut lists: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut current_list_key: Option<String> = None;

    for raw_line in fm.lines() {
        let line = raw_line.trim_end();
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(item) = trimmed.strip_prefix("- ") {
            if let Some(ref key) = current_list_key {
                lists
                    .entry(key.clone())
                    .or_default()
                    .push(unquote(item.trim()));
                continue;
            }
        }
        current_list_key = None;
        let Some((k, v)) = trimmed.split_once(':') else {
            return Err(SpecError::InvalidField {
                field: "frontmatter",
                detail: format!("unparseable line: '{trimmed}'"),
            });
        };
        let key = k.trim().to_string();
        let val = v.trim();
        if val.is_empty() {
            current_list_key = Some(key.clone());
            lists.entry(key).or_default();
        } else if let Some(inner) = val.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let items = inner
                .split(',')
                .map(|item| unquote(item.trim()))
                .filter(|item| !item.is_empty())
                .collect();
            lists.insert(key, items);
        } else {
            scalars.insert(key, unquote(val));
        }
    }
    Ok((scalars, lists))
}

fn required_scalar(map: &BTreeMap<String, String>, key: &'static str) -> Result<String, SpecError> {
    map.get(key)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or(SpecError::MissingField(key))
}

fn unquote(s: &str) -> String {
    if let Some(inner) = s.strip_prefix('"').and_then(|t| t.strip_suffix('"')) {
        return inner.to_string();
    }
    if let Some(inner) = s.strip_prefix('\'').and_then(|t| t.strip_suffix('\'')) {
        return inner.to_string();
    }
    s.to_string()
}

fn parse_steps(body: &str) -> Result<Vec<SopStep>, SpecError> {
    let mut steps = Vec::new();
    let mut current: Option<(String, String, Vec<String>)> = None;

    for raw_line in body.lines() {
        let trimmed = raw_line.trim();
        if let Some(header) = trimmed.strip_prefix("## Step ") {
            if let Some((id, title, lines)) = current.take() {
                steps.push(build_step(id, title, &lines)?);
            }
            let (id_part, title_part) = header.split_once(':').unwrap_or((header, header));
            let id = id_part.trim().to_string();
            let title = title_part.trim().to_string();
            current = Some((id, title, Vec::new()));
        } else if let Some((_, _, ref mut lines)) = current {
            lines.push(raw_line.to_string());
        }
    }
    if let Some((id, title, lines)) = current {
        steps.push(build_step(id, title, &lines)?);
    }
    Ok(steps)
}

fn build_step(id: String, title: String, lines: &[String]) -> Result<SopStep, SpecError> {
    let mut kind = StepKind::Agentic;
    let mut obligation = Obligation::Must;
    let mut tool = None;
    let mut body_lines = Vec::new();

    for line in lines {
        let t = line.trim();
        if let Some(val) = t.strip_prefix("- kind:") {
            kind = match unquote(val.trim()).as_str() {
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
            };
        } else if let Some(val) = t.strip_prefix("- obligation:") {
            obligation = match unquote(val.trim()).to_ascii_uppercase().as_str() {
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
        } else if let Some(val) = t.strip_prefix("- tool:") {
            let parsed = unquote(val.trim());
            if !parsed.is_empty() {
                tool = Some(parsed);
            }
        } else {
            body_lines.push(line.as_str());
        }
    }

    Ok(SopStep {
        id,
        title,
        kind,
        obligation,
        tool,
        instructions: body_lines.join("\n").trim().to_string(),
    })
}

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
  - "corporate subnet unreachable"
escalation: "@netops-oncall"
---

# Overview

Verify local adapter state before applying a route fix.

## Step inspect: Inspect Network Adapters
- kind: deterministic
- obligation: MUST
- tool: local.net.inspect

Collect adapter metrics and target route reachability.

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
        assert_eq!(spec.steps.len(), 4);
        assert_eq!(spec.steps[0].kind, StepKind::Deterministic);
        assert_eq!(spec.steps[2].kind, StepKind::HumanGate);
    }

    #[test]
    fn rejects_unallowlisted_tool() {
        let bad = SAMPLE.replace("- tool: local.net.repair", "- tool: shell.exec");
        let err = parse_sop(&bad).unwrap_err();
        assert!(matches!(err, SpecError::ToolNotAllowlisted { .. }));
    }
}
