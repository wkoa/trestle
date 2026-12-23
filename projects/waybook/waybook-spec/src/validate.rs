//! Static governance, identifier, SemVer, and allowlist validation for [`SopSpec`].

use std::collections::BTreeSet;

use crate::condition::StepCondition;
use crate::model::{SopSpec, SpecError, StepKind};
use crate::schedule::CronSchedule;

/// Maximum permitted length of an SOP identifier or step identifier.
pub const MAX_IDENTIFIER_LEN: usize = 64;

/// Maximum number of retries permitted on a single step (`retry_max`).
pub const MAX_RETRY_ATTEMPTS: u32 = 10;

/// Maximum retry backoff duration in milliseconds (`retry_backoff_ms`).
pub const MAX_RETRY_BACKOFF_MS: u64 = 60_000;

/// Maximum per-step execution timeout in milliseconds (`timeout_ms`, 1 hour).
pub const MAX_STEP_TIMEOUT_MS: u64 = 3_600_000;

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// Returns `true` if `id` is a safe canonical SOP identifier.
///
/// Valid SOP identifiers are 1..=64 bytes, begin with an ASCII lowercase letter
/// or digit, contain only `[a-z0-9_-]`, and are not Windows reserved device names.
/// This matches `waybook-store`'s safe filename constraints across POSIX and Windows.
pub fn is_valid_sop_id(id: &str) -> bool {
    is_valid_identifier(id) && !WINDOWS_RESERVED_NAMES.contains(&id)
}

/// Returns `true` if `id` is a valid step identifier (`[a-z0-9][a-z0-9_-]{0,63}`).
pub fn is_valid_step_id(id: &str) -> bool {
    is_valid_identifier(id)
}

/// Returns `true` if `version` conforms to `MAJOR.MINOR.PATCH` SemVer 2.0.0
/// (with optional `-prerelease` and `+build` metadata).
pub fn is_valid_semver(version: &str) -> bool {
    if version.is_empty() || !version.is_ascii() {
        return false;
    }

    let (without_build, build) = match version.split_once('+') {
        Some((lhs, rhs)) => (lhs, Some(rhs)),
        None => (version, None),
    };

    if let Some(build_meta) = build {
        if build_meta.is_empty()
            || !build_meta.split('.').all(|part| {
                !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return false;
        }
    }

    let (core, prerelease) = match without_build.split_once('-') {
        Some((lhs, rhs)) => (lhs, Some(rhs)),
        None => (without_build, None),
    };

    if let Some(pre) = prerelease {
        if pre.is_empty()
            || !pre.split('.').all(|part| {
                if part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    return false;
                }
                if part.bytes().all(|b| b.is_ascii_digit())
                    && part.len() > 1
                    && part.starts_with('0')
                {
                    return false;
                }
                true
            })
        {
            return false;
        }
    }

    let mut parts = core.split('.');
    let (Some(major), Some(minor), Some(patch), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };

    is_semver_numeric(major) && is_semver_numeric(minor) && is_semver_numeric(patch)
}

/// Performs static governance, identifier, SemVer, and allowlist validation on an [`SopSpec`].
pub fn validate_sop(spec: &SopSpec) -> Result<(), SpecError> {
    if !is_valid_sop_id(&spec.id) {
        return Err(SpecError::InvalidField {
            field: "id",
            detail: format!(
                "invalid SOP id '{}'; expected 1..={MAX_IDENTIFIER_LEN} chars matching \
                 [a-z0-9][a-z0-9_-]* and not a reserved device name",
                spec.id
            ),
        });
    }

    if spec.title.trim().is_empty() {
        return Err(SpecError::MissingField("title"));
    }

    if !is_valid_semver(&spec.version) {
        return Err(SpecError::InvalidField {
            field: "version",
            detail: format!("expected SemVer MAJOR.MINOR.PATCH, got '{}'", spec.version),
        });
    }

    if spec.owner.trim().is_empty() {
        return Err(SpecError::MissingField("owner"));
    }

    if spec.review_cycle_days == 0 {
        return Err(SpecError::InvalidField {
            field: "review_cycle_days",
            detail: "must be greater than 0".into(),
        });
    }

    if let Some(schedule) = &spec.schedule {
        let _ = CronSchedule::parse(schedule)?;
    }

    let mut allowed = BTreeSet::new();
    for tool in &spec.allowed_tools {
        if !is_valid_tool_name(tool) {
            return Err(SpecError::InvalidField {
                field: "allowed_tools",
                detail: format!("invalid tool name '{tool}'"),
            });
        }
        if !allowed.insert(tool.as_str()) {
            return Err(SpecError::InvalidField {
                field: "allowed_tools",
                detail: format!("duplicate tool name '{tool}'"),
            });
        }
    }

    if spec.steps.is_empty() {
        return Err(SpecError::NoSteps);
    }

    let mut seen_ids = BTreeSet::new();
    for step in &spec.steps {
        if !is_valid_step_id(&step.id) {
            return Err(SpecError::InvalidStep {
                step_id: step.id.clone(),
                field: "id",
                detail: format!(
                    "step id must be 1..={MAX_IDENTIFIER_LEN} chars matching [a-z0-9][a-z0-9_-]*"
                ),
            });
        }
        if step.title.trim().is_empty() {
            return Err(SpecError::InvalidStep {
                step_id: step.id.clone(),
                field: "title",
                detail: "step title must not be empty".into(),
            });
        }
        if !seen_ids.insert(step.id.as_str()) {
            return Err(SpecError::DuplicateStepId(step.id.clone()));
        }

        match step.kind {
            StepKind::HumanGate => {
                if step.tool.is_some() {
                    return Err(SpecError::InvalidStep {
                        step_id: step.id.clone(),
                        field: "tool",
                        detail: "human_gate steps must not declare a tool".into(),
                    });
                }
                if step.retry_max > 0 || step.retry_backoff_ms > 0 || step.timeout_ms.is_some() {
                    return Err(SpecError::InvalidStep {
                        step_id: step.id.clone(),
                        field: "retry_max",
                        detail: "human_gate steps do not support retry or timeout settings".into(),
                    });
                }
            }
            StepKind::Deterministic => {
                if step.tool.is_none() {
                    return Err(SpecError::InvalidStep {
                        step_id: step.id.clone(),
                        field: "tool",
                        detail: "deterministic steps must declare a tool".into(),
                    });
                }
            }
            StepKind::Agentic => {}
        }

        if let Some(when_expr) = &step.when {
            let _ = StepCondition::parse(&step.id, when_expr)?;
        }
        if step.retry_max > MAX_RETRY_ATTEMPTS {
            return Err(SpecError::InvalidStep {
                step_id: step.id.clone(),
                field: "retry_max",
                detail: format!("must not exceed {MAX_RETRY_ATTEMPTS}"),
            });
        }
        if step.retry_backoff_ms > MAX_RETRY_BACKOFF_MS {
            return Err(SpecError::InvalidStep {
                step_id: step.id.clone(),
                field: "retry_backoff_ms",
                detail: format!("must not exceed {MAX_RETRY_BACKOFF_MS}"),
            });
        }
        if let Some(timeout_ms) = step.timeout_ms {
            if timeout_ms == 0 || timeout_ms > MAX_STEP_TIMEOUT_MS {
                return Err(SpecError::InvalidStep {
                    step_id: step.id.clone(),
                    field: "timeout_ms",
                    detail: format!("must be in 1..={MAX_STEP_TIMEOUT_MS}"),
                });
            }
        }

        if let Some(tool) = &step.tool {
            if !is_valid_tool_name(tool) {
                return Err(SpecError::InvalidStep {
                    step_id: step.id.clone(),
                    field: "tool",
                    detail: format!("invalid tool name '{tool}'"),
                });
            }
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

fn is_valid_identifier(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_IDENTIFIER_LEN {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn is_valid_tool_name(tool: &str) -> bool {
    !tool.is_empty()
        && !tool.chars().any(char::is_whitespace)
        && !tool.chars().any(char::is_control)
}

fn is_semver_numeric(part: &str) -> bool {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if part.len() > 1 && part.starts_with('0') {
        return false;
    }
    part.parse::<u64>().is_ok()
}
