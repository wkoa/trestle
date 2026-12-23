//! Safe, side-effect-free step `when` condition parser for Waybook SOPs.

use crate::model::SpecError;

/// Comparison operator supported in a step `- when:` predicate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConditionOp {
    Exists,
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
}

/// Scalar literal compared against a dotted context path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConditionLiteral {
    Str(String),
    Bool(bool),
    Int(i64),
    Null,
}

/// Parsed, validated step guard condition.
///
/// Supported syntax (zero arbitrary code evaluation):
/// - `exists(path.to.field)`
/// - `path.to.field == "value"` / `!= "value"` / `== true` / `== false` / `== null` / `== 42`
/// - `path.to.field > 0` / `>= 1` / `< 10` / `<= 5`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepCondition {
    pub path: Vec<String>,
    pub op: ConditionOp,
    pub literal: Option<ConditionLiteral>,
}

impl StepCondition {
    /// Parses and validates a `- when:` condition string.
    pub fn parse(step_id: &str, raw: &str) -> Result<Self, SpecError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(SpecError::InvalidStep {
                step_id: step_id.to_string(),
                field: "when",
                detail: "condition must not be empty".into(),
            });
        }

        if let Some(inner) = trimmed
            .strip_prefix("exists(")
            .and_then(|s| s.strip_suffix(')'))
        {
            let path = parse_dotted_path(step_id, inner.trim())?;
            return Ok(Self {
                path,
                op: ConditionOp::Exists,
                literal: None,
            });
        }

        let operators = [
            ("==", ConditionOp::Eq),
            ("!=", ConditionOp::Ne),
            (">=", ConditionOp::Ge),
            ("<=", ConditionOp::Le),
            (">", ConditionOp::Gt),
            ("<", ConditionOp::Lt),
        ];

        for (symbol, op) in operators {
            if let Some((lhs, rhs)) = trimmed.split_once(symbol) {
                let path = parse_dotted_path(step_id, lhs.trim())?;
                let literal = parse_literal(step_id, rhs.trim())?;
                if matches!(
                    op,
                    ConditionOp::Gt | ConditionOp::Ge | ConditionOp::Lt | ConditionOp::Le
                ) && !matches!(literal, ConditionLiteral::Int(_))
                {
                    return Err(SpecError::InvalidStep {
                        step_id: step_id.to_string(),
                        field: "when",
                        detail: format!("operator '{symbol}' requires an integer literal"),
                    });
                }
                return Ok(Self {
                    path,
                    op,
                    literal: Some(literal),
                });
            }
        }

        Err(SpecError::InvalidStep {
            step_id: step_id.to_string(),
            field: "when",
            detail: format!("unsupported condition expression '{trimmed}'"),
        })
    }
}

fn parse_dotted_path(step_id: &str, raw: &str) -> Result<Vec<String>, SpecError> {
    if raw.is_empty() {
        return Err(SpecError::InvalidStep {
            step_id: step_id.to_string(),
            field: "when",
            detail: "context path must not be empty".into(),
        });
    }
    let mut segments = Vec::new();
    for seg in raw.split('.') {
        let valid = !seg.is_empty()
            && seg.len() <= 64
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
        if !valid {
            return Err(SpecError::InvalidStep {
                step_id: step_id.to_string(),
                field: "when",
                detail: format!("invalid context path segment '{seg}' in '{raw}'"),
            });
        }
        segments.push(seg.to_string());
    }
    Ok(segments)
}

fn parse_literal(step_id: &str, raw: &str) -> Result<ConditionLiteral, SpecError> {
    if raw.is_empty() {
        return Err(SpecError::InvalidStep {
            step_id: step_id.to_string(),
            field: "when",
            detail: "condition literal must not be empty".into(),
        });
    }
    if let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return Ok(ConditionLiteral::Str(inner.to_string()));
    }
    if let Some(inner) = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return Ok(ConditionLiteral::Str(inner.to_string()));
    }
    match raw {
        "true" => Ok(ConditionLiteral::Bool(true)),
        "false" => Ok(ConditionLiteral::Bool(false)),
        "null" => Ok(ConditionLiteral::Null),
        other => other
            .parse::<i64>()
            .map(ConditionLiteral::Int)
            .map_err(|_| SpecError::InvalidStep {
                step_id: step_id.to_string(),
                field: "when",
                detail: format!(
                    "invalid literal '{other}'; use quoted string, bool, null, or integer"
                ),
            }),
    }
}
