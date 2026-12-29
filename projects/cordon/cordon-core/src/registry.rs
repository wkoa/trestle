//! Action descriptors, handlers, basic JSON Schema validation, and the
//! privilege-separated [`ActionRegistry`] capability bus.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::audit::{AuditEvent, AuditOutcome, AuditSink};
use crate::canonical::{canonical_json_digest, MAX_CANONICAL_JSON_DEPTH};
use crate::consent::{ConsentAuthority, ConsentChallenge, ConsentTicket, ConsentVerifier};
use crate::error::CordonError;
use crate::identity::{validate_action_name, validate_identifier, ExecutionContext, RiskTier};

/// Static metadata describing a registered action.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionDescriptor {
    /// Unique dot/colon/dash-separated action name (for example, `net.apply_split_route`).
    pub name: String,
    /// Human-readable description shown in discovery and HITL consent prompts.
    pub description: String,
    /// Risk classification (`L0ReadOnly` ..= `L3Forbidden`).
    pub risk_tier: RiskTier,
    /// Scopes required in [`ExecutionContext::effective_scopes`] to invoke this action.
    pub required_scopes: Vec<String>,
    /// JSON Schema describing expected parameters.
    pub input_schema: Value,
}

/// Invocation request submitted by either human UI or an AI agent.
///
/// Its [`fmt::Debug`] implementation redacts any embedded [`ConsentTicket`] signature.
#[derive(Clone, Serialize, Deserialize)]
pub struct ActionRequest {
    /// Registered action name to invoke.
    pub action: String,
    /// JSON parameter payload bound to the action and consent digest.
    pub params: Value,
    /// Optional single-use Ed25519 consent ticket required for `L2HumanConsent` actions.
    pub consent: Option<ConsentTicket>,
}

impl fmt::Debug for ActionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionRequest")
            .field("action", &self.action)
            .field("params", &self.params)
            .field("consent", &self.consent)
            .finish()
    }
}

/// Successful execution response carrying both payload and audit hash anchor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionResponse {
    /// Handler output JSON payload.
    pub output: Value,
    /// Sequence number of the corresponding [`crate::AuditEntry`].
    pub audit_seq: u64,
    /// SHA-256 hash of the corresponding [`crate::AuditEntry`].
    pub audit_hash: String,
}

/// Trait implemented by concrete capability handlers registered into [`ActionRegistry`].
#[async_trait]
pub trait ActionHandler: Send + Sync {
    /// Returns static metadata for this action. Cached once at registration time.
    fn descriptor(&self) -> ActionDescriptor;

    /// Executes the action after policy, schema, scope, and consent gates pass.
    async fn execute(&self, ctx: &ExecutionContext, params: Value) -> Result<Value, String>;
}

struct RegisteredAction {
    descriptor: ActionDescriptor,
    handler: Arc<dyn ActionHandler>,
}

/// Unified zero-trust capability bus shared by UI clients and AI agents.
///
/// `ActionRegistry` is privilege-separated: it holds only a public-key [`ConsentVerifier`]
/// and never retains Ed25519 signing material.
pub struct ActionRegistry {
    handlers: HashMap<String, RegisteredAction>,
    verifier: Arc<ConsentVerifier>,
    audit: Arc<dyn AuditSink>,
}

impl fmt::Debug for ActionRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut names: Vec<&String> = self.handlers.keys().collect();
        names.sort();
        f.debug_struct("ActionRegistry")
            .field("actions", &names)
            .field("verifier", &self.verifier)
            .finish_non_exhaustive()
    }
}

impl ActionRegistry {
    /// Creates an action registry using the public-key [`ConsentVerifier`] from `consent`.
    ///
    /// The signing key inside [`ConsentAuthority`] is NOT retained by the registry.
    pub fn new<S: AuditSink + 'static>(consent: Arc<ConsentAuthority>, audit: Arc<S>) -> Self {
        Self::with_verifier(consent.verifier(), audit)
    }

    /// Creates a strictly privilege-separated action registry backed only by a [`ConsentVerifier`].
    pub fn with_verifier<S: AuditSink + 'static>(
        verifier: Arc<ConsentVerifier>,
        audit: Arc<S>,
    ) -> Self {
        Self::with_audit_sink(verifier, audit)
    }

    /// Creates a strictly privilege-separated action registry from a type-erased [`AuditSink`].
    pub fn with_audit_sink(verifier: Arc<ConsentVerifier>, audit: Arc<dyn AuditSink>) -> Self {
        Self {
            handlers: HashMap::new(),
            verifier,
            audit,
        }
    }

    /// Registers an [`ActionHandler`], caching its [`ActionDescriptor`] and rejecting
    /// invalid names, invalid scopes, or duplicate registrations.
    pub fn try_register(
        &mut self,
        handler: Arc<dyn ActionHandler>,
    ) -> Result<&mut Self, CordonError> {
        let descriptor = handler.descriptor();
        validate_action_name(&descriptor.name)?;
        for scope in &descriptor.required_scopes {
            validate_identifier("required_scope", scope)?;
        }
        if self.handlers.contains_key(&descriptor.name) {
            return Err(CordonError::InvalidRegistration(format!(
                "duplicate action name '{}'",
                descriptor.name
            )));
        }
        let name = descriptor.name.clone();
        self.handlers.insert(
            name,
            RegisteredAction {
                descriptor,
                handler,
            },
        );
        Ok(self)
    }

    /// Registers an [`ActionHandler`] by delegating to [`Self::try_register`].
    pub fn register(&mut self, handler: Arc<dyn ActionHandler>) -> Result<&mut Self, CordonError> {
        self.try_register(handler)
    }

    /// Returns the cached [`ActionDescriptor`] for `action`, if registered.
    pub fn descriptor(&self, action: &str) -> Option<ActionDescriptor> {
        self.handlers.get(action).map(|r| r.descriptor.clone())
    }

    /// Returns all registered [`ActionDescriptor`]s sorted deterministically by name.
    pub fn list(&self) -> Vec<ActionDescriptor> {
        let mut items: Vec<ActionDescriptor> = self
            .handlers
            .values()
            .map(|r| r.descriptor.clone())
            .collect();
        items.sort_by(|a, b| a.name.cmp(&b.name));
        items
    }

    /// Returns only non-`L3Forbidden` actions that `ctx` is authorized to invoke
    /// (based on `ctx.effective_scopes()`), sorted deterministically by name.
    pub fn list_authorized(&self, ctx: &ExecutionContext) -> Vec<ActionDescriptor> {
        let mut items: Vec<ActionDescriptor> = self
            .handlers
            .values()
            .filter(|r| {
                r.descriptor.risk_tier != RiskTier::L3Forbidden
                    && ctx.has_all_scopes(&r.descriptor.required_scopes)
            })
            .map(|r| r.descriptor.clone())
            .collect();
        items.sort_by(|a, b| a.name.cmp(&b.name));
        items
    }

    /// Returns the underlying [`AuditSink`] reference.
    pub fn audit_log(&self) -> &Arc<dyn AuditSink> {
        &self.audit
    }

    /// Returns the underlying [`ConsentVerifier`] reference.
    pub fn verifier(&self) -> &Arc<ConsentVerifier> {
        &self.verifier
    }

    /// Returns a snapshot of all pinned consent verifying keys trusted by this registry.
    pub fn verifying_keys(&self) -> Result<BTreeMap<String, VerifyingKey>, CordonError> {
        self.verifier.verifying_keys()
    }

    /// Invokes a registered action through the complete zero-trust gate:
    ///
    /// 1. Validates `ctx` identifiers and canonicalizes `req.params` (with depth limit).
    /// 2. Looks up the action; unknown probes are audited as `Denied` and fail with [`CordonError::ActionNotFound`].
    /// 3. Hard-denies `L3Forbidden` actions unconditionally.
    /// 4. Validates `req.params` against the cached `input_schema` before policy/consent challenges.
    /// 5. Enforces On-Behalf-Of scope intersection (`principal ∩ agent`).
    /// 6. For `L2HumanConsent`, either emits [`CordonError::ConsentRequired`] or strictly verifies
    ///    and consumes the attached single-use Ed25519 [`ConsentTicket`].
    /// 7. Executes the handler and appends the final `Allowed` or `Failed` audit entry.
    pub async fn invoke(
        &self,
        ctx: &ExecutionContext,
        req: ActionRequest,
    ) -> Result<ActionResponse, CordonError> {
        ctx.validate()?;
        validate_identifier("action", &req.action)?;

        let digest = canonical_json_digest(&req.params)?;
        let principal_id = ctx.principal.id.clone();
        let agent_id = ctx.agent_id().map(str::to_string);

        let Some(registered) = self.handlers.get(&req.action) else {
            self.audit.append(AuditEvent {
                principal_id,
                agent_id,
                action: req.action.clone(),
                risk_tier: None,
                params_digest: digest,
                consent_nonce: None,
                outcome: AuditOutcome::Denied {
                    reason: "action not found".into(),
                },
            })?;
            return Err(CordonError::ActionNotFound(req.action));
        };

        let desc = &registered.descriptor;

        if desc.risk_tier == RiskTier::L3Forbidden {
            self.audit.append(AuditEvent {
                principal_id,
                agent_id,
                action: desc.name.clone(),
                risk_tier: Some(desc.risk_tier),
                params_digest: digest,
                consent_nonce: None,
                outcome: AuditOutcome::Denied {
                    reason: "L3 forbidden action".into(),
                },
            })?;
            return Err(CordonError::ForbiddenAction(desc.name.clone()));
        }

        if let Err(err) = validate_params_against_schema(&desc.input_schema, &req.params) {
            self.audit.append(AuditEvent {
                principal_id,
                agent_id,
                action: desc.name.clone(),
                risk_tier: Some(desc.risk_tier),
                params_digest: digest,
                consent_nonce: None,
                outcome: AuditOutcome::Denied {
                    reason: err.to_string(),
                },
            })?;
            return Err(err);
        }

        if !ctx.has_all_scopes(&desc.required_scopes) {
            self.audit.append(AuditEvent {
                principal_id,
                agent_id,
                action: desc.name.clone(),
                risk_tier: Some(desc.risk_tier),
                params_digest: digest,
                consent_nonce: None,
                outcome: AuditOutcome::Denied {
                    reason: "insufficient effective scopes".into(),
                },
            })?;
            return Err(CordonError::InsufficientScopes {
                action: desc.name.clone(),
                required: desc.required_scopes.clone(),
            });
        }

        let mut used_nonce = None;
        if desc.risk_tier == RiskTier::L2HumanConsent {
            match &req.consent {
                None => {
                    self.audit.append(AuditEvent {
                        principal_id: principal_id.clone(),
                        agent_id: agent_id.clone(),
                        action: desc.name.clone(),
                        risk_tier: Some(desc.risk_tier),
                        params_digest: digest.clone(),
                        consent_nonce: None,
                        outcome: AuditOutcome::ConsentRequired,
                    })?;
                    return Err(CordonError::ConsentRequired(ConsentChallenge {
                        action: desc.name.clone(),
                        params_digest: digest,
                        principal_id,
                        agent_id,
                        summary: desc.description.clone(),
                    }));
                }
                Some(ticket) => {
                    if let Err(err) = self.verifier.verify_and_consume(
                        ticket,
                        &desc.name,
                        &req.params,
                        &ctx.principal.id,
                        ctx.agent_id(),
                    ) {
                        self.audit.append(AuditEvent {
                            principal_id,
                            agent_id,
                            action: desc.name.clone(),
                            risk_tier: Some(desc.risk_tier),
                            params_digest: digest,
                            consent_nonce: Some(ticket.nonce),
                            outcome: AuditOutcome::Denied {
                                reason: err.to_string(),
                            },
                        })?;
                        return Err(err);
                    }
                    used_nonce = Some(ticket.nonce);
                }
            }
        }

        match registered.handler.execute(ctx, req.params).await {
            Ok(output) => {
                let entry = self.audit.append(AuditEvent {
                    principal_id,
                    agent_id,
                    action: desc.name.clone(),
                    risk_tier: Some(desc.risk_tier),
                    params_digest: digest,
                    consent_nonce: used_nonce,
                    outcome: AuditOutcome::Allowed,
                })?;
                Ok(ActionResponse {
                    output,
                    audit_seq: entry.seq,
                    audit_hash: entry.entry_hash,
                })
            }
            Err(error) => {
                self.audit.append(AuditEvent {
                    principal_id,
                    agent_id,
                    action: desc.name.clone(),
                    risk_tier: Some(desc.risk_tier),
                    params_digest: digest,
                    consent_nonce: used_nonce,
                    outcome: AuditOutcome::Failed {
                        error: error.clone(),
                    },
                })?;
                Err(CordonError::ExecutionFailed(error))
            }
        }
    }
}

/// Validates JSON parameters recursively (depth-capped at [`MAX_CANONICAL_JSON_DEPTH`])
/// against a JSON Schema subset:
/// - `type` (`"object"`, `"array"`, `"string"`, `"boolean"`, `"integer"`, `"number"`, `"null"`, or an array of types)
/// - `enum` and `const` value constraints
/// - Numeric bounds: `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`
/// - String length bounds: `minLength`, `maxLength` (in Unicode scalar values)
/// - Array constraints: `minItems`, `maxItems`, and recursive `items` (single schema or tuple array)
/// - Object constraints: `required`, `minProperties`, `maxProperties`, recursive `properties`,
///   and `additionalProperties` (boolean or nested schema)
pub(crate) fn validate_params_against_schema(
    schema: &Value,
    params: &Value,
) -> Result<(), CordonError> {
    validate_value_against_schema(schema, params, "$", 0)
}

fn validate_value_against_schema(
    schema: &Value,
    value: &Value,
    path: &str,
    depth: usize,
) -> Result<(), CordonError> {
    if depth > MAX_CANONICAL_JSON_DEPTH {
        return Err(CordonError::InvalidParams(format!(
            "parameter validation depth exceeds maximum of {MAX_CANONICAL_JSON_DEPTH} at '{path}'"
        )));
    }

    match schema {
        Value::Bool(false) => {
            return Err(CordonError::InvalidParams(format!(
                "parameter '{path}' is disallowed by schema"
            )));
        }
        Value::Bool(true) => return Ok(()),
        Value::Object(_) => {}
        _ => return Ok(()),
    }

    let Some(schema_obj) = schema.as_object() else {
        return Ok(());
    };

    if let Some(expected_type) = schema_obj.get("type") {
        if !matches_schema_type(expected_type, value) {
            return Err(CordonError::InvalidParams(format!(
                "parameter '{path}' does not match required schema type {expected_type}"
            )));
        }
    }

    if let Some(allowed) = schema_obj.get("enum").and_then(Value::as_array) {
        if !allowed
            .iter()
            .any(|candidate| json_values_equal(candidate, value))
        {
            return Err(CordonError::InvalidParams(format!(
                "parameter '{path}' is not one of the allowed enum values"
            )));
        }
    }

    if let Some(expected_const) = schema_obj.get("const") {
        if !json_values_equal(expected_const, value) {
            return Err(CordonError::InvalidParams(format!(
                "parameter '{path}' does not match required constant value"
            )));
        }
    }

    if let Some(num) = value.as_number() {
        validate_numeric_bounds(schema_obj, num, path)?;
    }

    if let Some(text) = value.as_str() {
        let len = text.chars().count();
        if let Some(min_len) = schema_obj.get("minLength").and_then(Value::as_u64) {
            if (len as u64) < min_len {
                return Err(CordonError::InvalidParams(format!(
                    "parameter '{path}' length {len} is less than minLength {min_len}"
                )));
            }
        }
        if let Some(max_len) = schema_obj.get("maxLength").and_then(Value::as_u64) {
            if (len as u64) > max_len {
                return Err(CordonError::InvalidParams(format!(
                    "parameter '{path}' length {len} exceeds maxLength {max_len}"
                )));
            }
        }
    }

    if let Some(arr) = value.as_array() {
        if let Some(min_items) = schema_obj.get("minItems").and_then(Value::as_u64) {
            if (arr.len() as u64) < min_items {
                return Err(CordonError::InvalidParams(format!(
                    "parameter '{path}' has {} items, fewer than minItems {min_items}",
                    arr.len()
                )));
            }
        }
        if let Some(max_items) = schema_obj.get("maxItems").and_then(Value::as_u64) {
            if (arr.len() as u64) > max_items {
                return Err(CordonError::InvalidParams(format!(
                    "parameter '{path}' has {} items, exceeding maxItems {max_items}",
                    arr.len()
                )));
            }
        }
        if let Some(items_schema) = schema_obj.get("items") {
            match items_schema {
                Value::Array(tuple_schemas) => {
                    for (idx, item) in arr.iter().enumerate() {
                        if let Some(item_schema) = tuple_schemas.get(idx) {
                            let child_path = format!("{path}[{idx}]");
                            validate_value_against_schema(
                                item_schema,
                                item,
                                &child_path,
                                depth + 1,
                            )?;
                        }
                    }
                }
                single_schema => {
                    for (idx, item) in arr.iter().enumerate() {
                        let child_path = format!("{path}[{idx}]");
                        validate_value_against_schema(single_schema, item, &child_path, depth + 1)?;
                    }
                }
            }
        }
    }

    if let Some(params_obj) = value.as_object() {
        if let Some(min_props) = schema_obj.get("minProperties").and_then(Value::as_u64) {
            if (params_obj.len() as u64) < min_props {
                return Err(CordonError::InvalidParams(format!(
                    "parameter '{path}' has {} properties, fewer than minProperties {min_props}",
                    params_obj.len()
                )));
            }
        }
        if let Some(max_props) = schema_obj.get("maxProperties").and_then(Value::as_u64) {
            if (params_obj.len() as u64) > max_props {
                return Err(CordonError::InvalidParams(format!(
                    "parameter '{path}' has {} properties, exceeding maxProperties {max_props}",
                    params_obj.len()
                )));
            }
        }

        if let Some(required) = schema_obj.get("required").and_then(Value::as_array) {
            for item in required {
                if let Some(req_key) = item.as_str() {
                    if !params_obj.contains_key(req_key) {
                        return Err(CordonError::InvalidParams(format!(
                            "missing required parameter '{req_key}' at '{path}'"
                        )));
                    }
                }
            }
        }

        let properties = schema_obj.get("properties").and_then(Value::as_object);
        let additional_schema = schema_obj.get("additionalProperties");

        for (key, val) in params_obj {
            let child_path = if path == "$" {
                format!("$.{key}")
            } else {
                format!("{path}.{key}")
            };
            if let Some(prop_schema) = properties.and_then(|props| props.get(key)) {
                validate_value_against_schema(prop_schema, val, &child_path, depth + 1)?;
            } else if let Some(extra_schema) = additional_schema {
                match extra_schema {
                    Value::Bool(false) => {
                        return Err(CordonError::InvalidParams(format!(
                            "unexpected additional parameter '{key}' at '{path}'"
                        )));
                    }
                    Value::Bool(true) => {}
                    nested => {
                        validate_value_against_schema(nested, val, &child_path, depth + 1)?;
                    }
                }
            }
        }
    }

    Ok(())
}

fn validate_numeric_bounds(
    schema_obj: &serde_json::Map<String, Value>,
    num: &serde_json::Number,
    path: &str,
) -> Result<(), CordonError> {
    if let Some(bound) = schema_obj.get("minimum").and_then(Value::as_number) {
        if compare_json_numbers(num, bound) == Some(std::cmp::Ordering::Less) {
            return Err(CordonError::InvalidParams(format!(
                "parameter '{path}' value {num} is less than minimum {bound}"
            )));
        }
    }
    if let Some(bound) = schema_obj.get("maximum").and_then(Value::as_number) {
        if compare_json_numbers(num, bound) == Some(std::cmp::Ordering::Greater) {
            return Err(CordonError::InvalidParams(format!(
                "parameter '{path}' value {num} exceeds maximum {bound}"
            )));
        }
    }
    if let Some(bound) = schema_obj
        .get("exclusiveMinimum")
        .and_then(Value::as_number)
    {
        if matches!(
            compare_json_numbers(num, bound),
            Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal)
        ) {
            return Err(CordonError::InvalidParams(format!(
                "parameter '{path}' value {num} must be strictly greater than {bound}"
            )));
        }
    }
    if let Some(bound) = schema_obj
        .get("exclusiveMaximum")
        .and_then(Value::as_number)
    {
        if matches!(
            compare_json_numbers(num, bound),
            Some(std::cmp::Ordering::Greater | std::cmp::Ordering::Equal)
        ) {
            return Err(CordonError::InvalidParams(format!(
                "parameter '{path}' value {num} must be strictly less than {bound}"
            )));
        }
    }
    Ok(())
}

fn compare_json_numbers(
    a: &serde_json::Number,
    b: &serde_json::Number,
) -> Option<std::cmp::Ordering> {
    if let (Some(ai), Some(bi)) = (a.as_i128(), b.as_i128()) {
        return Some(ai.cmp(&bi));
    }
    let af = a.as_f64()?;
    let bf = b.as_f64()?;
    af.partial_cmp(&bf)
}

fn json_values_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(an), Value::Number(bn)) => {
            compare_json_numbers(an, bn) == Some(std::cmp::Ordering::Equal)
        }
        (Value::Array(aa), Value::Array(ba)) => {
            aa.len() == ba.len()
                && aa
                    .iter()
                    .zip(ba.iter())
                    .all(|(x, y)| json_values_equal(x, y))
        }
        (Value::Object(ao), Value::Object(bo)) => {
            ao.len() == bo.len()
                && ao
                    .iter()
                    .all(|(k, v)| bo.get(k).is_some_and(|bv| json_values_equal(v, bv)))
        }
        _ => a == b,
    }
}

fn matches_schema_type(expected: &Value, actual: &Value) -> bool {
    match expected {
        Value::String(kind) => matches_single_type(kind.as_str(), actual),
        Value::Array(kinds) => kinds
            .iter()
            .filter_map(Value::as_str)
            .any(|kind| matches_single_type(kind, actual)),
        _ => true,
    }
}

fn matches_single_type(kind: &str, actual: &Value) -> bool {
    match kind {
        "object" => actual.is_object(),
        "array" => actual.is_array(),
        "string" => actual.is_string(),
        "boolean" => actual.is_boolean(),
        "integer" => actual.is_i64() || actual.is_u64(),
        "number" => actual.is_number(),
        "null" => actual.is_null(),
        _ => true,
    }
}
