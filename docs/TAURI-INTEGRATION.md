# Integrating Cordon with Tauri 2

This guide shows how to wire [`cordon-tauri-bridge`](../projects/cordon/cordon-tauri-bridge) into a Tauri 2 desktop application so both UI controls and AI agents share one zero-trust `cordon-core` action bus while keeping Ed25519 signing keys and authoritative request payloads strictly inside Rust.

## Why `cordon-tauri-bridge` Is Pure Rust

`cordon-tauri-bridge` intentionally has **zero** `tauri`, GTK, or WebKit dependencies:

- Your action handlers, risk policy, and HITL consent flows compile and run in headless CI without native desktop libraries.
- Only the thin `#[tauri::command]` shell inside your desktop app crate depends on `tauri`.
- Ed25519 signing keys (`ConsentSigner` / `ConsentAuthority`) and authoritative `(action, params)` payloads never cross into the WebView, so a compromised frontend cannot forge consent tickets or silently swap parameters on approval.
- Approval always re-validates the caller's **current** `ExecutionContext` scopes against `ActionRegistry` (preventing TOCTOU scope bypass if privileges are revoked while a dialog is open).

## Trust Boundary

```text
React / TypeScript WebView (untrusted UI boundary)
  │  invoke("cordon_invoke", { action, params })
  │  listen("cordon://consent-requested", ...)
  │  invoke("cordon_resolve_consent", { decision: { requestId, approved } })
  ▼
Thin #[tauri::command] handlers (reads current ExecutionContext from Rust SessionState)
  ▼
TauriCordonBridge (bounded pending store in Rust; re-validates current ctx; mints single-use Ed25519 ticket)
  ▼
cordon-core (ActionRegistry -> Schema -> RiskTier L0..L3 -> ConsentVerifier -> SHA-256 AuditSink)
```

## 1. Add Dependencies to Your Tauri App (`src-tauri/Cargo.toml`)

```toml
[dependencies]
cordon-core = "0.1"
cordon-tauri-bridge = "0.1"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
tauri = { version = "2", features = [] }
uuid = { version = "1", features = ["serde", "v4"] }
```

## 2. Wire `TauriCordonBridge` into `tauri::State` (`src-tauri/src/lib.rs`)

Always derive the active `ExecutionContext` from Rust-owned session state — never trust a `principalId` or scope set supplied by the WebView. If emitting the consent event fails, immediately roll back the server-side pending entry with `bridge.cancel_consent(...)` so orphaned prompts do not accumulate.

```rust
use std::collections::BTreeSet;
use std::sync::{Arc, RwLock};

use cordon_core::{
    ActionDescriptor, ActionRegistry, ActionResponse, AuditEntry, AuditLog, ConsentAuthority,
    ExecutionContext, Principal,
};
use cordon_tauri_bridge::{
    BridgeError, ConsentDecisionRequest, InvokeOutcome, PendingConsent, TauriCordonBridge,
    CONSENT_REQUESTED_EVENT,
};
use serde_json::Value;
use tauri::{AppHandle, Emitter, State};
use uuid::Uuid;

/// Authenticated desktop session managed exclusively in Rust.
struct SessionState(RwLock<ExecutionContext>);

impl SessionState {
    fn current_context(&self) -> Result<ExecutionContext, BridgeError> {
        self.0
            .read()
            .map(|guard| guard.clone())
            .map_err(|_| BridgeError::Internal("session lock poisoned".into()))
    }
}

#[tauri::command]
fn cordon_list_actions(
    bridge: State<'_, TauriCordonBridge>,
    session: State<'_, SessionState>,
) -> Result<Vec<ActionDescriptor>, BridgeError> {
    let ctx = session.current_context()?;
    Ok(bridge.list_actions_for(&ctx))
}

#[tauri::command]
fn cordon_pending_consents(
    bridge: State<'_, TauriCordonBridge>,
    session: State<'_, SessionState>,
) -> Result<Vec<PendingConsent>, BridgeError> {
    let ctx = session.current_context()?;
    bridge.pending_consents_for(&ctx.principal.id)
}

#[tauri::command]
fn cordon_cancel_consent(
    bridge: State<'_, TauriCordonBridge>,
    session: State<'_, SessionState>,
    request_id: Uuid,
) -> Result<bool, BridgeError> {
    let ctx = session.current_context()?;
    bridge.cancel_consent(&ctx.principal.id, request_id)
}

#[tauri::command]
async fn cordon_invoke(
    app: AppHandle,
    bridge: State<'_, TauriCordonBridge>,
    session: State<'_, SessionState>,
    action: String,
    params: Value,
) -> Result<InvokeOutcome, BridgeError> {
    let ctx = session.current_context()?;
    let outcome = bridge.invoke(&ctx, action, params).await?;
    if let InvokeOutcome::ConsentRequired { ref prompt } = outcome {
        if let Err(err) = app.emit(CONSENT_REQUESTED_EVENT, prompt) {
            // Roll back the pending prompt so failed UI delivery cannot exhaust capacity.
            let _ = bridge.cancel_consent(&ctx.principal.id, prompt.request_id);
            return Err(BridgeError::Internal(format!(
                "failed to emit consent event: {err}"
            )));
        }
    }
    Ok(outcome)
}

#[tauri::command]
async fn cordon_resolve_consent(
    bridge: State<'_, TauriCordonBridge>,
    session: State<'_, SessionState>,
    decision: ConsentDecisionRequest,
) -> Result<Option<ActionResponse>, BridgeError> {
    // Pass the *current* ExecutionContext so revoked scopes fail closed (no TOCTOU bypass).
    let current_ctx = session.current_context()?;
    bridge.resolve_consent(&current_ctx, decision).await
}

#[tauri::command]
fn cordon_audit_log(
    bridge: State<'_, TauriCordonBridge>,
) -> Result<Vec<AuditEntry>, BridgeError> {
    bridge.audit_entries()
}

pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    let consent = Arc::new(ConsentAuthority::generate());
    let audit = Arc::new(AuditLog::new());
    let mut registry = ActionRegistry::new(Arc::clone(&consent), audit);

    // Register your L0/L1/L2/L3 ActionHandler implementations here:
    // registry.register(Arc::new(NetInspectHandler))?;
    // registry.register(Arc::new(NetRepairHandler))?;

    // Verifies at startup that `consent`'s public key is pinned in `registry.verifier()`.
    let bridge = TauriCordonBridge::try_new(Arc::new(registry), consent)?;
    let session = SessionState(RwLock::new(ExecutionContext {
        principal: Principal {
            id: "alice@example.com".into(),
            scopes: BTreeSet::from(["net:read".into(), "net:write".into()]),
            device_fingerprint: Some("workstation-01".into()),
        },
        agent: None,
    }));

    tauri::Builder::default()
        .manage(bridge)
        .manage(session)
        .invoke_handler(tauri::generate_handler![
            cordon_list_actions,
            cordon_pending_consents,
            cordon_cancel_consent,
            cordon_invoke,
            cordon_resolve_consent,
            cordon_audit_log,
        ])
        .run(tauri::generate_context!())?;

    Ok(())
}
```

> **Session switching / logout**: When the authenticated principal signs out or switches accounts, call `bridge.clear_principal_consents(&old_principal_id)` so stale prompts cannot linger across sessions.

## 3. TypeScript IPC Types (`src/cordon.ts`)

`cordon-tauri-bridge` DTOs serialize as `camelCase`, while core structs returned directly from `cordon-core` (`ActionDescriptor`, `ActionResponse`, `AuditEntry`) serialize as `snake_case`.

```ts
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

export const CONSENT_REQUESTED_EVENT = "cordon://consent-requested";

export type RiskTier =
  | "l0_read_only"
  | "l1_reversible_draft"
  | "l2_human_consent"
  | "l3_forbidden";

export interface ActionDescriptor {
  name: string;
  description: string;
  risk_tier: RiskTier;
  required_scopes: string[];
  input_schema: Record<string, unknown>;
}

export interface PendingConsent {
  requestId: string;
  action: string;
  summary: string;
  paramsPreview: unknown;
  paramsDigest: string;
  principalId: string;
  agentId?: string;
  createdAt: string;
  expiresAt: string;
}

export type InvokeOutcome =
  | {
      status: "completed";
      output: unknown;
      auditSeq: number;
      auditHash: string;
    }
  | {
      status: "consentRequired";
      prompt: PendingConsent;
    };

export interface ConsentDecisionRequest {
  requestId: string;
  approved: boolean;
}

export interface ActionResponse {
  output: unknown;
  audit_seq: number;
  audit_hash: string;
}

export interface AuditEntry {
  seq: number;
  timestamp: string;
  actor: string;
  principal_id: string;
  agent_id?: string | null;
  action: string;
  risk_tier: RiskTier | null;
  params_digest: string;
  consent_nonce: string | null;
  outcome:
    | "allowed"
    | "consent_required"
    | { denied: { reason: string } }
    | { failed: { error: string } };
  prev_hash: string;
  entry_hash: string;
}

export function listActions(): Promise<ActionDescriptor[]> {
  return invoke<ActionDescriptor[]>("cordon_list_actions");
}

export function listPendingConsents(): Promise<PendingConsent[]> {
  return invoke<PendingConsent[]>("cordon_pending_consents");
}

export function cancelConsent(requestId: string): Promise<boolean> {
  return invoke<boolean>("cordon_cancel_consent", { requestId });
}

export function invokeAction(
  action: string,
  params: Record<string, unknown>,
): Promise<InvokeOutcome> {
  return invoke<InvokeOutcome>("cordon_invoke", { action, params });
}

export function resolveConsent(
  decision: ConsentDecisionRequest,
): Promise<ActionResponse | null> {
  return invoke<ActionResponse | null>("cordon_resolve_consent", { decision });
}

export function fetchAuditLog(): Promise<AuditEntry[]> {
  return invoke<AuditEntry[]>("cordon_audit_log");
}

export function onConsentRequested(
  handler: (prompt: PendingConsent) => void,
): Promise<UnlistenFn> {
  return listen<PendingConsent>(CONSENT_REQUESTED_EVENT, (event) => {
    handler(event.payload);
  });
}
```

## 4. React Consent Dialog Queue & Action Trigger (`src/ConsentDialog.tsx`)

Notice two critical frontend hardening details below:

1. **Leak-free async unmount cleanup**: `listen(...)` returns a `Promise<UnlistenFn>`. Tracking a `cancelled` flag guarantees the listener is immediately torn down if the component unmounts before the promise resolves.
2. **Deduplicated FIFO prompt queue**: Multiple concurrent `L2HumanConsent` actions (for example, from an AI agent and a user click) queue cleanly by `requestId` instead of silently overwriting an earlier pending prompt.

```tsx
import { useCallback, useEffect, useState } from "react";
import {
  invokeAction,
  listPendingConsents,
  onConsentRequested,
  resolveConsent,
  type PendingConsent,
} from "./cordon";

export function NetworkRepairPanel() {
  const [queue, setQueue] = useState<PendingConsent[]>([]);
  const [status, setStatus] = useState<string>("Idle");

  const enqueuePrompt = useCallback((prompt: PendingConsent) => {
    setQueue((prev) =>
      prev.some((item) => item.requestId === prompt.requestId)
        ? prev
        : [...prev, prompt],
    );
  }, []);

  useEffect(() => {
    let cancelled = false;
    let unlisten: (() => void) | undefined;

    void listPendingConsents().then((existing) => {
      if (!cancelled && existing.length > 0) {
        setQueue(existing);
      }
    });

    void onConsentRequested((prompt) => {
      if (!cancelled) {
        enqueuePrompt(prompt);
      }
    }).then((fn) => {
      if (cancelled) {
        fn();
      } else {
        unlisten = fn;
      }
    });

    return () => {
      cancelled = true;
      unlisten?.();
    };
  }, [enqueuePrompt]);

  const activePrompt = queue[0] ?? null;

  async function handleRepairClick() {
    setStatus("Invoking net.repair...");
    const outcome = await invokeAction("net.repair", {
      target: "198.51.100.10",
      mode: "split",
    });

    if (outcome.status === "completed") {
      setStatus(`Completed (audit #${outcome.auditSeq})`);
    } else {
      enqueuePrompt(outcome.prompt);
      setStatus("Awaiting explicit user approval");
    }
  }

  async function handleDecision(approved: boolean) {
    if (!activePrompt) return;
    const requestId = activePrompt.requestId;
    try {
      const response = await resolveConsent({ requestId, approved });
      setStatus(
        response
          ? `Approved and executed (audit #${response.audit_seq})`
          : "Rejected by user",
      );
    } finally {
      setQueue((prev) => prev.filter((item) => item.requestId !== requestId));
    }
  }

  return (
    <section>
      <button type="button" onClick={() => void handleRepairClick()}>
        Repair Split Route (198.51.100.10)
      </button>
      <p>{status}</p>

      {activePrompt && (
        <div role="dialog" aria-modal="true">
          <h3>
            Approve Sensitive Action: {activePrompt.action} ({queue.length} pending)
          </h3>
          <p>{activePrompt.summary}</p>
          <p>Principal: {activePrompt.principalId}</p>
          {activePrompt.agentId && <p>Delegated Agent: {activePrompt.agentId}</p>}
          <p>SHA-256 Digest: {activePrompt.paramsDigest}</p>
          <pre>{JSON.stringify(activePrompt.paramsPreview, null, 2)}</pre>
          <button type="button" onClick={() => void handleDecision(false)}>
            Reject
          </button>
          <button type="button" onClick={() => void handleDecision(true)}>
            Approve &amp; Execute
          </button>
        </div>
      )}
    </section>
  );
}
```

## Security Checklist for Tauri 2 Deployments

- **Server-side identity & TOCTOU safety**: Always read the **current** `ExecutionContext` from Rust session state and pass `&current_ctx` to `bridge.resolve_consent(&current_ctx, decision)` so revoked scopes fail closed at approval time.
- **Startup key verification**: Always construct via `TauriCordonBridge::try_new` / `try_with_ttl` / `try_with_signer` so signing-key mismatches fail immediately on boot.
- **No key exposure**: Never serialize or return `ConsentSigner` / `ConsentAuthority` keys or raw `ConsentTicket` signatures to the WebView unless an external protocol peer explicitly requires a ticket.
- **Bounded capacity & emit rollback**: Configure pending limits (`with_pending_limits`), cancel prompts if `app.emit(...)` fails, and clear prompts on logout (`clear_principal_consents`).
- **Tamper-evident audit**: Periodically call `bridge.verify_audit_chain()` or export `bridge.export_audit_jsonl()` (verified with `cordon_core::verify_audit_jsonl`) to validate end-to-end SHA-256 hash chain integrity.
