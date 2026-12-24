//! Tallier Core: exact fixed-point double-entry ledger unifying financial
//! accounting and physical inventory conservation, with SHA-256 hash-chained
//! immutability, project P&L reporting, and hardware serial-number lineage.

mod archive;

pub use archive::LedgerArchive;

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

const LEDGER_HASH_DOMAIN: &str = "tallier-ledger-v1";

/// Errors raised by Tallier ledger validation, balance checks, and serial tracking.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TallierError {
    #[error("invalid archive: {0}")]
    InvalidArchive(&'static str),
    #[error("invalid identifier '{0}'")]
    InvalidIdentifier(String),
    #[error("invalid unit code '{0}'")]
    InvalidUnitCode(String),
    #[error("account '{0}' already exists")]
    DuplicateAccount(String),
    #[error("account '{0}' was not found")]
    AccountNotFound(String),
    #[error("journal entry must contain at least two non-zero postings")]
    EmptyOrTrivialEntry,
    #[error("journal entry posting delta must be non-zero for account '{0}'")]
    ZeroPosting(String),
    #[error("unbalanced journal entry for unit '{unit}': net delta is {net_delta}")]
    UnbalancedEntry { unit: String, net_delta: i64 },
    #[error("insufficient balance in account '{account_id}': current {current}, delta {delta}")]
    InsufficientBalance {
        account_id: String,
        current: i64,
        delta: i64,
    },
    #[error("arithmetic overflow while computing ledger balances")]
    ArithmeticOverflow,
    #[error("journal entry '{0}' was not found")]
    EntryNotFound(Uuid),
    #[error("journal entry '{0}' was already reversed")]
    AlreadyReversed(Uuid),
    #[error("serial number '{0}' is already registered")]
    DuplicateSerial(String),
    #[error("serial number '{0}' was not found")]
    SerialNotFound(String),
}

/// Validated unit code for currency (`USD`, `CNY`) or scoped inventory (`SKU:MCU-01`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct UnitCode(String);

impl UnitCode {
    /// Creates and validates an uppercase unit code (`2..=48` ASCII chars `[A-Z0-9._:-]`).
    pub fn new(raw: impl Into<String>) -> Result<Self, TallierError> {
        let s = raw.into();
        let valid = s.len() >= 2
            && s.len() <= 48
            && s.bytes().all(|b| {
                b.is_ascii_uppercase()
                    || b.is_ascii_digit()
                    || matches!(b, b'-' | b'_' | b':' | b'.')
            });
        if !valid {
            return Err(TallierError::InvalidUnitCode(s));
        }
        Ok(Self(s))
    }

    /// Creates a scoped inventory unit code (`SKU:<sku_code>`) for stock conservation checks.
    pub fn for_sku(sku_code: &str) -> Result<Self, TallierError> {
        Self::new(format!("SKU:{}", sku_code.to_ascii_uppercase()))
    }

    /// Returns the unit code string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Classification of an account in the unified accounting and inventory chart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountKind {
    Asset,
    Liability,
    Equity,
    Revenue,
    Expense,
    InventoryBin,
}

/// Registered ledger account holding balances in a single [`UnitCode`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub id: String,
    pub name: String,
    pub kind: AccountKind,
    pub unit: UnitCode,
    /// When `false`, postings that would drive this account below zero are rejected.
    pub allow_negative: bool,
}

impl Account {
    /// Creates and validates an [`Account`].
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        kind: AccountKind,
        unit: UnitCode,
        allow_negative: bool,
    ) -> Result<Self, TallierError> {
        let id = id.into();
        validate_id(&id)?;
        let name = name.into();
        if name.trim().is_empty() || name.len() > 128 {
            return Err(TallierError::InvalidIdentifier(name));
        }
        Ok(Self {
            id,
            name,
            kind,
            unit,
            allow_negative,
        })
    }
}

/// Single signed leg of a double-entry [`JournalEntry`].
///
/// Convention: positive `delta` is a debit / inflow; negative `delta` is a credit / outflow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Posting {
    pub account_id: String,
    pub delta: i64,
}

/// Draft input submitted to [`Ledger::post_entry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalDraft {
    pub reference_uri: Option<String>,
    pub memo: String,
    pub project_id: Option<String>,
    pub postings: Vec<Posting>,
}

/// Immutable, hash-chained double-entry record stored inside [`Ledger`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub seq: u64,
    pub id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub reference_uri: Option<String>,
    pub memo: String,
    pub project_id: Option<String>,
    pub reverses_entry_id: Option<Uuid>,
    pub postings: Vec<Posting>,
    pub prev_hash: String,
    pub entry_hash: String,
}

impl JournalEntry {
    fn compute_hash(&self) -> String {
        let payload = serde_json::json!({
            "domain": LEDGER_HASH_DOMAIN,
            "seq": self.seq,
            "id": self.id,
            "timestamp": self.timestamp.to_rfc3339(),
            "reference_uri": self.reference_uri,
            "memo": self.memo,
            "project_id": self.project_id,
            "reverses_entry_id": self.reverses_entry_id,
            "postings": self.postings,
            "prev_hash": self.prev_hash,
        });
        let bytes = serde_json::to_vec(&payload).unwrap_or_default();
        hex::encode(Sha256::digest(bytes))
    }
}

/// Aggregated project profit-and-loss summary computed in exact minor units.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectPnl {
    pub project_id: String,
    pub currency: UnitCode,
    pub revenue_minor: i64,
    pub expense_minor: i64,
    pub gross_profit_minor: i64,
    pub expense_by_account: BTreeMap<String, i64>,
}

/// Pure-Rust double-entry ledger enforcing per-unit conservation, non-negative
/// stock guards, immutable reversing corrections, and SHA-256 chain integrity.
///
/// # Examples
///
/// ```
/// use chrono::Utc;
/// use tallier_core::{Account, AccountKind, JournalDraft, Ledger, Posting, UnitCode};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut ledger = Ledger::new();
/// let usd = UnitCode::new("USD")?;
/// ledger.register_account(Account::new("asset:bank", "Operating Bank", AccountKind::Asset, usd.clone(), false)?)?;
/// ledger.register_account(Account::new("revenue:sales", "Hardware Sales", AccountKind::Revenue, usd, true)?)?;
///
/// ledger.post_entry(
///     JournalDraft {
///         reference_uri: Some("workgraph://task/inv-1".into()),
///         memo: "Prototype delivery".into(),
///         project_id: Some("proj-alpha".into()),
///         postings: vec![
///             Posting { account_id: "asset:bank".into(), delta: 250_000 },
///             Posting { account_id: "revenue:sales".into(), delta: -250_000 },
///         ],
///     },
///     Utc::now(),
/// )?;
///
/// assert_eq!(ledger.balance_of("asset:bank")?, 250_000);
/// assert!(ledger.verify_chain());
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Default, Clone)]
pub struct Ledger {
    accounts: BTreeMap<String, Account>,
    balances: BTreeMap<String, i64>,
    entries: Vec<JournalEntry>,
    reversed_ids: BTreeMap<Uuid, Uuid>,
}

impl Ledger {
    /// Creates an empty [`Ledger`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a new account in the chart of accounts / inventory locations.
    pub fn register_account(&mut self, account: Account) -> Result<(), TallierError> {
        if self.accounts.contains_key(&account.id) {
            return Err(TallierError::DuplicateAccount(account.id));
        }
        let id = account.id.clone();
        self.accounts.insert(id.clone(), account);
        self.balances.insert(id, 0);
        Ok(())
    }

    /// Returns metadata for `account_id`, if registered.
    pub fn account(&self, account_id: &str) -> Option<&Account> {
        self.accounts.get(account_id)
    }

    /// Returns the exact integer balance of `account_id`.
    pub fn balance_of(&self, account_id: &str) -> Result<i64, TallierError> {
        self.balances
            .get(account_id)
            .copied()
            .ok_or_else(|| TallierError::AccountNotFound(account_id.to_string()))
    }

    /// Posts a validated, balanced, hash-chained [`JournalEntry`].
    pub fn post_entry(
        &mut self,
        draft: JournalDraft,
        timestamp: DateTime<Utc>,
    ) -> Result<JournalEntry, TallierError> {
        self.commit_entry(draft, None, timestamp)
    }

    /// Appends a balanced reversing entry negating `entry_id` without mutating history.
    pub fn reverse_entry(
        &mut self,
        entry_id: Uuid,
        reason: impl Into<String>,
        timestamp: DateTime<Utc>,
    ) -> Result<JournalEntry, TallierError> {
        if self.reversed_ids.contains_key(&entry_id) {
            return Err(TallierError::AlreadyReversed(entry_id));
        }
        let original = self
            .entries
            .iter()
            .find(|e| e.id == entry_id)
            .cloned()
            .ok_or(TallierError::EntryNotFound(entry_id))?;

        let mut negated = Vec::with_capacity(original.postings.len());
        for posting in &original.postings {
            let neg = posting
                .delta
                .checked_neg()
                .ok_or(TallierError::ArithmeticOverflow)?;
            negated.push(Posting {
                account_id: posting.account_id.clone(),
                delta: neg,
            });
        }
        let draft = JournalDraft {
            reference_uri: original.reference_uri,
            memo: format!("REVERSAL of {}: {}", original.id, reason.into()),
            project_id: original.project_id,
            postings: negated,
        };
        let reversal = self.commit_entry(draft, Some(entry_id), timestamp)?;
        self.reversed_ids.insert(entry_id, reversal.id);
        Ok(reversal)
    }

    /// Returns all committed journal entries in sequence order.
    pub fn entries(&self) -> &[JournalEntry] {
        &self.entries
    }

    /// Computes net sum across all accounts per [`UnitCode`]; every unit must equal `0`.
    pub fn trial_balance(&self) -> Result<BTreeMap<UnitCode, i64>, TallierError> {
        let mut sums: BTreeMap<UnitCode, i64> = BTreeMap::new();
        for (id, account) in &self.accounts {
            let bal = self.balances.get(id).copied().unwrap_or(0);
            let slot = sums.entry(account.unit.clone()).or_insert(0);
            *slot = slot
                .checked_add(bal)
                .ok_or(TallierError::ArithmeticOverflow)?;
        }
        Ok(sums)
    }

    /// Computes exact revenue, expense breakdown, and gross profit for `project_id` in `currency`.
    pub fn project_pnl(
        &self,
        project_id: &str,
        currency: &UnitCode,
    ) -> Result<ProjectPnl, TallierError> {
        let mut revenue_minor: i64 = 0;
        let mut expense_minor: i64 = 0;
        let mut expense_by_account: BTreeMap<String, i64> = BTreeMap::new();

        for entry in &self.entries {
            if entry.project_id.as_deref() != Some(project_id) {
                continue;
            }
            for posting in &entry.postings {
                let Some(account) = self.accounts.get(&posting.account_id) else {
                    continue;
                };
                if &account.unit != currency {
                    continue;
                }
                match account.kind {
                    AccountKind::Revenue => {
                        let rev = posting
                            .delta
                            .checked_neg()
                            .ok_or(TallierError::ArithmeticOverflow)?;
                        revenue_minor = revenue_minor
                            .checked_add(rev)
                            .ok_or(TallierError::ArithmeticOverflow)?;
                    }
                    AccountKind::Expense => {
                        expense_minor = expense_minor
                            .checked_add(posting.delta)
                            .ok_or(TallierError::ArithmeticOverflow)?;
                        let slot = expense_by_account
                            .entry(posting.account_id.clone())
                            .or_insert(0);
                        *slot = slot
                            .checked_add(posting.delta)
                            .ok_or(TallierError::ArithmeticOverflow)?;
                    }
                    AccountKind::Asset
                    | AccountKind::Liability
                    | AccountKind::Equity
                    | AccountKind::InventoryBin => {}
                }
            }
        }

        let gross_profit_minor = revenue_minor
            .checked_sub(expense_minor)
            .ok_or(TallierError::ArithmeticOverflow)?;

        Ok(ProjectPnl {
            project_id: project_id.to_string(),
            currency: currency.clone(),
            revenue_minor,
            expense_minor,
            gross_profit_minor,
            expense_by_account,
        })
    }

    /// Recomputes every SHA-256 link in the journal chain and returns `true` iff intact.
    pub fn verify_chain(&self) -> bool {
        verify_journal_entries(&self.entries)
    }

    fn commit_entry(
        &mut self,
        draft: JournalDraft,
        reverses_entry_id: Option<Uuid>,
        timestamp: DateTime<Utc>,
    ) -> Result<JournalEntry, TallierError> {
        let next_balances = self.checked_balances(&draft.postings, draft.project_id.as_deref())?;

        let seq = u64::try_from(self.entries.len())
            .ok()
            .and_then(|n| n.checked_add(1))
            .ok_or(TallierError::ArithmeticOverflow)?;
        let prev_hash = self
            .entries
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| "0".repeat(64));
        let mut entry = JournalEntry {
            seq,
            id: Uuid::new_v4(),
            timestamp,
            reference_uri: draft.reference_uri,
            memo: draft.memo,
            project_id: draft.project_id,
            reverses_entry_id,
            postings: draft.postings,
            prev_hash,
            entry_hash: String::new(),
        };
        entry.entry_hash = entry.compute_hash();
        self.balances.extend(next_balances);
        self.entries.push(entry.clone());
        Ok(entry)
    }

    // Posting and recovery must enforce exactly the same unit and balance constraints.
    fn checked_balances(
        &self,
        postings: &[Posting],
        project_id: Option<&str>,
    ) -> Result<Vec<(String, i64)>, TallierError> {
        if postings.len() < 2 {
            return Err(TallierError::EmptyOrTrivialEntry);
        }
        if let Some(proj) = project_id {
            validate_id(proj)?;
        }

        let mut unit_totals: BTreeMap<&UnitCode, i64> = BTreeMap::new();
        let mut staged_deltas: BTreeMap<&str, i64> = BTreeMap::new();

        for posting in postings {
            if posting.delta == 0 {
                return Err(TallierError::ZeroPosting(posting.account_id.clone()));
            }
            let account = self
                .accounts
                .get(&posting.account_id)
                .ok_or_else(|| TallierError::AccountNotFound(posting.account_id.clone()))?;

            let unit_slot = unit_totals.entry(&account.unit).or_insert(0);
            *unit_slot = unit_slot
                .checked_add(posting.delta)
                .ok_or(TallierError::ArithmeticOverflow)?;

            let acct_slot = staged_deltas.entry(account.id.as_str()).or_insert(0);
            *acct_slot = acct_slot
                .checked_add(posting.delta)
                .ok_or(TallierError::ArithmeticOverflow)?;
        }

        for (unit, net_delta) in unit_totals {
            if net_delta != 0 {
                return Err(TallierError::UnbalancedEntry {
                    unit: unit.as_str().to_string(),
                    net_delta,
                });
            }
        }

        let mut next_balances = Vec::with_capacity(staged_deltas.len());
        for (account_id, delta) in staged_deltas {
            let current = self.balances.get(account_id).copied().unwrap_or(0);
            let updated = current
                .checked_add(delta)
                .ok_or(TallierError::ArithmeticOverflow)?;
            let allow_negative = self
                .accounts
                .get(account_id)
                .is_some_and(|a| a.allow_negative);
            if !allow_negative && updated < 0 {
                return Err(TallierError::InsufficientBalance {
                    account_id: account_id.to_string(),
                    current,
                    delta,
                });
            }
            next_balances.push((account_id.to_string(), updated));
        }

        Ok(next_balances)
    }
}

/// Pure function verifying an external slice of [`JournalEntry`] records.
pub fn verify_journal_entries(entries: &[JournalEntry]) -> bool {
    let mut expected_prev = "0".repeat(64);
    for (idx, entry) in entries.iter().enumerate() {
        let expected_seq = u64::try_from(idx).unwrap_or(0).saturating_add(1);
        if entry.seq != expected_seq || entry.prev_hash != expected_prev {
            return false;
        }
        if entry.compute_hash() != entry.entry_hash {
            return false;
        }
        expected_prev.clone_from(&entry.entry_hash);
    }
    true
}

/// Lifecycle state of a serialized hardware unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SerialStatus {
    InAssembly,
    Tested { passed: bool },
    InStock { location: String },
    Shipped { customer_ref: String },
    Rma { reason: String },
    Scrapped { reason: String },
}

/// Single audit event recorded in a hardware unit's serial history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerialEvent {
    pub timestamp: DateTime<Utc>,
    pub status: SerialStatus,
    pub note: String,
}

/// Full hardware + software lineage record for a single serialized device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSerialRecord {
    pub serial_number: String,
    pub sku: String,
    pub hw_revision: String,
    pub bom_version: String,
    pub firmware_version: Option<String>,
    pub model_version: Option<String>,
    pub endpoint_uri: Option<String>,
    pub status: SerialStatus,
    pub history: Vec<SerialEvent>,
}

/// In-memory registry tracking hardware serial numbers across production, stock,
/// shipping, firmware/model updates, and RMA returns.
#[derive(Debug, Default, Clone)]
pub struct SerialRegistry {
    records: BTreeMap<String, DeviceSerialRecord>,
}

impl SerialRegistry {
    /// Creates an empty [`SerialRegistry`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a newly manufactured hardware serial number in `InAssembly` state.
    pub fn register(
        &mut self,
        serial_number: impl Into<String>,
        sku: impl Into<String>,
        hw_revision: impl Into<String>,
        bom_version: impl Into<String>,
        timestamp: DateTime<Utc>,
    ) -> Result<&DeviceSerialRecord, TallierError> {
        let serial_number = serial_number.into();
        let sku = sku.into();
        validate_id(&serial_number)?;
        validate_id(&sku)?;
        if self.records.contains_key(&serial_number) {
            return Err(TallierError::DuplicateSerial(serial_number));
        }
        let status = SerialStatus::InAssembly;
        let record = DeviceSerialRecord {
            serial_number: serial_number.clone(),
            sku,
            hw_revision: hw_revision.into(),
            bom_version: bom_version.into(),
            firmware_version: None,
            model_version: None,
            endpoint_uri: None,
            status: status.clone(),
            history: vec![SerialEvent {
                timestamp,
                status,
                note: "unit registered".into(),
            }],
        };
        self.records.insert(serial_number.clone(), record);
        self.records
            .get(&serial_number)
            .ok_or(TallierError::SerialNotFound(serial_number))
    }

    /// Transitions `serial_number` to a new [`SerialStatus`] and appends a history event.
    pub fn transition(
        &mut self,
        serial_number: &str,
        status: SerialStatus,
        note: impl Into<String>,
        timestamp: DateTime<Utc>,
    ) -> Result<&DeviceSerialRecord, TallierError> {
        let rec = self
            .records
            .get_mut(serial_number)
            .ok_or_else(|| TallierError::SerialNotFound(serial_number.to_string()))?;
        rec.status = status.clone();
        rec.history.push(SerialEvent {
            timestamp,
            status,
            note: note.into(),
        });
        Ok(rec)
    }

    /// Associates firmware, algorithm model version, or `workgraph://endpoint/...` URI with a unit.
    pub fn bind_software_lineage(
        &mut self,
        serial_number: &str,
        firmware_version: Option<String>,
        model_version: Option<String>,
        endpoint_uri: Option<String>,
    ) -> Result<&DeviceSerialRecord, TallierError> {
        let rec = self
            .records
            .get_mut(serial_number)
            .ok_or_else(|| TallierError::SerialNotFound(serial_number.to_string()))?;
        if let Some(fw) = firmware_version {
            rec.firmware_version = Some(fw);
        }
        if let Some(model) = model_version {
            rec.model_version = Some(model);
        }
        if let Some(uri) = endpoint_uri {
            rec.endpoint_uri = Some(uri);
        }
        Ok(rec)
    }

    /// Looks up a serial record by `serial_number`.
    pub fn get(&self, serial_number: &str) -> Option<&DeviceSerialRecord> {
        self.records.get(serial_number)
    }

    /// Lists all serial records matching `sku`.
    pub fn list_by_sku(&self, sku: &str) -> Vec<&DeviceSerialRecord> {
        self.records.values().filter(|r| r.sku == sku).collect()
    }
}

fn validate_id(id: &str) -> Result<(), TallierError> {
    let valid = !id.is_empty()
        && id.len() <= 96
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'));
    if !valid {
        return Err(TallierError::InvalidIdentifier(id.to_string()));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn enforces_double_entry_balance_non_negative_bins_reversals_and_hash_chain() {
        let mut ledger = Ledger::new();
        let usd = UnitCode::new("USD").unwrap();
        let mcu = UnitCode::for_sku("MCU-F405").unwrap();

        ledger
            .register_account(
                Account::new("asset:bank", "Bank", AccountKind::Asset, usd.clone(), true).unwrap(),
            )
            .unwrap();
        ledger
            .register_account(
                Account::new(
                    "revenue:hw",
                    "Hardware Revenue",
                    AccountKind::Revenue,
                    usd.clone(),
                    true,
                )
                .unwrap(),
            )
            .unwrap();
        ledger
            .register_account(
                Account::new(
                    "expense:gpu",
                    "GPU Compute",
                    AccountKind::Expense,
                    usd.clone(),
                    true,
                )
                .unwrap(),
            )
            .unwrap();
        ledger
            .register_account(
                Account::new(
                    "bin:supplier:mcu",
                    "Supplier Clearing",
                    AccountKind::InventoryBin,
                    mcu.clone(),
                    true,
                )
                .unwrap(),
            )
            .unwrap();
        ledger
            .register_account(
                Account::new(
                    "bin:raw:mcu",
                    "Raw Warehouse",
                    AccountKind::InventoryBin,
                    mcu.clone(),
                    false,
                )
                .unwrap(),
            )
            .unwrap();

        let now = Utc::now();

        // Unbalanced entry must be rejected.
        let bad = ledger.post_entry(
            JournalDraft {
                reference_uri: None,
                memo: "Unbalanced".into(),
                project_id: None,
                postings: vec![
                    Posting {
                        account_id: "asset:bank".into(),
                        delta: 100,
                    },
                    Posting {
                        account_id: "revenue:hw".into(),
                        delta: -90,
                    },
                ],
            },
            now,
        );
        assert!(matches!(bad, Err(TallierError::UnbalancedEntry { .. })));

        // Overdrawing a non-negative physical bin must be rejected.
        let overdraw = ledger.post_entry(
            JournalDraft {
                reference_uri: None,
                memo: "Consume missing stock".into(),
                project_id: None,
                postings: vec![
                    Posting {
                        account_id: "bin:raw:mcu".into(),
                        delta: -5,
                    },
                    Posting {
                        account_id: "bin:supplier:mcu".into(),
                        delta: 5,
                    },
                ],
            },
            now,
        );
        assert!(matches!(
            overdraw,
            Err(TallierError::InsufficientBalance { .. })
        ));

        // Receive 50 MCUs and post project revenue + GPU expense.
        ledger
            .post_entry(
                JournalDraft {
                    reference_uri: Some("workgraph://po/po-1".into()),
                    memo: "Receive 50 MCUs".into(),
                    project_id: Some("proj-vision-v1".into()),
                    postings: vec![
                        Posting {
                            account_id: "bin:raw:mcu".into(),
                            delta: 50,
                        },
                        Posting {
                            account_id: "bin:supplier:mcu".into(),
                            delta: -50,
                        },
                    ],
                },
                now,
            )
            .unwrap();

        ledger
            .post_entry(
                JournalDraft {
                    reference_uri: None,
                    memo: "Customer invoice paid".into(),
                    project_id: Some("proj-vision-v1".into()),
                    postings: vec![
                        Posting {
                            account_id: "asset:bank".into(),
                            delta: 500_000,
                        },
                        Posting {
                            account_id: "revenue:hw".into(),
                            delta: -500_000,
                        },
                    ],
                },
                now,
            )
            .unwrap();

        let gpu_entry = ledger
            .post_entry(
                JournalDraft {
                    reference_uri: None,
                    memo: "Training GPU bill".into(),
                    project_id: Some("proj-vision-v1".into()),
                    postings: vec![
                        Posting {
                            account_id: "expense:gpu".into(),
                            delta: 80_000,
                        },
                        Posting {
                            account_id: "asset:bank".into(),
                            delta: -80_000,
                        },
                    ],
                },
                now,
            )
            .unwrap();

        let pnl = ledger.project_pnl("proj-vision-v1", &usd).unwrap();
        assert_eq!(pnl.revenue_minor, 500_000);
        assert_eq!(pnl.expense_minor, 80_000);
        assert_eq!(pnl.gross_profit_minor, 420_000);

        // Reversal restores bank & expense without mutating history.
        ledger
            .reverse_entry(gpu_entry.id, "duplicate invoice", now)
            .unwrap();
        let pnl_after = ledger.project_pnl("proj-vision-v1", &usd).unwrap();
        assert_eq!(pnl_after.expense_minor, 0);
        assert_eq!(pnl_after.gross_profit_minor, 500_000);

        let tb = ledger.trial_balance().unwrap();
        assert_eq!(tb.get(&usd), Some(&0));
        assert_eq!(tb.get(&mcu), Some(&0));
        assert!(ledger.verify_chain());

        let mut tampered = ledger.entries().to_vec();
        tampered[0].memo = "altered".into();
        assert!(!verify_journal_entries(&tampered));
    }

    #[test]
    fn serial_registry_tracks_hardware_software_and_rma_lineage() {
        let mut reg = SerialRegistry::new();
        let now = Utc::now();
        reg.register("SN-2026-0001", "CAM-EDGE-01", "rev-b", "bom-1.2", now)
            .unwrap();
        reg.bind_software_lineage(
            "SN-2026-0001",
            Some("fw-2.1.0".into()),
            Some("vision-det-v3".into()),
            Some("workgraph://endpoint/cam-0001".into()),
        )
        .unwrap();
        reg.transition(
            "SN-2026-0001",
            SerialStatus::Shipped {
                customer_ref: "cust-acme".into(),
            },
            "dispatched via courier",
            now,
        )
        .unwrap();

        let rec = reg.get("SN-2026-0001").unwrap();
        assert_eq!(rec.firmware_version.as_deref(), Some("fw-2.1.0"));
        assert_eq!(rec.model_version.as_deref(), Some("vision-det-v3"));
        assert_eq!(rec.history.len(), 2);
        assert_eq!(reg.list_by_sku("CAM-EDGE-01").len(), 1);
    }
}
