//! Portable records, never serialized balance caches or trusted reverse indices.
use super::{
    validate_id, verify_journal_entries, Account, DeviceSerialRecord, JournalEntry, Ledger,
    SerialRegistry, SerialStatus, TallierError, UnitCode,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Lossless account and journal export. Import through [Ledger::from_archive].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerArchive {
    pub accounts: Vec<Account>,
    pub entries: Vec<JournalEntry>,
}

impl Ledger {
    /// Accounts in stable identifier order, including empty inventory bins.
    pub fn accounts(&self) -> impl Iterator<Item = &Account> {
        self.accounts.values()
    }

    /// Export primary records without regenerating transaction IDs or timestamps.
    pub fn archive(&self) -> LedgerArchive {
        LedgerArchive {
            accounts: self.accounts().cloned().collect(),
            entries: self.entries.clone(),
        }
    }

    /// Validate the complete source before returning a new ledger. Every historical
    /// prefix must satisfy the same constraints as live posting.
    pub fn from_archive(archive: LedgerArchive) -> Result<Self, TallierError> {
        if !verify_journal_entries(&archive.entries) {
            return Err(TallierError::InvalidArchive("journal order or integrity"));
        }
        let mut ledger = Self::new();
        for a in archive.accounts {
            ledger.register_account(Account::new(
                a.id,
                a.name,
                a.kind,
                UnitCode::new(a.unit.as_str())?,
                a.allow_negative,
            )?)?;
        }
        let mut positions = BTreeMap::new();
        for entry in archive.entries {
            if entry.id.is_nil() || positions.contains_key(&entry.id) {
                return Err(TallierError::InvalidArchive(
                    "invalid or duplicate journal ID",
                ));
            }
            if let Some(original_id) = entry.reverses_entry_id {
                let pos = *positions
                    .get(&original_id)
                    .ok_or(TallierError::EntryNotFound(original_id))?;
                let original: &JournalEntry = &ledger.entries[pos];
                if ledger.reversed_ids.insert(original_id, entry.id).is_some() {
                    return Err(TallierError::AlreadyReversed(original_id));
                }
                if original.project_id != entry.project_id
                    || original.reference_uri != entry.reference_uri
                    || original.postings.len() != entry.postings.len()
                    || original.postings.iter().zip(&entry.postings).any(|(a, b)| {
                        a.account_id != b.account_id || a.delta.checked_neg() != Some(b.delta)
                    })
                {
                    return Err(TallierError::InvalidArchive(
                        "reversal does not match original",
                    ));
                }
            }
            let changes = ledger.checked_balances(&entry.postings, entry.project_id.as_deref())?;
            ledger.balances.extend(changes);
            positions.insert(entry.id, ledger.entries.len());
            ledger.entries.push(entry);
        }
        Ok(ledger)
    }
}

impl SerialRegistry {
    /// All serialized devices, including those no longer in stock.
    pub fn records(&self) -> impl Iterator<Item = &DeviceSerialRecord> {
        self.records.values()
    }

    /// Rebuild the serial index only from complete, consistent device histories.
    pub fn from_records(records: Vec<DeviceSerialRecord>) -> Result<Self, TallierError> {
        let mut registry = Self::new();
        for rec in records {
            validate_id(&rec.serial_number)?;
            validate_id(&rec.sku)?;
            if rec.history.first().map(|e| &e.status) != Some(&SerialStatus::InAssembly)
                || rec.history.last().map(|e| &e.status) != Some(&rec.status)
            {
                return Err(TallierError::InvalidArchive(
                    "serial history does not match device",
                ));
            }
            if registry.records.contains_key(&rec.serial_number) {
                return Err(TallierError::DuplicateSerial(rec.serial_number));
            }
            registry.records.insert(rec.serial_number.clone(), rec);
        }
        Ok(registry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AccountKind, JournalDraft, Posting};
    use chrono::Utc;

    fn sample() -> Result<Ledger, TallierError> {
        let mut l = Ledger::new();
        for id in ["raw", "supplier"] {
            l.register_account(Account::new(
                id,
                id,
                AccountKind::InventoryBin,
                UnitCode::for_sku("CAM")?,
                id == "supplier",
            )?)?;
        }
        l.post_entry(
            JournalDraft {
                reference_uri: None,
                memo: "Receive".into(),
                project_id: Some("pilot".into()),
                postings: vec![
                    Posting {
                        account_id: "raw".into(),
                        delta: 10,
                    },
                    Posting {
                        account_id: "supplier".into(),
                        delta: -10,
                    },
                ],
            },
            Utc::now(),
        )?;
        Ok(l)
    }

    #[test]
    fn roundtrip_preserves_history_and_reversal_guards() -> Result<(), Box<dyn std::error::Error>> {
        let mut ledger = sample()?;
        let first = ledger.entries()[0].id;
        let reversal = ledger.reverse_entry(first, "Correction", Utc::now())?;
        let wire = serde_json::to_vec(&ledger.archive())?;
        let mut restored = Ledger::from_archive(serde_json::from_slice(&wire)?)?;
        assert_eq!(ledger.archive(), restored.archive());
        assert_eq!(restored.balance_of("raw")?, 0);
        assert_eq!(
            restored.reverse_entry(first, "again", Utc::now()),
            Err(TallierError::AlreadyReversed(first))
        );
        restored.reverse_entry(reversal.id, "Reverse correction", Utc::now())?;
        assert_eq!(restored.balance_of("raw")?, 10);
        assert!(restored.verify_chain());
        Ok(())
    }

    #[test]
    fn rejects_inconsistent_records_before_exposing_any_balances() -> Result<(), TallierError> {
        let mut ledger = sample()?;
        ledger.reverse_entry(ledger.entries()[0].id, "Correction", Utc::now())?;
        let mut a = ledger.archive();
        a.entries.swap(0, 1);
        assert!(Ledger::from_archive(a).is_err());
        let mut a = ledger.archive();
        a.accounts[1].allow_negative = false;
        assert!(matches!(
            Ledger::from_archive(a),
            Err(TallierError::InsufficientBalance { .. })
        ));
        let mut a = ledger.archive();
        a.accounts[0].unit = UnitCode::new("USD")?;
        assert!(matches!(
            Ledger::from_archive(a),
            Err(TallierError::UnbalancedEntry { .. })
        ));
        let mut a = ledger.archive();
        a.accounts.push(a.accounts[0].clone());
        assert!(Ledger::from_archive(a).is_err());
        let mut a = ledger.archive();
        a.entries[1].postings[0].delta = -9;
        a.entries[1].postings[1].delta = 9;
        a.entries[1].entry_hash = a.entries[1].compute_hash();
        assert!(Ledger::from_archive(a).is_err());
        Ok(())
    }
}
