//! Lightweight manufacturing & outsourced SMT work-order state machine driving
//! balanced double-entry stock allocations on [`tallier_core::Ledger`] and
//! serialized unit registration on [`tallier_core::SerialRegistry`].

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tallier_core::{JournalDraft, Ledger, Posting, SerialRegistry, SerialStatus};
use uuid::Uuid;

use crate::{BomError, SkuCatalog};

/// Lifecycle phase of a lightweight hardware assembly or outsourced SMT [`WorkOrder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkOrderStatus {
    Draft,
    MaterialAllocated,
    Completed,
    Cancelled,
}

/// Lightweight work order tracking a small-batch build or outsourced SMT run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkOrder {
    pub id: Uuid,
    pub code: String,
    pub project_id: Option<String>,
    pub product_sku: String,
    pub hw_revision: String,
    pub bom_version: String,
    pub target_qty: i64,
    pub status: WorkOrderStatus,
    pub allocated_components: BTreeMap<String, i64>,
    pub produced_serials: Vec<String>,
}

impl WorkOrder {
    /// Creates a new [`WorkOrder`] in [`WorkOrderStatus::Draft`] state.
    pub fn new(
        code: impl Into<String>,
        project_id: Option<String>,
        product_sku: impl Into<String>,
        hw_revision: impl Into<String>,
        bom_version: impl Into<String>,
        target_qty: i64,
    ) -> Result<Self, BomError> {
        let code = code.into();
        if code.trim().is_empty() {
            return Err(BomError::InvalidSpec(
                "work order code must not be empty".into(),
            ));
        }
        if target_qty <= 0 {
            return Err(BomError::InvalidSpec(
                "work order target_qty must be positive".into(),
            ));
        }
        Ok(Self {
            id: Uuid::new_v4(),
            code,
            project_id,
            product_sku: product_sku.into(),
            hw_revision: hw_revision.into(),
            bom_version: bom_version.into(),
            target_qty,
            status: WorkOrderStatus::Draft,
            allocated_components: BTreeMap::new(),
            produced_serials: Vec::new(),
        })
    }

    /// Explodes the BOM for `target_qty` and posts one balanced double-entry stock
    /// transfer moving every required leaf component from `raw_bin(sku)` to `wip_bin(sku)`.
    pub fn allocate_materials<F, G>(
        &mut self,
        catalog: &SkuCatalog,
        ledger: &mut Ledger,
        raw_bin: F,
        wip_bin: G,
        timestamp: DateTime<Utc>,
    ) -> Result<Uuid, BomError>
    where
        F: Fn(&str) -> String,
        G: Fn(&str) -> String,
    {
        if self.status != WorkOrderStatus::Draft {
            return Err(BomError::InvalidWorkOrderState(
                "materials may only be allocated from Draft state".into(),
            ));
        }
        let reqs = catalog.explode_bom(&self.product_sku, self.target_qty)?;
        let mut postings = Vec::with_capacity(reqs.len() * 2);
        for (sku, qty) in &reqs {
            postings.push(Posting {
                account_id: raw_bin(sku),
                delta: -*qty,
            });
            postings.push(Posting {
                account_id: wip_bin(sku),
                delta: *qty,
            });
        }

        let entry = ledger.post_entry(
            JournalDraft {
                reference_uri: Some(format!("workgraph://task/{}", self.code)),
                memo: format!(
                    "Allocate materials for {} ({} x {})",
                    self.code, self.target_qty, self.product_sku
                ),
                project_id: self.project_id.clone(),
                postings,
            },
            timestamp,
        )?;
        self.allocated_components = reqs;
        self.status = WorkOrderStatus::MaterialAllocated;
        Ok(entry.id)
    }

    /// Completes the work order: consumes WIP components into `consumed_bin(sku)`,
    /// mints finished goods from `production_source_bin` into `finished_bin`,
    /// and registers each produced serial number in `serials`.
    #[allow(clippy::too_many_arguments)]
    pub fn complete_production<F, G>(
        &mut self,
        ledger: &mut Ledger,
        serials: &mut SerialRegistry,
        wip_bin: F,
        consumed_bin: G,
        production_source_bin: &str,
        finished_bin: &str,
        finished_location: &str,
        produced_serials: Vec<String>,
        timestamp: DateTime<Utc>,
    ) -> Result<Uuid, BomError>
    where
        F: Fn(&str) -> String,
        G: Fn(&str) -> String,
    {
        if self.status != WorkOrderStatus::MaterialAllocated {
            return Err(BomError::InvalidWorkOrderState(
                "work order must be in MaterialAllocated state before completion".into(),
            ));
        }
        let produced_len = i64::try_from(produced_serials.len()).unwrap_or(0);
        if produced_len != self.target_qty {
            return Err(BomError::InvalidSpec(format!(
                "expected {} serial numbers, got {}",
                self.target_qty, produced_len
            )));
        }

        let mut postings = Vec::with_capacity(self.allocated_components.len() * 2 + 2);
        for (sku, qty) in &self.allocated_components {
            postings.push(Posting {
                account_id: wip_bin(sku),
                delta: -*qty,
            });
            postings.push(Posting {
                account_id: consumed_bin(sku),
                delta: *qty,
            });
        }
        postings.push(Posting {
            account_id: production_source_bin.to_string(),
            delta: -self.target_qty,
        });
        postings.push(Posting {
            account_id: finished_bin.to_string(),
            delta: self.target_qty,
        });

        // Validate serials before posting the irreversible inventory movement.
        // Keep both registries untouched on duplicate IDs or a rejected entry.
        let mut candidate = serials.clone();
        for sn in &produced_serials {
            candidate.register(
                sn.clone(),
                self.product_sku.clone(),
                self.hw_revision.clone(),
                self.bom_version.clone(),
                timestamp,
            )?;
            candidate.transition(
                sn,
                SerialStatus::InStock {
                    location: finished_location.to_string(),
                },
                format!("completed via work order {}", self.code),
                timestamp,
            )?;
        }

        let entry = ledger.post_entry(
            JournalDraft {
                reference_uri: Some(format!("workgraph://task/{}", self.code)),
                memo: format!(
                    "Complete production {} ({} x {})",
                    self.code, self.target_qty, self.product_sku
                ),
                project_id: self.project_id.clone(),
                postings,
            },
            timestamp,
        )?;

        *serials = candidate;
        self.produced_serials = produced_serials;
        self.status = WorkOrderStatus::Completed;
        Ok(entry.id)
    }
}
