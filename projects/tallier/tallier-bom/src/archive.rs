//! Portable production records. Checksums detect accidental corruption; the
//! calling application is responsible for authenticating the backup source.
use crate::{BomError, BomSpec, Sku, SkuCatalog, WorkOrder, WorkOrderStatus};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use tallier_core::{DeviceSerialRecord, Ledger, LedgerArchive, SerialRegistry, UnitCode};

const VERSION: u32 = 1;
const MAX_LEVELS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Records {
    ledger: LedgerArchive,
    items: Vec<Sku>,
    assemblies: Vec<BomSpec>,
    serials: Vec<DeviceSerialRecord>,
    orders: Vec<WorkOrder>,
}

/// Versioned wire format. Validate with [ProductionArchive::restore] before use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductionArchive {
    version: u32,
    records: Records,
    sha256: String,
}

/// Independent replacement, ready for a host to install after successful validation.
#[derive(Debug)]
pub struct RestoredProduction {
    pub ledger: Ledger,
    pub catalog: SkuCatalog,
    pub serials: SerialRegistry,
    pub work_orders: BTreeMap<String, WorkOrder>,
}

fn invalid(reason: &str) -> BomError {
    BomError::InvalidSpec(format!("production archive: {reason}"))
}

// Keep v1 checksums streaming, including on large archives. Digest 0.11
// no longer implements std::io::Write for its hashers.
struct ChecksumWriter<'a>(&'a mut Sha256);

impl std::io::Write for ChecksumWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Records {
    fn checksum(&self) -> Result<String, BomError> {
        let mut hash = Sha256::new();
        hash.update(b"tallier-production-v1");
        serde_json::to_writer(ChecksumWriter(&mut hash), self)
            .map_err(|_| invalid("unable to encode records"))?;
        Ok(hex::encode(hash.finalize()))
    }
}

impl ProductionArchive {
    /// Export primary records in a stable order, omitting derived balances and indices.
    pub fn capture<'a>(
        ledger: &Ledger,
        catalog: &SkuCatalog,
        serials: &SerialRegistry,
        orders: impl IntoIterator<Item = &'a WorkOrder>,
    ) -> Result<Self, BomError> {
        let mut orders: Vec<_> = orders.into_iter().cloned().collect();
        orders.sort_by(|a, b| a.code.cmp(&b.code));
        validate_orders(&orders, catalog, serials)?;
        validate_catalog(catalog)?;
        let records = Records {
            ledger: ledger.archive(),
            items: catalog.items().cloned().collect(),
            assemblies: catalog.assemblies().cloned().collect(),
            serials: serials.records().cloned().collect(),
            orders,
        };
        Ok(Self {
            version: VERSION,
            sha256: records.checksum()?,
            records,
        })
    }

    /// Check integrity and replay domain rules without touching any live state.
    pub fn restore(self) -> Result<RestoredProduction, BomError> {
        if self.version != VERSION {
            return Err(invalid("unsupported version"));
        }
        if self.sha256 != self.records.checksum()? {
            return Err(invalid("checksum mismatch"));
        }
        let Records {
            ledger,
            items,
            assemblies,
            serials,
            orders,
        } = self.records;
        let ledger = Ledger::from_archive(ledger)?;
        let serials = SerialRegistry::from_records(serials)?;
        let mut catalog = SkuCatalog::new();
        for item in items {
            UnitCode::new(item.currency.as_str())?;
            if catalog.sku(&item.code).is_some() {
                return Err(invalid("duplicate SKU"));
            }
            catalog.insert_sku(item)?;
        }
        for spec in assemblies {
            if catalog.bom(&spec.product_sku).is_some() {
                return Err(invalid("duplicate assembly"));
            }
            catalog.insert_bom(spec)?;
        }
        validate_catalog(&catalog)?;
        validate_orders(&orders, &catalog, &serials)?;
        Ok(RestoredProduction {
            ledger,
            catalog,
            serials,
            work_orders: orders.into_iter().map(|o| (o.code.clone(), o)).collect(),
        })
    }
}

fn validate_orders(
    orders: &[WorkOrder],
    catalog: &SkuCatalog,
    serials: &SerialRegistry,
) -> Result<(), BomError> {
    let mut ids = BTreeSet::new();
    let mut codes = BTreeSet::new();
    let mut produced = BTreeSet::new();
    for order in orders {
        if order.id.is_nil()
            || order.code.trim().is_empty()
            || !ids.insert(order.id)
            || !codes.insert(&order.code)
            || order.target_qty <= 0
            || catalog.bom(&order.product_sku).is_none()
        {
            return Err(invalid("invalid or duplicate work order"));
        }
        let allocated = !order.allocated_components.is_empty();
        if order
            .allocated_components
            .iter()
            .any(|(sku, qty)| *qty <= 0 || catalog.sku(sku).is_none())
            || matches!(order.status, WorkOrderStatus::Draft) && allocated
            || matches!(
                order.status,
                WorkOrderStatus::MaterialAllocated | WorkOrderStatus::Completed
            ) && !allocated
        {
            return Err(invalid("inconsistent work order allocation"));
        }
        let expected = if order.status == WorkOrderStatus::Completed {
            order.target_qty
        } else {
            0
        };
        if i64::try_from(order.produced_serials.len()) != Ok(expected) {
            return Err(invalid("inconsistent production count"));
        }
        for sn in &order.produced_serials {
            let unit = serials
                .get(sn)
                .ok_or_else(|| invalid("missing produced serial"))?;
            if !produced.insert(sn)
                || unit.sku != order.product_sku
                || unit.hw_revision != order.hw_revision
                || unit.bom_version != order.bom_version
            {
                return Err(invalid("inconsistent serial lineage"));
            }
        }
    }
    Ok(())
}

impl SkuCatalog {
    /// Check all assemblies, including unused ones, without exploding quantities.
    pub fn validate(&self) -> Result<(), BomError> {
        validate_catalog(self)
    }
}

fn validate_catalog(catalog: &SkuCatalog) -> Result<(), BomError> {
    fn depth<'a>(
        parent: &'a BomSpec,
        cat: &'a SkuCatalog,
        stack: &mut BTreeSet<&'a str>,
        done: &mut BTreeMap<&'a str, usize>,
    ) -> Result<usize, BomError> {
        if let Some(&d) = done.get(parent.product_sku.as_str()) {
            return Ok(d);
        }
        if stack.len() >= MAX_LEVELS {
            return Err(invalid("assembly nesting limit exceeded"));
        }
        if !stack.insert(&parent.product_sku) {
            return Err(BomError::BomCycle(parent.product_sku.clone()));
        }
        let mut d = 1;
        for line in &parent.lines {
            if let Some(child) = cat.bom(&line.component_sku) {
                d = d.max(1 + depth(child, cat, stack, done)?);
            } else if cat.sku(&line.component_sku).is_none() {
                return Err(BomError::UnknownSku(line.component_sku.clone()));
            }
        }
        if d > MAX_LEVELS {
            return Err(invalid("assembly nesting limit exceeded"));
        }
        stack.remove(parent.product_sku.as_str());
        done.insert(&parent.product_sku, d);
        Ok(d)
    }
    let mut done = BTreeMap::new();
    let mut stack = BTreeSet::new();
    for bom in catalog.assemblies() {
        depth(bom, catalog, &mut stack, &mut done)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BomLine;

    #[test]
    fn streaming_checksum_matches_v1_payload() -> Result<(), BomError> {
        let archive = ProductionArchive::capture(
            &Ledger::new(),
            &SkuCatalog::new(),
            &SerialRegistry::new(),
            [],
        )?;
        let mut bytes = b"tallier-production-v1".to_vec();
        serde_json::to_writer(&mut bytes, &archive.records)
            .map_err(|_| invalid("unable to encode fixture"))?;
        assert_eq!(archive.sha256, hex::encode(Sha256::digest(bytes)));
        Ok(())
    }

    #[test]
    fn rejects_corruption_unresolved_leaves_cycles_and_future_formats() -> Result<(), BomError> {
        let ledger = Ledger::new();
        let mut cat = SkuCatalog::new();
        let serials = SerialRegistry::new();
        let archive = ProductionArchive::capture(&ledger, &cat, &serials, [])?;
        let mut future = archive.clone();
        future.version += 1;
        assert!(future.restore().is_err());
        let mut broken = archive;
        broken.sha256.clear();
        assert!(broken.restore().is_err());
        for code in ["GHOST", "BOX"] {
            cat.insert_bom(BomSpec {
                product_sku: "BOX".into(),
                bom_id: "b".into(),
                revision: "1".into(),
                lines: vec![BomLine {
                    component_sku: code.into(),
                    qty_per_unit: 1,
                    scrap_bps: 0,
                    designators: vec![],
                }],
            })?;
            assert!(ProductionArchive::capture(&ledger, &cat, &serials, []).is_err());
        }
        Ok(())
    }
}
