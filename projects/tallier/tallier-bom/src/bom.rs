//! Multi-level BOM explosion, fixed-point cost rollup, KiCad/EDA CSV import,
//! and MRP-lite shortage planning with alternate-part fallback.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use tallier_core::{Ledger, UnitCode};

use crate::BomError;

const MAX_SCRAP_BPS: u32 = 10_000;

/// Master catalog entry describing a component, sub-assembly, or finished SKU.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sku {
    pub code: String,
    pub name: String,
    pub footprint: Option<String>,
    /// Reference purchase cost per single unit in `currency` minor units.
    pub unit_cost_minor: i64,
    pub currency: UnitCode,
    pub safety_stock: i64,
    pub alternates: Vec<String>,
}

/// Single line inside a Bill of Materials ([`BomSpec`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BomLine {
    pub component_sku: String,
    pub qty_per_unit: i64,
    /// Attrition/scrap allowance in basis points (`100` = `1%`, max `10_000`).
    pub scrap_bps: u32,
    pub designators: Vec<String>,
}

/// Versioned Bill of Materials for a finished product or sub-assembly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BomSpec {
    pub bom_id: String,
    pub product_sku: String,
    pub revision: String,
    pub lines: Vec<BomLine>,
}

/// Registry holding [`Sku`] definitions and multi-level [`BomSpec`] trees.
#[derive(Debug, Default, Clone)]
pub struct SkuCatalog {
    skus: BTreeMap<String, Sku>,
    boms: BTreeMap<String, BomSpec>,
}

impl SkuCatalog {
    /// Registered items in stable SKU order, including unused stock.
    pub fn items(&self) -> impl Iterator<Item = &Sku> {
        self.skus.values()
    }

    /// Assemblies in stable product order.
    pub fn assemblies(&self) -> impl Iterator<Item = &BomSpec> {
        self.boms.values()
    }

    /// Creates an empty [`SkuCatalog`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers or replaces a [`Sku`] entry after validating cost and safety stock.
    pub fn insert_sku(&mut self, sku: Sku) -> Result<(), BomError> {
        if sku.code.trim().is_empty() || sku.name.trim().is_empty() {
            return Err(BomError::InvalidSpec(
                "SKU code and name must not be empty".into(),
            ));
        }
        if sku.unit_cost_minor < 0 || sku.safety_stock < 0 {
            return Err(BomError::InvalidSpec(
                "SKU unit_cost_minor and safety_stock must be non-negative".into(),
            ));
        }
        self.skus.insert(sku.code.clone(), sku);
        Ok(())
    }

    /// Registers a [`BomSpec`] for `spec.product_sku`.
    pub fn insert_bom(&mut self, spec: BomSpec) -> Result<(), BomError> {
        if spec.bom_id.trim().is_empty() || spec.product_sku.trim().is_empty() {
            return Err(BomError::InvalidSpec(
                "bom_id and product_sku must not be empty".into(),
            ));
        }
        if spec.lines.is_empty() {
            return Err(BomError::InvalidSpec(
                "BOM must contain at least one component line".into(),
            ));
        }
        for line in &spec.lines {
            if line.qty_per_unit <= 0 {
                return Err(BomError::InvalidSpec(format!(
                    "qty_per_unit must be positive for '{}'",
                    line.component_sku
                )));
            }
            if line.scrap_bps > MAX_SCRAP_BPS {
                return Err(BomError::InvalidSpec(format!(
                    "scrap_bps exceeds 10000 for '{}'",
                    line.component_sku
                )));
            }
        }
        self.boms.insert(spec.product_sku.clone(), spec);
        Ok(())
    }

    /// Looks up a [`Sku`] by code.
    pub fn sku(&self, code: &str) -> Option<&Sku> {
        self.skus.get(code)
    }

    /// Looks up a [`BomSpec`] by `product_sku`.
    pub fn bom(&self, product_sku: &str) -> Option<&BomSpec> {
        self.boms.get(product_sku)
    }

    /// Recursively explodes a multi-level BOM into leaf component quantities for `build_qty` units,
    /// applying exact integer ceiling scrap allowances and rejecting dependency cycles.
    pub fn explode_bom(
        &self,
        product_sku: &str,
        build_qty: i64,
    ) -> Result<BTreeMap<String, i64>, BomError> {
        if build_qty <= 0 {
            return Err(BomError::InvalidSpec(
                "build_qty must be greater than zero".into(),
            ));
        }
        let mut required = BTreeMap::new();
        let mut stack = BTreeSet::new();
        self.explode_recursive(product_sku, build_qty, &mut stack, &mut required)?;
        Ok(required)
    }

    /// Rolls up exact fixed-point leaf material cost for building `build_qty` units in `currency`.
    pub fn compute_material_cost(
        &self,
        product_sku: &str,
        build_qty: i64,
        currency: &UnitCode,
    ) -> Result<i64, BomError> {
        let leaf_reqs = self.explode_bom(product_sku, build_qty)?;
        let mut total: i64 = 0;
        for (sku_code, qty) in leaf_reqs {
            let sku = self
                .skus
                .get(&sku_code)
                .ok_or_else(|| BomError::UnknownSku(sku_code.clone()))?;
            if &sku.currency != currency {
                return Err(BomError::CurrencyMismatch {
                    sku: sku_code,
                    expected: currency.as_str().to_string(),
                    actual: sku.currency.as_str().to_string(),
                });
            }
            let line_cost = sku
                .unit_cost_minor
                .checked_mul(qty)
                .ok_or(BomError::ArithmeticOverflow)?;
            total = total
                .checked_add(line_cost)
                .ok_or(BomError::ArithmeticOverflow)?;
        }
        Ok(total)
    }

    fn explode_recursive(
        &self,
        product_sku: &str,
        parent_qty: i64,
        stack: &mut BTreeSet<String>,
        out: &mut BTreeMap<String, i64>,
    ) -> Result<(), BomError> {
        if !stack.insert(product_sku.to_string()) {
            return Err(BomError::BomCycle(product_sku.to_string()));
        }
        let bom = self
            .boms
            .get(product_sku)
            .ok_or_else(|| BomError::BomNotFound(product_sku.to_string()))?;

        for line in &bom.lines {
            let base = parent_qty
                .checked_mul(line.qty_per_unit)
                .ok_or(BomError::ArithmeticOverflow)?;
            let with_scrap = apply_scrap_ceil(base, line.scrap_bps)?;

            if self.boms.contains_key(&line.component_sku) {
                self.explode_recursive(&line.component_sku, with_scrap, stack, out)?;
            } else {
                let slot = out.entry(line.component_sku.clone()).or_insert(0);
                *slot = slot
                    .checked_add(with_scrap)
                    .ok_or(BomError::ArithmeticOverflow)?;
            }
        }

        stack.remove(product_sku);
        Ok(())
    }
}

/// Single component line in an MRP-lite [`ShortageReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShortageLine {
    pub sku: String,
    pub required_qty: i64,
    pub on_hand_qty: i64,
    pub alternate_covered_qty: i64,
    pub shortfall_qty: i64,
    pub estimated_cost_minor: i64,
}

/// Aggregated MRP-lite shortage and procurement cost report for a target build batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShortageReport {
    pub product_sku: String,
    pub target_units: i64,
    pub currency: UnitCode,
    pub total_estimated_purchase_minor: i64,
    pub lines: Vec<ShortageLine>,
}

impl ShortageReport {
    /// Returns `true` if all required components are fully covered by existing stock.
    pub fn is_fully_covered(&self) -> bool {
        self.lines.iter().all(|line| line.shortfall_qty == 0)
    }
}

/// Plans material shortages by comparing exploded BOM requirements against live
/// `tallier_core::Ledger` inventory bins (using `bin_account_for_sku`), with
/// optional coverage from registered alternate SKUs.
pub fn plan_material_shortages<F>(
    catalog: &SkuCatalog,
    ledger: &Ledger,
    product_sku: &str,
    target_units: i64,
    currency: &UnitCode,
    bin_account_for_sku: F,
) -> Result<ShortageReport, BomError>
where
    F: Fn(&str) -> String,
{
    // The legacy API treats an absent bin as empty and every catalog price
    // (including zero) as specified. External snapshots use explicit options.
    let report = assess_inventory(catalog, product_sku, target_units, currency, |code| {
        Some(InventoryItem {
            available_qty: ledger
                .balance_of(&bin_account_for_sku(code))
                .unwrap_or(0)
                .max(0),
            unit_price_minor: catalog.sku(code).map(|sku| sku.unit_cost_minor),
            currency: catalog
                .sku(code)
                .map(|sku| sku.currency.clone())
                .unwrap_or_else(|| currency.clone()),
        })
    })?;
    Ok(ShortageReport {
        product_sku: product_sku.to_owned(),
        target_units,
        currency: currency.clone(),
        total_estimated_purchase_minor: report
            .total_minor
            .ok_or_else(|| BomError::InvalidSpec("missing catalog price".into()))?,
        lines: report
            .lines
            .into_iter()
            .map(|item| ShortageLine {
                sku: item.sku,
                required_qty: item.required_qty,
                on_hand_qty: item.available_qty,
                alternate_covered_qty: item.alternate_covered_qty,
                shortfall_qty: item.shortfall_qty,
                estimated_cost_minor: item.estimated_minor.unwrap_or_default(),
            })
            .collect(),
    })
}

/// Stock available for this batch after the host has reconciled reservations.
/// A missing quote is different from a confirmed zero price.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryItem {
    pub available_qty: i64,
    pub unit_price_minor: Option<i64>,
    pub currency: UnitCode,
}

/// A verifiable quantity and an optional amount for one primary SKU.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryLine {
    pub sku: String,
    pub required_qty: i64,
    pub available_qty: i64,
    pub alternate_covered_qty: i64,
    pub shortfall_qty: i64,
    pub unit_price_minor: Option<i64>,
    pub estimated_minor: Option<i64>,
}

/// A read-only estimate. An absent amount prevents budget approval.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryAssessment {
    pub product_sku: String,
    pub target_units: i64,
    pub currency: UnitCode,
    pub lines: Vec<InventoryLine>,
    pub total_minor: Option<i64>,
    pub shortfall_count: usize,
}

/// Read each required SKU once from a host-provided inventory view.
/// Missing inventory rows fail closed. Unpriced rows still report quantities.
/// Reserve primary demand before allocating any remaining stock as substitutes.
pub fn assess_inventory(
    catalog: &SkuCatalog,
    product_sku: &str,
    target_units: i64,
    currency: &UnitCode,
    mut read: impl FnMut(&str) -> Option<InventoryItem>,
) -> Result<InventoryAssessment, BomError> {
    let requirements = catalog.explode_bom(product_sku, target_units)?;
    let mut stock = BTreeMap::new();
    for code in requirements.keys() {
        let sku = catalog
            .sku(code)
            .ok_or_else(|| BomError::UnknownSku(code.clone()))?;
        for part in std::iter::once(code).chain(sku.alternates.iter()) {
            if stock.contains_key(part) {
                continue;
            }
            let row = read(part)
                .ok_or_else(|| BomError::InvalidSpec(format!("missing stock for '{part}'")))?;
            if row.available_qty < 0 || row.unit_price_minor.is_some_and(|n| n < 0) {
                return Err(BomError::InvalidSpec(format!(
                    "negative stock or price for '{part}'"
                )));
            }
            if &row.currency != currency {
                return Err(BomError::CurrencyMismatch {
                    sku: part.clone(),
                    expected: currency.as_str().into(),
                    actual: row.currency.as_str().into(),
                });
            }
            let spare = row
                .available_qty
                .saturating_sub(requirements.get(part).copied().unwrap_or_default())
                .max(0);
            stock.insert(part.clone(), (row, spare));
        }
    }
    let mut total = Some(0i64);
    let mut lines = Vec::with_capacity(requirements.len());
    for (code, required_qty) in requirements {
        let sku = catalog
            .sku(&code)
            .ok_or_else(|| BomError::UnknownSku(code.clone()))?;
        let row = stock
            .get(&code)
            .ok_or_else(|| BomError::UnknownSku(code.clone()))?
            .0
            .clone();
        let mut outstanding = (required_qty - row.available_qty).max(0);
        let mut covered = 0i64;
        for alt in &sku.alternates {
            if outstanding == 0 {
                break;
            }
            if let Some((_, spare)) = stock.get_mut(alt) {
                let take = outstanding.min(*spare);
                outstanding -= take;
                *spare -= take;
                covered = covered
                    .checked_add(take)
                    .ok_or(BomError::ArithmeticOverflow)?;
            }
        }
        let estimate = match (outstanding, row.unit_price_minor) {
            (0, _) => Some(0),
            (_, None) => None,
            (qty, Some(price)) => Some(qty.checked_mul(price).ok_or(BomError::ArithmeticOverflow)?),
        };
        total = match (total, estimate) {
            (Some(sum), Some(sub)) => {
                Some(sum.checked_add(sub).ok_or(BomError::ArithmeticOverflow)?)
            }
            _ => None,
        };
        lines.push(InventoryLine {
            sku: code,
            required_qty,
            available_qty: row.available_qty,
            alternate_covered_qty: covered,
            shortfall_qty: outstanding,
            unit_price_minor: row.unit_price_minor,
            estimated_minor: estimate,
        });
    }
    Ok(InventoryAssessment {
        product_sku: product_sku.to_owned(),
        target_units,
        currency: currency.clone(),
        shortfall_count: lines.iter().filter(|l| l.shortfall_qty > 0).count(),
        lines,
        total_minor: total,
    })
}

/// Parses a KiCad / EDA-style CSV BOM export into a [`BomSpec`].
///
/// Expected columns (case-insensitive header, any order): `sku` (required),
/// `qty` (required), and optional `designators` / `reference` and `scrap_bps`.
pub fn parse_bom_csv(
    bom_id: impl Into<String>,
    product_sku: impl Into<String>,
    revision: impl Into<String>,
    csv_text: &str,
) -> Result<BomSpec, BomError> {
    let mut rows = csv_text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let Some(header_line) = rows.next() else {
        return Err(BomError::CsvParse("CSV input is empty".into()));
    };
    let headers: Vec<String> = split_csv_row(header_line)?
        .into_iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();

    let sku_idx = headers
        .iter()
        .position(|h| h == "sku" || h == "mpn" || h == "part")
        .ok_or_else(|| BomError::CsvParse("missing required 'sku' column".into()))?;
    let qty_idx = headers
        .iter()
        .position(|h| h == "qty" || h == "quantity")
        .ok_or_else(|| BomError::CsvParse("missing required 'qty' column".into()))?;
    let ref_idx = headers
        .iter()
        .position(|h| h == "reference" || h == "designators" || h == "designator");
    let scrap_idx = headers.iter().position(|h| h == "scrap_bps");

    let mut lines = Vec::new();
    for (idx, row) in rows.enumerate() {
        let fields = split_csv_row(row)?;
        let row_no = idx + 2;
        let sku = fields
            .get(sku_idx)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| BomError::CsvParse(format!("row {row_no}: missing sku")))?;
        let qty_str = fields
            .get(qty_idx)
            .map(|s| s.trim())
            .ok_or_else(|| BomError::CsvParse(format!("row {row_no}: missing qty")))?;
        let qty: i64 = qty_str
            .parse()
            .map_err(|_| BomError::CsvParse(format!("row {row_no}: invalid qty '{qty_str}'")))?;
        if qty <= 0 {
            return Err(BomError::CsvParse(format!(
                "row {row_no}: qty must be positive"
            )));
        }
        let scrap_bps: u32 = match scrap_idx.and_then(|i| fields.get(i)) {
            Some(raw) if !raw.trim().is_empty() => raw.trim().parse().map_err(|_| {
                BomError::CsvParse(format!("row {row_no}: invalid scrap_bps '{raw}'"))
            })?,
            _ => 0,
        };
        if scrap_bps > MAX_SCRAP_BPS {
            return Err(BomError::CsvParse(format!(
                "row {row_no}: scrap_bps exceeds 10000"
            )));
        }
        let designators = match ref_idx.and_then(|i| fields.get(i)) {
            Some(raw) if !raw.trim().is_empty() => raw
                .split([',', ';', ' '])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect(),
            _ => Vec::new(),
        };
        lines.push(BomLine {
            component_sku: sku.to_string(),
            qty_per_unit: qty,
            scrap_bps,
            designators,
        });
    }

    if lines.is_empty() {
        return Err(BomError::CsvParse("CSV contains no BOM data rows".into()));
    }
    Ok(BomSpec {
        bom_id: bom_id.into(),
        product_sku: product_sku.into(),
        revision: revision.into(),
        lines,
    })
}

fn apply_scrap_ceil(base_qty: i64, scrap_bps: u32) -> Result<i64, BomError> {
    if scrap_bps == 0 {
        return Ok(base_qty);
    }
    let scale = 10_000_i128 + i128::from(scrap_bps);
    let numer = i128::from(base_qty)
        .checked_mul(scale)
        .and_then(|v| v.checked_add(9_999))
        .ok_or(BomError::ArithmeticOverflow)?;
    let result = numer / 10_000_i128;
    i64::try_from(result).map_err(|_| BomError::ArithmeticOverflow)
}

fn split_csv_row(line: &str) -> Result<Vec<String>, BomError> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    let _ = chars.next();
                    current.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                current.push(ch);
            }
        } else {
            match ch {
                '"' => in_quotes = true,
                ',' => {
                    fields.push(std::mem::take(&mut current));
                }
                other => current.push(other),
            }
        }
    }
    if in_quotes {
        return Err(BomError::CsvParse("unterminated quoted CSV field".into()));
    }
    fields.push(current);
    Ok(fields)
}
