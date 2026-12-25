//! Tallier BOM: multi-level hardware Bill of Materials explosion, fixed-point
//! cost rollup, KiCad/EDA CSV importer, MRP-lite shortage planning, and
//! lightweight manufacturing work orders backed by [`tallier_core::Ledger`].

mod archive;
mod bom;
pub use archive::{ProductionArchive, RestoredProduction};
mod work_order;

use tallier_core::TallierError;
use thiserror::Error;

pub use bom::{
    assess_inventory, parse_bom_csv, plan_material_shortages, BomLine, BomSpec,
    InventoryAssessment, InventoryItem, InventoryLine, ShortageLine, ShortageReport, Sku,
    SkuCatalog,
};
pub use work_order::{WorkOrder, WorkOrderStatus};

/// Errors produced by BOM explosion, CSV parsing, MRP planning, or work orders.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BomError {
    #[error("invalid BOM or SKU specification: {0}")]
    InvalidSpec(String),
    #[error("CSV parse error: {0}")]
    CsvParse(String),
    #[error("unknown SKU '{0}'")]
    UnknownSku(String),
    #[error("no BOM registered for product SKU '{0}'")]
    BomNotFound(String),
    #[error("cyclic BOM reference detected involving SKU '{0}'")]
    BomCycle(String),
    #[error("currency mismatch for SKU '{sku}': expected '{expected}', got '{actual}'")]
    CurrencyMismatch {
        sku: String,
        expected: String,
        actual: String,
    },
    #[error("arithmetic overflow while computing BOM quantities or costs")]
    ArithmeticOverflow,
    #[error("invalid work order state: {0}")]
    InvalidWorkOrderState(String),
    #[error("ledger error: {0}")]
    Ledger(#[from] TallierError),
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use chrono::Utc;
    use tallier_core::{
        Account, AccountKind, JournalDraft, Ledger, Posting, SerialRegistry, UnitCode,
    };

    use super::*;

    fn sample_catalog() -> (SkuCatalog, UnitCode) {
        let usd = UnitCode::new("USD").unwrap();
        let mut cat = SkuCatalog::new();
        for (code, name, cost, alts) in [
            ("MCU-F405", "ARM Cortex-M4 MCU", 450, vec!["MCU-F405-ALT"]),
            ("MCU-F405-ALT", "Pin-Compatible MCU", 470, vec![]),
            ("CAP-100N", "0402 100nF Capacitor", 2, vec![]),
            ("CASE-ALU", "CNC Aluminum Enclosure", 1_200, vec![]),
        ] {
            cat.insert_sku(Sku {
                code: code.into(),
                name: name.into(),
                footprint: None,
                unit_cost_minor: cost,
                currency: usd.clone(),
                safety_stock: 10,
                alternates: alts.into_iter().map(str::to_string).collect(),
            })
            .unwrap();
        }

        let pcba_csv = "\
Reference,SKU,Qty,scrap_bps
U1,MCU-F405,1,0
\"C1,C2,C3,C4\",CAP-100N,4,500
";
        let pcba_bom = parse_bom_csv("bom-pcba", "PCBA-MAIN", "1.0", pcba_csv).unwrap();
        cat.insert_bom(pcba_bom).unwrap();

        cat.insert_bom(BomSpec {
            bom_id: "bom-kit".into(),
            product_sku: "EDGE-BOX".into(),
            revision: "1.0".into(),
            lines: vec![
                BomLine {
                    component_sku: "PCBA-MAIN".into(),
                    qty_per_unit: 1,
                    scrap_bps: 0,
                    designators: vec!["A1".into()],
                },
                BomLine {
                    component_sku: "CASE-ALU".into(),
                    qty_per_unit: 1,
                    scrap_bps: 0,
                    designators: vec!["M1".into()],
                },
            ],
        })
        .unwrap();

        (cat, usd)
    }

    #[test]
    fn inventory_view_preserves_price_uncertainty_and_reserves_primary_parts() {
        let (mut cat, usd) = sample_catalog();
        let row = |qty, price| InventoryItem {
            available_qty: qty,
            unit_price_minor: price,
            currency: usd.clone(),
        };
        let assess = |cost| {
            assess_inventory(&cat, "EDGE-BOX", 2, &usd, |code| {
                Some(row(if code.starts_with("CASE") { 0 } else { 100 }, cost))
            })
            .unwrap()
        };
        let missing = assess(None);
        assert_eq!(missing.total_minor, None);
        assert_eq!(missing.shortfall_count, 1);
        assert_eq!(assess(Some(0)).total_minor, Some(0));
        assert_eq!(assess(Some(1200)).total_minor, Some(2400));
        assert!(assess_inventory(&cat, "EDGE-BOX", 2, &usd, |_| None).is_err());
        assert!(assess_inventory(&cat, "EDGE-BOX", 2, &usd, |_| Some(row(-1, None))).is_err());
        assert!(
            assess_inventory(&cat, "EDGE-BOX", 2, &usd, |_| Some(row(0, Some(i64::MAX)))).is_err()
        );
        let mut main = cat.sku("MCU-F405").unwrap().clone();
        main.alternates = vec!["CASE-ALU".to_string()];
        cat.insert_sku(main).unwrap();
        let result = assess_inventory(&cat, "EDGE-BOX", 2, &usd, |code| {
            Some(row(
                match code {
                    "MCU-F405" => 0,
                    "CASE-ALU" => 3,
                    _ => 50,
                },
                Some(100),
            ))
        })
        .unwrap();
        assert_eq!(result.total_minor, Some(100));
        assert_eq!(
            result
                .lines
                .iter()
                .find(|l| l.sku == "MCU-F405")
                .unwrap()
                .alternate_covered_qty,
            1
        );
    }

    #[test]
    fn explodes_multilevel_bom_detects_cycles_and_plans_shortages_with_alternates() {
        let (mut cat, usd) = sample_catalog();
        // 10 units -> 10 MCU, 40 * 1.05 = 42 CAP, 10 CASE.
        let reqs = cat.explode_bom("EDGE-BOX", 10).unwrap();
        assert_eq!(reqs.get("MCU-F405"), Some(&10));
        assert_eq!(reqs.get("CAP-100N"), Some(&42));
        assert_eq!(reqs.get("CASE-ALU"), Some(&10));

        let cost = cat.compute_material_cost("EDGE-BOX", 10, &usd).unwrap();
        assert_eq!(cost, 10 * 450 + 42 * 2 + 10 * 1_200);

        // Seed 6 primary MCUs + 3 alternate MCUs -> shortfall of 1 MCU.
        let mut ledger = Ledger::new();
        for sku in ["MCU-F405", "MCU-F405-ALT", "CAP-100N", "CASE-ALU"] {
            let unit = UnitCode::for_sku(sku).unwrap();
            ledger
                .register_account(
                    Account::new(
                        format!("bin:supplier:{sku}"),
                        "Supplier",
                        AccountKind::InventoryBin,
                        unit.clone(),
                        true,
                    )
                    .unwrap(),
                )
                .unwrap();
            ledger
                .register_account(
                    Account::new(
                        format!("bin:raw:{sku}"),
                        "Raw Bin",
                        AccountKind::InventoryBin,
                        unit,
                        false,
                    )
                    .unwrap(),
                )
                .unwrap();
        }
        let now = Utc::now();
        for (sku, qty) in [("MCU-F405", 6), ("MCU-F405-ALT", 3), ("CAP-100N", 100)] {
            ledger
                .post_entry(
                    JournalDraft {
                        reference_uri: None,
                        memo: "seed stock".into(),
                        project_id: None,
                        postings: vec![
                            Posting {
                                account_id: format!("bin:raw:{sku}"),
                                delta: qty,
                            },
                            Posting {
                                account_id: format!("bin:supplier:{sku}"),
                                delta: -qty,
                            },
                        ],
                    },
                    now,
                )
                .unwrap();
        }

        let report = plan_material_shortages(&cat, &ledger, "EDGE-BOX", 10, &usd, |s| {
            format!("bin:raw:{s}")
        })
        .unwrap();
        assert!(!report.is_fully_covered());
        let mcu_line = report.lines.iter().find(|l| l.sku == "MCU-F405").unwrap();
        assert_eq!(mcu_line.on_hand_qty, 6);
        assert_eq!(mcu_line.alternate_covered_qty, 3);
        assert_eq!(mcu_line.shortfall_qty, 1);
        let cap_line = report.lines.iter().find(|l| l.sku == "CAP-100N").unwrap();
        assert_eq!(cap_line.shortfall_qty, 0);

        // Cyclic BOM must be rejected.
        cat.insert_bom(BomSpec {
            bom_id: "cyc-a".into(),
            product_sku: "CYC-A".into(),
            revision: "1".into(),
            lines: vec![BomLine {
                component_sku: "CYC-B".into(),
                qty_per_unit: 1,
                scrap_bps: 0,
                designators: vec![],
            }],
        })
        .unwrap();
        cat.insert_bom(BomSpec {
            bom_id: "cyc-b".into(),
            product_sku: "CYC-B".into(),
            revision: "1".into(),
            lines: vec![BomLine {
                component_sku: "CYC-A".into(),
                qty_per_unit: 1,
                scrap_bps: 0,
                designators: vec![],
            }],
        })
        .unwrap();
        let cyc_err = cat.explode_bom("CYC-A", 1).unwrap_err();
        assert!(matches!(cyc_err, BomError::BomCycle(_)));
    }

    #[test]
    fn work_order_allocates_stock_completes_finished_goods_and_registers_serials() {
        let (cat, _) = sample_catalog();
        let mut ledger = Ledger::new();
        let mut serials = SerialRegistry::new();
        let now = Utc::now();

        for sku in ["MCU-F405", "CAP-100N", "CASE-ALU"] {
            let unit = UnitCode::for_sku(sku).unwrap();
            for (prefix, allow_neg) in [
                ("bin:supplier", true),
                ("bin:raw", false),
                ("bin:wip", false),
                ("bin:consumed", true),
            ] {
                ledger
                    .register_account(
                        Account::new(
                            format!("{prefix}:{sku}"),
                            format!("{prefix} {sku}"),
                            AccountKind::InventoryBin,
                            unit.clone(),
                            allow_neg,
                        )
                        .unwrap(),
                    )
                    .unwrap();
            }
        }
        let fg_unit = UnitCode::for_sku("EDGE-BOX").unwrap();
        ledger
            .register_account(
                Account::new(
                    "bin:mfg-out:EDGE-BOX",
                    "Production Source",
                    AccountKind::InventoryBin,
                    fg_unit.clone(),
                    true,
                )
                .unwrap(),
            )
            .unwrap();
        ledger
            .register_account(
                Account::new(
                    "bin:finished:EDGE-BOX",
                    "Finished Goods",
                    AccountKind::InventoryBin,
                    fg_unit,
                    false,
                )
                .unwrap(),
            )
            .unwrap();

        for (sku, qty) in [("MCU-F405", 5), ("CAP-100N", 30), ("CASE-ALU", 5)] {
            ledger
                .post_entry(
                    JournalDraft {
                        reference_uri: None,
                        memo: "receive raw".into(),
                        project_id: None,
                        postings: vec![
                            Posting {
                                account_id: format!("bin:raw:{sku}"),
                                delta: qty,
                            },
                            Posting {
                                account_id: format!("bin:supplier:{sku}"),
                                delta: -qty,
                            },
                        ],
                    },
                    now,
                )
                .unwrap();
        }

        let mut wo = WorkOrder::new(
            "wo-2026-01",
            Some("proj-edge".into()),
            "EDGE-BOX",
            "rev-a",
            "bom-1.0",
            2,
        )
        .unwrap();

        wo.allocate_materials(
            &cat,
            &mut ledger,
            |s| format!("bin:raw:{s}"),
            |s| format!("bin:wip:{s}"),
            now,
        )
        .unwrap();
        assert_eq!(wo.status, WorkOrderStatus::MaterialAllocated);
        assert_eq!(ledger.balance_of("bin:raw:MCU-F405").unwrap(), 3);
        assert_eq!(ledger.balance_of("bin:wip:MCU-F405").unwrap(), 2);

        let before = ledger.archive();
        let duplicate = wo.complete_production(
            &mut ledger,
            &mut serials,
            |s| format!("bin:wip:{s}"),
            |s| format!("bin:consumed:{s}"),
            "bin:mfg-out:EDGE-BOX",
            "bin:finished:EDGE-BOX",
            "shelf-a1",
            vec!["SN-EDGE-0001".into(), "SN-EDGE-0001".into()],
            now,
        );
        assert!(duplicate.is_err());
        assert_eq!(ledger.archive(), before);
        assert_eq!(serials.records().count(), 0);
        assert_eq!(wo.status, WorkOrderStatus::MaterialAllocated);

        wo.complete_production(
            &mut ledger,
            &mut serials,
            |s| format!("bin:wip:{s}"),
            |s| format!("bin:consumed:{s}"),
            "bin:mfg-out:EDGE-BOX",
            "bin:finished:EDGE-BOX",
            "shelf-a1",
            vec!["SN-EDGE-0001".into(), "SN-EDGE-0002".into()],
            now,
        )
        .unwrap();

        assert_eq!(wo.status, WorkOrderStatus::Completed);
        assert_eq!(ledger.balance_of("bin:wip:MCU-F405").unwrap(), 0);
        assert_eq!(ledger.balance_of("bin:finished:EDGE-BOX").unwrap(), 2);
        assert_eq!(serials.list_by_sku("EDGE-BOX").len(), 2);
        assert!(ledger.verify_chain());

        let archive = ProductionArchive::capture(&ledger, &cat, &serials, [&wo]).unwrap();
        let bytes = serde_json::to_vec(&archive).unwrap();
        let decoded: ProductionArchive = serde_json::from_slice(&bytes).unwrap();
        let recovered = decoded.restore().unwrap();
        assert_eq!(recovered.ledger.entries(), ledger.entries());
        assert_eq!(
            recovered
                .ledger
                .balance_of("bin:finished:EDGE-BOX")
                .unwrap(),
            2
        );
        assert_eq!(recovered.work_orders.get(&wo.code), Some(&wo));
        assert_eq!(
            recovered.serials.get("SN-EDGE-0002"),
            serials.get("SN-EDGE-0002")
        );
        assert_eq!(
            ProductionArchive::capture(
                &recovered.ledger,
                &recovered.catalog,
                &recovered.serials,
                recovered.work_orders.values()
            )
            .unwrap(),
            archive
        );
        wo.produced_serials[1] = wo.produced_serials[0].clone();
        assert!(ProductionArchive::capture(&ledger, &cat, &serials, [&wo]).is_err());
    }
}
