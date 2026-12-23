//! Runnable Tallier OPC demo: imports a KiCad-style hardware BOM CSV, runs
//! MRP-lite shortage planning, receives procured parts, executes a lightweight
//! SMT/assembly work order with serial-number registration, logs GPU compute
//! costs and hardware sales, and computes verified project gross margin.

use std::process::ExitCode;

use chrono::Utc;
use tallier_bom::{
    parse_bom_csv, plan_material_shortages, BomLine, BomSpec, Sku, SkuCatalog, WorkOrder,
};
use tallier_core::{
    Account, AccountKind, JournalDraft, Ledger, Posting, SerialRegistry, SerialStatus, UnitCode,
};

fn main() -> ExitCode {
    match run_demo() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ERROR: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_demo() -> Result<(), String> {
    let usd = UnitCode::new("USD").map_err(|e| e.to_string())?;
    let mut catalog = SkuCatalog::new();
    for (code, name, unit_cost_minor) in [
        ("MCU-F405", "ARM Cortex-M4 MCU", 450),
        ("CAP-100N", "0402 100nF Ceramic Cap", 2),
        ("CAM-IMX", "MIPI Camera Module", 1_800),
        ("CASE-ALU", "CNC Aluminum Enclosure", 1_500),
    ] {
        catalog
            .insert_sku(Sku {
                code: code.into(),
                name: name.into(),
                footprint: None,
                unit_cost_minor,
                currency: usd.clone(),
                safety_stock: 5,
                alternates: Vec::new(),
            })
            .map_err(|e| e.to_string())?;
    }

    let pcba_csv = "\
Reference,SKU,Qty,scrap_bps
U1,MCU-F405,1,0
\"C1,C2,C3,C4,C5\",CAP-100N,5,400
";
    let pcba_bom =
        parse_bom_csv("bom-pcba-1", "PCBA-EDGE", "1.0", pcba_csv).map_err(|e| e.to_string())?;
    catalog.insert_bom(pcba_bom).map_err(|e| e.to_string())?;
    catalog
        .insert_bom(BomSpec {
            bom_id: "bom-edge-1".into(),
            product_sku: "VISION-BOX-V1".into(),
            revision: "1.0".into(),
            lines: vec![
                BomLine {
                    component_sku: "PCBA-EDGE".into(),
                    qty_per_unit: 1,
                    scrap_bps: 0,
                    designators: vec!["A1".into()],
                },
                BomLine {
                    component_sku: "CAM-IMX".into(),
                    qty_per_unit: 1,
                    scrap_bps: 0,
                    designators: vec!["J1".into()],
                },
                BomLine {
                    component_sku: "CASE-ALU".into(),
                    qty_per_unit: 1,
                    scrap_bps: 0,
                    designators: vec!["M1".into()],
                },
            ],
        })
        .map_err(|e| e.to_string())?;

    let mut ledger = Ledger::new();
    let mut serials = SerialRegistry::new();
    let now = Utc::now();

    for (id, name, kind, allow_neg) in [
        ("asset:bank", "Operating Bank", AccountKind::Asset, true),
        ("revenue:hw", "Hardware Sales", AccountKind::Revenue, true),
        ("expense:bom", "BOM Materials", AccountKind::Expense, true),
        ("expense:smt", "Outsourced SMT", AccountKind::Expense, true),
        ("expense:gpu", "GPU Training", AccountKind::Expense, true),
    ] {
        let acct =
            Account::new(id, name, kind, usd.clone(), allow_neg).map_err(|e| e.to_string())?;
        ledger.register_account(acct).map_err(|e| e.to_string())?;
    }

    for sku in ["MCU-F405", "CAP-100N", "CAM-IMX", "CASE-ALU"] {
        let unit = UnitCode::for_sku(sku).map_err(|e| e.to_string())?;
        for (prefix, allow_neg) in [
            ("bin:supplier", true),
            ("bin:raw", false),
            ("bin:smt", false),
            ("bin:consumed", true),
        ] {
            let acct = Account::new(
                format!("{prefix}:{sku}"),
                format!("{prefix} {sku}"),
                AccountKind::InventoryBin,
                unit.clone(),
                allow_neg,
            )
            .map_err(|e| e.to_string())?;
            ledger.register_account(acct).map_err(|e| e.to_string())?;
        }
    }

    let fg_unit = UnitCode::for_sku("VISION-BOX-V1").map_err(|e| e.to_string())?;
    for (id, allow_neg) in [
        ("bin:mfg-out:VISION-BOX-V1", true),
        ("bin:finished:VISION-BOX-V1", false),
    ] {
        let acct = Account::new(
            id,
            id,
            AccountKind::InventoryBin,
            fg_unit.clone(),
            allow_neg,
        )
        .map_err(|e| e.to_string())?;
        ledger.register_account(acct).map_err(|e| e.to_string())?;
    }

    // 1. Plan shortages for a 3-unit pilot batch.
    let plan = plan_material_shortages(&catalog, &ledger, "VISION-BOX-V1", 3, &usd, |s| {
        format!("bin:raw:{s}")
    })
    .map_err(|e| e.to_string())?;
    println!(
        "1. MRP-lite plan for 3 x VISION-BOX-V1: estimated purchase = {}",
        format_usd(plan.total_estimated_purchase_minor)
    );

    // 2. Procure exact shortfalls + post BOM expense.
    let mut stock_postings = Vec::new();
    for line in &plan.lines {
        if line.shortfall_qty > 0 {
            stock_postings.push(Posting {
                account_id: format!("bin:raw:{}", line.sku),
                delta: line.shortfall_qty,
            });
            stock_postings.push(Posting {
                account_id: format!("bin:supplier:{}", line.sku),
                delta: -line.shortfall_qty,
            });
        }
    }
    ledger
        .post_entry(
            JournalDraft {
                reference_uri: Some("workgraph://task/po-pilot-01".into()),
                memo: "Receive pilot batch components".into(),
                project_id: Some("proj-vision-opc".into()),
                postings: stock_postings,
            },
            now,
        )
        .map_err(|e| e.to_string())?;
    ledger
        .post_entry(
            JournalDraft {
                reference_uri: Some("workgraph://task/po-pilot-01".into()),
                memo: "Pay component suppliers + SMT + GPU training".into(),
                project_id: Some("proj-vision-opc".into()),
                postings: vec![
                    Posting {
                        account_id: "expense:bom".into(),
                        delta: plan.total_estimated_purchase_minor,
                    },
                    Posting {
                        account_id: "expense:smt".into(),
                        delta: 12_000,
                    },
                    Posting {
                        account_id: "expense:gpu".into(),
                        delta: 15_000,
                    },
                    Posting {
                        account_id: "asset:bank".into(),
                        delta: -(plan.total_estimated_purchase_minor + 27_000),
                    },
                ],
            },
            now,
        )
        .map_err(|e| e.to_string())?;

    // 3. Execute work order and register serialized units with algorithm lineage.
    let mut wo = WorkOrder::new(
        "wo-pilot-01",
        Some("proj-vision-opc".into()),
        "VISION-BOX-V1",
        "rev-a",
        "bom-1.0",
        3,
    )
    .map_err(|e| e.to_string())?;
    wo.allocate_materials(
        &catalog,
        &mut ledger,
        |s| format!("bin:raw:{s}"),
        |s| format!("bin:smt:{s}"),
        now,
    )
    .map_err(|e| e.to_string())?;
    let unit_sns = vec![
        "SN-VB-0001".to_string(),
        "SN-VB-0002".to_string(),
        "SN-VB-0003".to_string(),
    ];
    wo.complete_production(
        &mut ledger,
        &mut serials,
        |s| format!("bin:smt:{s}"),
        |s| format!("bin:consumed:{s}"),
        "bin:mfg-out:VISION-BOX-V1",
        "bin:finished:VISION-BOX-V1",
        "shelf-b2",
        unit_sns.clone(),
        now,
    )
    .map_err(|e| e.to_string())?;

    for sn in &unit_sns {
        serials
            .bind_software_lineage(
                sn,
                Some("fw-1.0.2".into()),
                Some("edge-det-v2".into()),
                Some(format!("workgraph://endpoint/{}", sn.to_ascii_lowercase())),
            )
            .map_err(|e| e.to_string())?;
        serials
            .transition(
                sn,
                SerialStatus::Shipped {
                    customer_ref: "pilot-customer-a".into(),
                },
                "shipped pilot order",
                now,
            )
            .map_err(|e| e.to_string())?;
    }
    println!(
        "2. Completed {} -> {} serialized devices built & shipped.",
        wo.code,
        wo.produced_serials.len()
    );

    // 4. Record customer payment & inspect project gross margin.
    ledger
        .post_entry(
            JournalDraft {
                reference_uri: Some("workgraph://task/inv-pilot-01".into()),
                memo: "Pilot batch hardware + algorithm license payment".into(),
                project_id: Some("proj-vision-opc".into()),
                postings: vec![
                    Posting {
                        account_id: "asset:bank".into(),
                        delta: 90_000,
                    },
                    Posting {
                        account_id: "revenue:hw".into(),
                        delta: -90_000,
                    },
                ],
            },
            now,
        )
        .map_err(|e| e.to_string())?;

    let pnl = ledger
        .project_pnl("proj-vision-opc", &usd)
        .map_err(|e| e.to_string())?;
    println!(
        "3. Project '{}' P&L: revenue={}, expense={}, gross_profit={} (chain_ok={})",
        pnl.project_id,
        format_usd(pnl.revenue_minor),
        format_usd(pnl.expense_minor),
        format_usd(pnl.gross_profit_minor),
        ledger.verify_chain()
    );
    Ok(())
}

fn format_usd(minor: i64) -> String {
    let sign = if minor < 0 { "-" } else { "" };
    let abs = minor.unsigned_abs();
    format!("{sign}${}.{:02}", abs / 100, abs % 100)
}
