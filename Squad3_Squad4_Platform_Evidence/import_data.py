"""MCDR GRC - validated loader: JSON/CSV (v3 master data) -> PostgreSQL (schema_and_upsert.sql).

Usage:
    export DATABASE_URL=postgresql://user:pass@localhost:5432/grc
    psql "$DATABASE_URL" -f schema_and_upsert.sql          # once
    python import_data.py --root ..                         # --root = folder holding Assignment1_*/Assignment2_*
    python import_data.py --root .. --dry-run               # validate only, touch nothing

The load is ONE transaction and idempotent (ON CONFLICT DO UPDATE). Validation runs first;
any failure aborts before a single row is written.

FIELD MAP (JSON/CSV name -> DB column). Everything not listed keeps its name.
    risks JSON : treat->treatment_plan  law->law_refs  sle->sle_egp_m  sle_t->sle_target_egp_m
                 ale->ale_egp_m  ale_t->ale_target_egp_m  cost->annual_cost_egp_m
                 aro->aro  aro_t->aro_target  due->due_date
    DB-computed (NOT loaded, verified instead): *_score, *_rating, net_benefit_egp_m
    soa CSV    : evidence->evidence_required
"""
import argparse
import csv
import json
import os
import sys
from pathlib import Path

RISK_MAP = {
    "treat": "treatment_plan", "law": "law_refs", "sle": "sle_egp_m", "sle_t": "sle_target_egp_m",
    "ale": "ale_egp_m", "ale_t": "ale_target_egp_m", "cost": "annual_cost_egp_m", "due": "due_date",
    "aro_t": "aro_target",
}
RISK_COLS = [
    "risk_id", "title", "category", "asset", "cause", "event", "consequence", "owner", "owner_email",
    "controls", "control_status", "inh_l", "inh_i", "res_l", "res_i", "tgt_l", "tgt_i",
    "watchlist_impact5", "treatment_type", "treatment_plan", "annex_controls", "law_refs",
    "sle_egp_m", "sle_target_egp_m", "ale_egp_m", "ale_target_egp_m", "aro", "aro_target",
    "annual_cost_egp_m", "rosi", "due_date", "statutory_deadline", "remediation_target",
    "next_review_date", "status", "active_exploit_alert",
]
SOA_COLS = ["control_id", "control_title", "applicable", "status", "risk_ids", "legal_refs",
            "justification", "owner", "evidence_required"]
EV_COLS = ["evidence_id", "title", "control_ids", "risk_ids", "owner", "accepted", "review_notes"]

EXPECTED_IDS = ([f"A.5.{i}" for i in range(1, 38)] + [f"A.6.{i}" for i in range(1, 9)] +
                [f"A.7.{i}" for i in range(1, 15)] + [f"A.8.{i}" for i in range(1, 35)])
EXCLUDED = {"A.5.23", "A.6.7", "A.7.9", "A.8.30"}


def rating(score):
    return "Critical" if score >= 15 else "High" if score >= 10 else "Medium" if score >= 5 else "Low"


def load(root: Path):
    j = json.loads((root / "Assignment1_Risk_Register/mcdr_risks_v3.json").read_text(encoding="utf-8"))
    soa = list(csv.DictReader(open(root / "Assignment2_ISO27001_SoA/soa_controls_v3.csv", encoding="utf-8-sig")))
    ev_path = Path(__file__).with_name("evidence_seed_v4.csv")
    ev = list(csv.DictReader(open(ev_path, encoding="utf-8-sig")))
    return j, soa, ev


def risk_row(r):
    row = {}
    for src, val in r.items():
        row[RISK_MAP.get(src, src)] = val
    row["risk_id"] = r["risk_id"]
    row["statutory_deadline"] = r.get("statutory_deadline") or None
    return {c: row[c] for c in RISK_COLS}


def validate(j, soa, ev):
    errs = []
    risks = j["risks"]
    ids = [r["risk_id"] for r in risks]
    if len(ids) != 18 or len(set(ids)) != 18 or ids != [f"R{i:02d}" for i in range(1, 19)]:
        errs.append(f"risks must be exactly R01..R18, got {ids}")
    for r in risks:
        for p in ("inh", "res", "tgt"):
            s = r[f"{p}_l"] * r[f"{p}_i"]
            if s != r[f"{p}_s"] or rating(s) != r[f"{p}_r"]:
                errs.append(f"{r['risk_id']} {p}: score/rating mismatch")
        if r["res_s"] > r["inh_s"] or r["tgt_s"] > r["res_s"]:
            errs.append(f"{r['risk_id']}: inherent >= residual >= target violated")
        if abs(r["sle"] * r["aro"] - r["ale"]) > 0.01 or abs(r["sle_t"] * r["aro_t"] - r["ale_t"]) > 0.01:
            errs.append(f"{r['risk_id']}: ALE != SLE x ARO")
        if abs(r["ale"] - r["ale_t"] - r["cost"] - r["net_benefit"]) > 0.01:
            errs.append(f"{r['risk_id']}: net benefit mismatch")
        if abs(r["net_benefit"] / r["cost"] - r["rosi"]) > 0.001:
            errs.append(f"{r['risk_id']}: ROSI mismatch")
    sids = [s["control_id"] for s in soa]
    if sorted(sids) != sorted(EXPECTED_IDS):
        errs.append("SoA must contain exactly the 93 ISO 27001:2022 Annex A controls")
    excl = {s["control_id"] for s in soa if s["applicable"] != "Yes"}
    if excl != EXCLUDED:
        errs.append(f"excluded controls must be {sorted(EXCLUDED)}, got {sorted(excl)}")
    for s in soa:
        if s["applicable"] == "Yes" and not s["justification"].strip():
            errs.append(f"{s['control_id']}: applicable control without justification")
        if (s["applicable"] == "No") != (s["status"] == "Excluded"):
            errs.append(f"{s['control_id']}: applicable/status inconsistent")
        for rid in [x.strip() for x in s["risk_ids"].split(",") if x.strip()]:
            if rid not in ids:
                errs.append(f"{s['control_id']}: unknown risk {rid}")
    mapped = {x.strip() for s in soa for x in s["risk_ids"].split(",") if x.strip()}
    for rid in ids:
        if rid not in mapped:
            errs.append(f"{rid}: no SoA control mapped (traceability)")
    soa_by = {s["control_id"]: s for s in soa}
    for r in risks:
        for c in r["annex_controls"]:
            if c in EXCLUDED or c not in soa_by:
                errs.append(f"{r['risk_id']}: annex control {c} excluded/unknown")
            elif r["risk_id"] not in [x.strip() for x in soa_by[c]["risk_ids"].split(",")]:
                errs.append(f"{r['risk_id']}: {c} not mapped back in SoA")
    implemented = {s["control_id"] for s in soa if s["status"] == "Implemented"}
    accepted_ctrls = {c for e in ev if e["accepted"] == "true" for c in e["control_ids"].split(";")}
    if implemented != accepted_ctrls:
        errs.append(f"Implemented controls != accepted-evidence controls: {sorted(implemented ^ accepted_ctrls)}")
    return errs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default="..", help="folder containing Assignment1_Risk_Register/ and Assignment2_ISO27001_SoA/")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    j, soa, ev = load(Path(a.root))
    errs = validate(j, soa, ev)
    if errs:
        print("VALIDATION FAILED:\n - " + "\n - ".join(errs))
        sys.exit(1)
    print(f"validation OK: {len(j['risks'])} risks, {len(soa)} controls, {len(ev)} evidence items")
    if a.dry_run:
        return
    import psycopg2
    from psycopg2.extras import execute_values
    conn = psycopg2.connect(os.environ["DATABASE_URL"])
    try:
        with conn, conn.cursor() as cur:
            rows = [risk_row(r) for r in j["risks"]]
            cols = RISK_COLS
            upd = ", ".join(f"{c}=EXCLUDED.{c}" for c in cols if c != "risk_id") + ", updated_at=now()"
            execute_values(cur, f"INSERT INTO risk_register ({','.join(cols)}) VALUES %s "
                                f"ON CONFLICT (risk_id) DO UPDATE SET {upd}",
                           [tuple(r[c] for c in cols) for r in rows])
            srows = [{**{k: v for k, v in s.items() if k != "evidence"}, "evidence_required": s["evidence"]} for s in soa]
            upd = ", ".join(f"{c}=EXCLUDED.{c}" for c in SOA_COLS if c != "control_id") + ", updated_at=now()"
            execute_values(cur, f"INSERT INTO soa_controls ({','.join(SOA_COLS)}) VALUES %s "
                                f"ON CONFLICT (control_id) DO UPDATE SET {upd}",
                           [tuple(s[c] for c in SOA_COLS) for s in srows])
            erows = [(e["evidence_id"], e["title"], e["control_ids"].split(";"), e["risk_ids"].split(";"),
                      e["owner"], e["accepted"] == "true", e["review_notes"]) for e in ev]
            execute_values(cur, "INSERT INTO evidence_vault (evidence_id,title,control_ids,risk_ids,owner,accepted,review_notes) "
                                "VALUES %s ON CONFLICT (evidence_id) DO UPDATE SET title=EXCLUDED.title, "
                                "control_ids=EXCLUDED.control_ids, risk_ids=EXCLUDED.risk_ids, owner=EXCLUDED.owner, "
                                "accepted=EXCLUDED.accepted, review_notes=EXCLUDED.review_notes", erows)
            # post-load reconciliation against the approved single-source-of-truth numbers
            cur.execute("SELECT weighted_pct, evidence_verified_pct, applicable, open_gaps FROM v_compliance_summary")
            w, v, app, gaps = cur.fetchone()
            cur.execute("SELECT round(sum(ale_egp_m),2), round(sum(ale_target_egp_m),3), round(sum(net_benefit_egp_m),3), "
                        "round(sum(net_benefit_egp_m)/sum(annual_cost_egp_m)*100,1) FROM risk_register")
            ale, alet, nb, rosi = cur.fetchone()
            expected = (float(w), float(v), app, gaps, float(ale), float(alet), float(nb), float(rosi))
            target = (51.7, 14.6, 89, 76, 107.45, 20.975, 50.975, 143.6)
            if expected != target:
                raise RuntimeError(f"post-load reconciliation failed: {expected} != {target}")
        print("load OK + reconciled: weighted 51.7% | verified 14.6% | 89 applicable | 76 gaps | ALE 107.45->20.975 | ROSI 143.6%")
    finally:
        conn.close()


if __name__ == "__main__":
    main()
