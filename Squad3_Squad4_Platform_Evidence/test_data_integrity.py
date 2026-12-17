"""Run before every submission/demo:  pytest -q   (from this folder)
Guards the single source of truth: JSON <-> SoA CSV <-> evidence seed <-> threat filter."""
from pathlib import Path
import import_data as m
from threat_filter import ASSET_TO_RISKS

ROOT = Path(__file__).resolve().parent.parent
J, SOA, EV = m.load(ROOT)


def test_validation_has_no_errors():
    assert m.validate(J, SOA, EV) == []


def test_headline_numbers():
    app = [s for s in SOA if s["applicable"] == "Yes"]
    imp = sum(s["status"] == "Implemented" for s in app)
    par = sum(s["status"] == "Partially" for s in app)
    assert len(app) == 89 and imp == 13 and par == 66
    assert round(100 * (imp + .5 * par) / 89, 1) == 51.7 and round(100 * imp / 89, 1) == 14.6
    ps = J["portfolio_summary"]
    assert ps["total_risks"] == 18 and round(ps["portfolio_rosi"] * 100, 1) == 143.6


def test_threat_filter_risks_exist():
    ids = {r["risk_id"] for r in J["risks"]}
    for primary, related in ASSET_TO_RISKS.values():
        assert primary in ids and set(related) <= ids
