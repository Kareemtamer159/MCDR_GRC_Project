# # MCDR Enterprise GRC Command Center

![ISO 27001:2022](https://img.shields.io/badge/ISO%2FIEC-27001%3A2022-2b4fd8)
![Scope](https://img.shields.io/badge/Scope-100%25%20On--Premises-17805a)
![Compliance](https://img.shields.io/badge/Frameworks-PDPL%20151%2F2020%20%7C%20Law%20175%2F2018%20%7C%20FRA%20227%2F2025-c2620e)
![Status](https://img.shields.io/badge/Report%20Date-16%20Dec%202026-101c3d)

An integrated **Governance, Risk, and Compliance (GRC)** platform and analytical study designed for **Misr for Central Clearing, Depository and Registry (MCDR)** — Egypt’s central securities depository.

Instead of disconnected spreadsheets, this project unifies **Enterprise Risk Management**, **ISO/IEC 27001:2022 Statement of Applicability (SoA)**, **Egyptian Regulatory Compliance**, **Financial Risk Quantification (ALE/ROSI)**, **Threat Intelligence (CISA KEV)**, and an **Evidence Vault** into a single source of truth and an interactive executive command center.

> **Academic Disclaimer:** This project is an academic GRC study based exclusively on publicly available information and explicitly stated operational assumptions as of **16 December 2026**. No technical scanning, penetration testing, or unauthorized interaction with MCDR systems was performed.

---

## Executive Snapshot

| Metric | Value | Details |
| :--- | :--- | :--- |
| **Infrastructure Scope** | **100% On-Premises** | Primary Data Centre, DR Site, and fixed on-site workstations |
| **Risk Register** | **18 Enterprise Risks** | Inherent: `14 Critical, 4 High` → Residual: `2 Critical, 9 High, 7 Medium` → Target: `9 Medium, 9 Low` |
| **ISO 27001:2022 SoA** | **93 Annex A Controls** | **89 Applicable** (`13 Implemented`, `66 Partially`, `10 Not Implemented`) / **4 Excluded** |
| **Weighted Compliance** | **51.7%** | Assumed implementation across 89 applicable controls |
| **Evidence-Verified** | **14.6%** (`13 / 89`) | Backed by 7 accepted evidence artifacts (`EV-07` to `EV-13`) |
| **Current Annual Loss (ALE)** | **107.45M EGP** | Drops to **20.975M EGP** at target (`86.475M EGP` avoided loss) |
| **Portfolio ROSI** | **143.6%** | `35.5M EGP` annual control cost → **50.975M EGP** net annual benefit |
| **Priority Legal Gap** | **46 Days Overdue** | No publicly declared, PDPC-registered DPO (`R03`, `R04`) past the `31 Oct 2026` statutory deadline |

---

## On-Premises ISMS Scope & Control Exclusions

In alignment with financial data sovereignty requirements, MCDR’s clearing, settlement, and central depository systems are modeled as **100% On-Premises**. Four Annex A controls are formally excluded with documented justification:

* **`A.5.23` (Information security for use of cloud services):** No cloud assets or cloud hosting exist within the ISMS scope.
* **`A.6.7` (Remote working):** Access to the core clearing and settlement environment is strictly on-site from the isolated internal network.
* **`A.7.9` (Security of assets off-premises):** Scope is restricted to data centre servers, DR site, and fixed workstations (media transport is covered under `A.7.10`).
* **`A.8.30` (Outsourced development):** Core application development and maintenance are performed in-house.

---

## Key Features & Platform Capabilities

1. **Executive Overview & 5×5 Risk Heat Map:**
   * 30-second board-level compliance readout covering all 93 Annex A controls, theme breakdowns, and priority gaps.
   * Animated 5×5 Risk Heat Map showing movement across **Inherent**, **Residual**, and **Target** stages, with full Cause-Event-Consequence modals and Impact-5 watchlist flags.
2. **Interactive What-If Compliance Simulator:**
   * Allows `Admin` users to cycle control implementation statuses in real time and observe immediate compliance recalculations across themes and KPIs without altering verified baseline figures.
3. **Financial Risk Quantification (ALE & ROSI Calculator):**
   * Translates technical and regulatory risks into board-level financial metrics (SLE, ARO, ALE, Control Cost, Net Benefit, and ROSI in EGP Millions).
4. **Egyptian Multi-Framework Crosswalk:**
   * Maps ISO/IEC 27001:2022 controls directly to **Egyptian PDPL (Law 151/2020 & Decree 816/2025)**, **Anti-Cybercrime Law (Law 175/2018)**, and **FRA Cybersecurity Decisions (139/2023 & 227/2025)**.
5. **Evidence Vault, Demo RBAC & Audit Trail:**
   * Links 13 realistic evidence artifacts (`EV-01` to `EV-13`) to controls and risks.
   * Includes role switching (`Admin`, `Auditor`, `Board`), live evidence approval for `EV-03` and `EV-04` (raising verified compliance from `14.6%` to `19.1%`), and a session-level Audit Trail.
6. **Live Threat Intelligence (CISA KEV) & Exports:**
   * Filters the CISA Known Exploited Vulnerabilities (KEV) catalogue to MCDR’s on-premises technology stack (Windows Server, Oracle, Cisco, VMware, Fortinet, F5, IBM MQ, RHEL/Linux), excluding cloud/SaaS products, and maps matches to `A.8.8`, `R01`, `R06`, and `R12`.
   * Supports 1-click **CSV Export**, **Overdue Alert Previews**, and print-ready **Board PDF** output.

---

## Repository Structure

```text
.
├── 00_Start_Here_Master_Summary.md
├── Phase0_Org_Profile/
│   └── MCDR_Phase0_Org_Profile_1Page.pdf
├── Assignment1_Risk_Register/
│   ├── MCDR_Assignment1_Risk_Report_v3.pdf
│   ├── MCDR_Risk_Register_ROSI_v3.xlsx
│   └── mcdr_risks_v3.json
├── Assignment2_ISO27001_SoA/
│   ├── Assignment2_SoA_Report_v3.pdf
│   ├── Law151_FRA_DPO_Mapping_v3.pdf
│   ├── SoA_93_Controls_v3.pdf
│   ├── MCDR_SoA_v3.xlsx
│   ├── soa_controls_v3.csv
│   └── risk_refs_v3.csv
├── Assignment3_Compliance_Dashboard/
│   └── MCDR_GRC_Dashboard_v4.html
└── Squad3_Squad4_Platform_Evidence/
    ├── schema_and_upsert.sql
    ├── import_data.py
    ├── test_data_integrity.py
    ├── threat_filter.py
    ├── test_threat_filter.py
    ├── evidence_seed_v4.csv
    ├── MCDR_GRC_Squad4_Evidence_Vault_v0.4.pdf
    └── MCDR_GRC_Squad4_Evidence_Vault_v0.4.docx
```

---

## Quick Start

### 1. Launch the Interactive Command Center
No build step or server is required. Simply open the standalone dashboard in any modern browser:
```bash
open Assignment3_Compliance_Dashboard/MCDR_GRC_Dashboard_v4.html
```
*(On Windows, double-click `MCDR_GRC_Dashboard_v4.html` directly.)*

* **Live Demo Tip:** Navigate to the **Evidence** tab as `Admin` or `Auditor` and click **Approve evidence** on `EV-03` and `EV-04` to watch Evidence-Verified compliance update live and log to the **Audit trail**.
* **Offline KEV Mode:** In the **Threat intel** tab, click **Load CISA KEV** (requires internet) or upload a local `known_exploited_vulnerabilities.json` file.

### 2. Run Data Integrity & Threat Intelligence Tests (Python)
Requires Python 3.9+. From the `Squad3_Squad4_Platform_Evidence/` directory:

```bash
# Run data integrity verification across Risks, SoA, and Evidence
python test_data_integrity.py

# Run CISA KEV on-premises stack filter unit tests
python test_threat_filter.py
```

---

## Project Architecture & Team Structure

Developed by an 8-member team organized into 4 parallel squads:

* **Squad 1 (Governance & Risk Management):** Organization Profile, 5×5 Risk Methodology, Risk Appetite, 18-Risk Register, and ALE/ROSI financial modeling.
* **Squad 2 (ISO 27001:2022 & Local Compliance):** Full 93-control Annex A Statement of Applicability, on-premises exclusions, and Law 151/2020 (DPO) + FRA 227/2025 crosswalk.
* **Squad 3 (Platform & Executive Dashboards):** Unified database schema (`schema_and_upsert.sql`), data ingestion (`import_data.py`), and the interactive GRC Command Center UI.
* **Squad 4 (Threat Intelligence, Automation & Evidence):** CISA KEV filtering engine (`threat_filter.py`), Evidence Vault artifacts, QA integrity tests, and executive presentation workflow.