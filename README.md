# MCDR GRC Command Center

An interactive Governance, Risk and Compliance (GRC) dashboard for Misr for Central Clearing, Depository and Registry (MCDR), with a 100% on-premises scope.

**Live demo:** https://YOUR-PROJECT.vercel.app

> **Disclaimer:** This is an academic project based on public information and stated assumptions. It is not affiliated with or endorsed by MCDR, and no technical testing of MCDR systems was performed. Risk scores, control statuses and financial figures are assumptions, not audit findings.

## Features

- **Overview:** compliance KPIs, a map of all 93 ISO/IEC 27001:2022 Annex A controls, and priority gaps
- **Risks:** 18 risks on a 5×5 heat map (inherent, residual, target), search and CSV export
- **Financials:** Annual Loss Expectancy (ALE) and Return on Security Investment (ROSI)
- **Controls:** Statement of Applicability with filters and a status simulation
- **Evidence:** evidence vault with a demo approval step
- **Threat intel:** CISA Known Exploited Vulnerabilities filtered to the on-premises technology stack
- **Audit trail:** actions taken during the current session
- Light/dark mode and print to PDF

## Key figures (as of 16 December 2026)

| Metric | Value |
|---|---|
| Applicable / excluded controls | 89 / 4 |
| Implemented / partial / not implemented | 13 / 66 / 10 |
| Weighted compliance | 51.7% |
| Evidence-verified compliance | 14.6% |
| Residual risks (critical / high / medium) | 2 / 9 / 7 |
| Portfolio ROSI | 143.6% |

Excluded controls: A.5.23 (cloud services), A.6.7 (remote working), A.7.9 (off-premises assets), A.8.30 (outsourced development).

## Frameworks and laws

ISO/IEC 27001:2022, Egyptian Personal Data Protection Law 151/2020, Cybercrime Law 175/2018 and FRA cybersecurity decisions.

## Tech

A single static `index.html` file (HTML, CSS and vanilla JavaScript) with the data embedded. No build step and no backend.

## Run locally

Open `index.html` in a browser. An internet connection is needed for web fonts and live threat data.

## Demo limitations

- The role selector (Admin / Auditor / Board) is a demonstration, not real access control.
- Changes and the audit trail are cleared when the page reloads.
- Overdue alerts are a preview only; nothing is sent.
- The status simulation changes compliance percentages, not risk scores.

## Team

| Squad | Members | Area |
|---|---|---|
| 1 | Kareem Tamer (Team Lead), Jimmy | Governance, organization profile and risk |
| 2 | Philo, John | ISO 27001 SoA and local compliance |
| 3 | Salah, Mark | Platform and dashboards |
| 4 | Samer, Jonathan | Threat intelligence, evidence and QA |
