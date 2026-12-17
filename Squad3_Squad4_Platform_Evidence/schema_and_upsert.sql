-- ============================================================================
-- MCDR Enterprise GRC Platform — Unified PostgreSQL Schema & RBAC (v3 Master)
-- Single Source of Truth connecting Squad 1 (Risk Register), Squad 2 (ISO SoA),
-- Squad 3 (Backend/RBAC/Audit Trail), and Squad 4 (Evidence Vault & Threat Intel)
-- ============================================================================
-- v4: ratings are GENERATED from L x I; JSON/CSV -> column names are mapped in import_data.py
--     (see FIELD MAP there). Views v_risk_status / v_compliance_* feed the dashboards.
-- ============================================================================

-- 1. Core Risk Register (Matches mcdr_risks_v3.json: R01–R18)
CREATE TABLE IF NOT EXISTS risk_register (
  risk_id               text PRIMARY KEY,
  title                 text NOT NULL,
  category              text NOT NULL,
  asset                 text NOT NULL,
  cause                 text NOT NULL,
  event                 text NOT NULL,
  consequence           text NOT NULL,
  owner                 text NOT NULL,
  owner_email           text NOT NULL,
  controls              text,
  control_status        text NOT NULL DEFAULT 'Assumed (not verified)',
  inh_l                 smallint NOT NULL CHECK (inh_l BETWEEN 1 AND 5),
  inh_i                 smallint NOT NULL CHECK (inh_i BETWEEN 1 AND 5),
  inh_score             smallint GENERATED ALWAYS AS (inh_l * inh_i) STORED,
  inh_rating            text GENERATED ALWAYS AS (CASE WHEN inh_l*inh_i >= 15 THEN 'Critical' WHEN inh_l*inh_i >= 10 THEN 'High' WHEN inh_l*inh_i >= 5 THEN 'Medium' ELSE 'Low' END) STORED,
  res_l                 smallint NOT NULL CHECK (res_l BETWEEN 1 AND 5),
  res_i                 smallint NOT NULL CHECK (res_i BETWEEN 1 AND 5),
  res_score             smallint GENERATED ALWAYS AS (res_l * res_i) STORED,
  res_rating            text GENERATED ALWAYS AS (CASE WHEN res_l*res_i >= 15 THEN 'Critical' WHEN res_l*res_i >= 10 THEN 'High' WHEN res_l*res_i >= 5 THEN 'Medium' ELSE 'Low' END) STORED,
  tgt_l                 smallint NOT NULL CHECK (tgt_l BETWEEN 1 AND 5),
  tgt_i                 smallint NOT NULL CHECK (tgt_i BETWEEN 1 AND 5),
  tgt_score             smallint GENERATED ALWAYS AS (tgt_l * tgt_i) STORED,
  tgt_rating            text GENERATED ALWAYS AS (CASE WHEN tgt_l*tgt_i >= 15 THEN 'Critical' WHEN tgt_l*tgt_i >= 10 THEN 'High' WHEN tgt_l*tgt_i >= 5 THEN 'Medium' ELSE 'Low' END) STORED,
  watchlist_impact5     boolean NOT NULL DEFAULT false,
  treatment_type        text NOT NULL DEFAULT 'Mitigate',
  treatment_plan        text NOT NULL,
  annex_controls        text[] NOT NULL,
  law_refs              text,
  sle_egp_m             numeric(10,2) NOT NULL,
  sle_target_egp_m      numeric(10,2) NOT NULL,
  ale_egp_m             numeric(10,4) NOT NULL,
  ale_target_egp_m      numeric(10,4) NOT NULL,
  aro                   numeric(5,2) NOT NULL,  -- annual rate of occurrence at CURRENT residual likelihood (ALE = SLE x ARO)
  aro_target            numeric(5,2) NOT NULL,  -- ARO at TARGET likelihood
  annual_cost_egp_m     numeric(10,2) NOT NULL,
  net_benefit_egp_m     numeric(10,4) GENERATED ALWAYS AS (ale_egp_m - ale_target_egp_m - annual_cost_egp_m) STORED,
  rosi                  numeric(8,4) NOT NULL,
  due_date              date NOT NULL,
  statutory_deadline    date,
  remediation_target    date NOT NULL,
  next_review_date      date NOT NULL,
  status                text NOT NULL CHECK (status IN ('Open', 'In Progress', 'Closed')) DEFAULT 'Open',
  active_exploit_alert  boolean NOT NULL DEFAULT false,
  updated_at            timestamptz NOT NULL DEFAULT now()
);

-- 2. ISO/IEC 27001:2022 Statement of Applicability (Matches soa_controls_v3.csv: 93 Controls)
CREATE TABLE IF NOT EXISTS soa_controls (
  control_id            text PRIMARY KEY,
  control_title         text NOT NULL,
  applicable            text NOT NULL CHECK (applicable IN ('Yes', 'No')),
  status                text NOT NULL CHECK (status IN ('Implemented', 'Partially', 'Not Implemented', 'Excluded')),
  risk_ids              text,
  legal_refs            text,
  justification         text NOT NULL,
  owner                 text NOT NULL,
  evidence_required     text,                 -- CSV column: evidence
  target_date           date,
  updated_at            timestamptz NOT NULL DEFAULT now(),
  CHECK ((applicable = 'No') = (status = 'Excluded'))
);

-- 3. Evidence Vault (Matches Evidence Vault v0.3: EV-01 to EV-13)
CREATE TABLE IF NOT EXISTS evidence_vault (
  evidence_id           text PRIMARY KEY,
  title                 text NOT NULL,
  control_ids           text[] NOT NULL,
  risk_ids              text[] NOT NULL,
  owner                 text NOT NULL,
  accepted              boolean NOT NULL DEFAULT false,
  file_path             text,
  review_notes          text,
  uploaded_at           timestamptz NOT NULL DEFAULT now()
);

-- 4. Live Threat Intelligence Feed (CISA KEV & NIST NVD On-Premises Filtered)
CREATE TABLE IF NOT EXISTS threat_intel_feed (
  cve_id                text PRIMARY KEY,
  vendor_project        text NOT NULL,
  product               text NOT NULL,
  cvss_score            numeric(3,1),
  is_cisa_kev           boolean NOT NULL DEFAULT false,
  date_added            date,
  due_date              date,
  matched_asset_tag     text NOT NULL,
  linked_risk_id        text NOT NULL REFERENCES risk_register(risk_id),
  linked_control_id     text NOT NULL DEFAULT 'A.8.8' REFERENCES soa_controls(control_id),
  last_modified         timestamptz,
  updated_at            timestamptz NOT NULL DEFAULT now()
);

-- 5. Automated Alert Logs (Idempotent for CVEs; monthly-period idempotent for Overdue Reviews)
CREATE TABLE IF NOT EXISTS alert_logs (
  alert_id              bigserial PRIMARY KEY,
  trigger_type          text NOT NULL CHECK (trigger_type IN ('CRITICAL_CVE', 'OVERDUE_REVIEW')),
  reference_id          text NOT NULL,
  alert_period          text NOT NULL DEFAULT 'ONCE', -- 'ONCE' for CRITICAL_CVE, 'YYYY-MM' for OVERDUE_REVIEW
  channel               text NOT NULL CHECK (channel IN ('Telegram', 'Email', 'SEED')),
  recipient             text NOT NULL,
  sent_timestamp        timestamptz NOT NULL DEFAULT now(),
  UNIQUE (trigger_type, reference_id, alert_period, channel, recipient)
);

-- 6. Immutable Audit Trail (Squad 3 RBAC Accountability)
CREATE TABLE IF NOT EXISTS audit_trail (
  audit_id              bigserial PRIMARY KEY,
  actor_role            text NOT NULL,
  actor_username        text NOT NULL,
  table_name            text NOT NULL,
  record_id             text NOT NULL,
  action                text NOT NULL CHECK (action IN ('INSERT', 'UPDATE', 'DELETE')),
  old_value             jsonb,
  new_value             jsonb,
  occurred_at           timestamptz NOT NULL DEFAULT now()
);

-- 7. Defense-in-Depth RBAC Roles (Least Privilege)
-- Admin: full CRUD; Board / Auditor: strictly SELECT-only (QA Test #11)
-- threat_ingestor_svc: SELECT/INSERT/UPDATE on threat_intel_feed & alert_logs,
--                      SELECT on required risk_register columns, and column-level UPDATE ONLY on active_exploit_alert.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'threat_ingestor_svc') THEN
    CREATE ROLE threat_ingestor_svc LOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'grc_board_readonly') THEN
    CREATE ROLE grc_board_readonly NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'grc_auditor_readonly') THEN
    CREATE ROLE grc_auditor_readonly NOLOGIN;
  END IF;
END $$;

GRANT SELECT ON ALL TABLES IN SCHEMA public TO grc_board_readonly, grc_auditor_readonly;
GRANT SELECT, INSERT, UPDATE ON threat_intel_feed, alert_logs TO threat_ingestor_svc;
GRANT USAGE ON SEQUENCE alert_logs_alert_id_seq TO threat_ingestor_svc;
GRANT SELECT (risk_id, category, res_rating, status, due_date, next_review_date, owner, owner_email)
  ON risk_register TO threat_ingestor_svc;
GRANT UPDATE (active_exploit_alert) ON risk_register TO threat_ingestor_svc;

-- 8. Parameterized Safe Upsert Template (SQLAlchemy bound parameters — blocks SQLi & refreshes KEV flag + linked_risk_id)
/*
INSERT INTO threat_intel_feed (
  cve_id, vendor_project, product, cvss_score, is_cisa_kev,
  date_added, due_date, matched_asset_tag, linked_risk_id, linked_control_id, last_modified
)
VALUES (
  :cve_id, :vendor, :product, :cvss, :is_kev,
  :date_added, :due_date, :asset_tag, :linked_risk_id, 'A.8.8', :last_modified
)
ON CONFLICT (cve_id) DO UPDATE SET
  cvss_score        = COALESCE(EXCLUDED.cvss_score, threat_intel_feed.cvss_score),
  is_cisa_kev       = threat_intel_feed.is_cisa_kev OR EXCLUDED.is_cisa_kev,
  date_added        = COALESCE(EXCLUDED.date_added, threat_intel_feed.date_added),
  due_date          = COALESCE(EXCLUDED.due_date, threat_intel_feed.due_date),
  matched_asset_tag = COALESCE(EXCLUDED.matched_asset_tag, threat_intel_feed.matched_asset_tag),
  linked_risk_id    = EXCLUDED.linked_risk_id,
  last_modified     = EXCLUDED.last_modified,
  updated_at        = now();
*/

-- 9. NVD API v2.0 Bounded Pull Rule (max 120-day window; initial 30-day backfill logged with channel='SEED')
-- GET https://services.nvd.nist.gov/rest/json/cves/2.0
--     ?cvssV3Severity=CRITICAL&lastModStartDate=<last_success_utc>&lastModEndDate=<now_utc>


-- 10. Dashboard views (single source of truth for Assignment 3 / Mark's frontend)
CREATE OR REPLACE VIEW v_risk_status AS
SELECT r.*,
       (r.status <> 'Closed' AND r.due_date < CURRENT_DATE)                       AS overdue,
       CASE WHEN r.status <> 'Closed' AND r.due_date < CURRENT_DATE
            THEN (CURRENT_DATE - r.due_date) END                                  AS days_overdue
FROM risk_register r;

CREATE OR REPLACE VIEW v_compliance_by_theme AS
SELECT 'A.' || split_part(c.control_id, '.', 2) AS theme,
       count(*)                                                      AS total,
       count(*) FILTER (WHERE c.applicable = 'Yes')                  AS applicable,
       count(*) FILTER (WHERE c.status = 'Implemented')              AS implemented,
       count(*) FILTER (WHERE c.status = 'Partially')                AS partially,
       count(*) FILTER (WHERE c.status = 'Not Implemented')          AS not_implemented,
       count(*) FILTER (WHERE c.status = 'Excluded')                 AS excluded,
       round(100.0 * (count(*) FILTER (WHERE c.status = 'Implemented')
             + 0.5 * count(*) FILTER (WHERE c.status = 'Partially'))
             / NULLIF(count(*) FILTER (WHERE c.applicable = 'Yes'), 0), 1) AS weighted_pct
FROM soa_controls c
GROUP BY 1;

-- Evidence-verified = Implemented AND at least one ACCEPTED evidence item referencing the control
CREATE OR REPLACE VIEW v_compliance_summary AS
WITH verified AS (
  SELECT c.control_id
  FROM soa_controls c
  WHERE c.status = 'Implemented'
    AND EXISTS (SELECT 1 FROM evidence_vault e WHERE e.accepted AND c.control_id = ANY (e.control_ids))
)
SELECT count(*) FILTER (WHERE c.applicable = 'Yes')                             AS applicable,
       count(*) FILTER (WHERE c.applicable = 'No')                              AS excluded,
       count(*) FILTER (WHERE c.status = 'Implemented')                         AS implemented,
       count(*) FILTER (WHERE c.status = 'Partially')                           AS partially,
       count(*) FILTER (WHERE c.status = 'Not Implemented')                     AS not_implemented,
       round(100.0 * (count(*) FILTER (WHERE c.status = 'Implemented')
             + 0.5 * count(*) FILTER (WHERE c.status = 'Partially'))
             / NULLIF(count(*) FILTER (WHERE c.applicable = 'Yes'), 0), 1)      AS weighted_pct,
       (SELECT count(*) FROM verified)                                          AS evidence_verified,
       round(100.0 * (SELECT count(*) FROM verified)
             / NULLIF(count(*) FILTER (WHERE c.applicable = 'Yes'), 0), 1)      AS evidence_verified_pct,
       count(*) FILTER (WHERE c.status IN ('Partially','Not Implemented'))      AS open_gaps
FROM soa_controls c;

GRANT SELECT ON ALL TABLES IN SCHEMA public TO grc_board_readonly, grc_auditor_readonly;
