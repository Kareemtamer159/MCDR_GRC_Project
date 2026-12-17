"""MCDR 100% On-Premises asset filter for CISA KEV and NIST NVD items (v3 Master).

Enhancements over v2:
- Matches strictly against vendor & product (KEV) or CPE criteria (NVD), never free-text description.
- Explicitly blocks cloud/SaaS/consumer products even under in-scope vendors (e.g., Oracle Cloud,
  Cisco Webex/Meraki, FortiCloud, Microsoft Azure/365) to uphold ISO 27001 A.5.23 exclusion.
- Provides map_asset_to_risks() tying matched on-prem vulnerabilities directly to Master Risk IDs
  (R06 primary: unpatched on-prem systems; R01 secondary: ransomware core exposure) and Control A.8.8.
"""
import re
from typing import Iterable, Optional, Tuple, List

def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (s or "").lower()).strip()

# Negative guard: drop cloud / SaaS / consumer products even if vendor is Oracle, Cisco, Fortinet, Microsoft
CLOUD_EXCLUSION_RE = re.compile(
    r"\b(cloud|saas|oci|azure|office 365|microsoft 365|sharepoint online|exchange online|"
    r"webex|meraki|umbrella|forticloud|fortisase|fusion cloud|netsuite|salesforce)\b"
)

# (vendor_regex, product_regex or None, asset_tag)
MCDR_STACK = [
    (r"^microsoft$",         r"\bwindows\b|sql server|hyper v|active directory", "WIN-SQL"),
    (r"^oracle$",            None,                                                  "ORACLE"),
    (r"^cisco$",             None,                                                  "CISCO"),
    (r"^(vmware|broadcom)$", r"esxi|vcenter|vsphere|vmware",                        "VMWARE"),
    (r"^fortinet$",          None,                                                  "FORTINET"),
    (r"^f5$",                r"big ip|bigip|tmos",                                  "F5"),
    (r"^ibm$",               r"^(websphere )?mq$|^ibm mq$|\bmq\b",                "IBM-MQ"),
    (r"^red hat$",           r"enterprise linux|rhel|^linux$",                      "RHEL"),
    (r"^linux$",             r"^kernel$",                                           "RHEL"),
]
_COMPILED = [(re.compile(v), re.compile(p) if p else None, tag) for v, p, tag in MCDR_STACK]

ASSET_TO_RISKS = {
    "WIN-SQL":  ("R06", ["R06", "R01"]),
    "ORACLE":   ("R06", ["R06", "R01"]),
    "VMWARE":   ("R06", ["R06", "R01"]),
    "RHEL":     ("R06", ["R06", "R01"]),
    "IBM-MQ":   ("R06", ["R06", "R01"]),
    "CISCO":    ("R06", ["R06", "R12"]),
    "FORTINET": ("R06", ["R06", "R12"]),
    "F5":       ("R06", ["R06", "R12"]),
}

def match_asset(vendor: str, product: str) -> Optional[str]:
    v, p = _norm(vendor), _norm(product)
    if CLOUD_EXCLUSION_RE.search(f"{v} {p}"):
        return None
    for vre, pre, tag in _COMPILED:
        if vre.search(v) and (pre is None or pre.search(p)):
            return tag
    return None

def map_asset_to_risks(asset_tag: str) -> Tuple[str, List[str], str]:
    """Return (primary_risk_id, all_related_risk_ids, iso_control_id)."""
    primary, related = ASSET_TO_RISKS.get(asset_tag, ("R06", ["R06"]))
    return primary, related, "A.8.8"

def cpe_vendor_product(cpe: str) -> Tuple[str, str]:
    """cpe:2.3:a:vendor:product:... -> (vendor, product) with underscores as spaces."""
    parts = cpe.split(":")
    if len(parts) > 4 and parts[0] == "cpe":
        return parts[3].replace("_", " "), parts[4].replace("_", " ")
    return "", ""

def match_nvd_cve(cve: dict) -> Optional[str]:
    """NVD v2.0 items use CPE entries in configurations (never free-text description)."""
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable", True):
                    continue
                tag = match_asset(*cpe_vendor_product(m.get("criteria", "")))
                if tag:
                    return tag
    return None

def filter_kev(items: Iterable[dict]):
    for it in items:
        tag = match_asset(it.get("vendorProject", ""), it.get("product", ""))
        if tag:
            primary_risk, _, control_id = map_asset_to_risks(tag)
            yield it, tag, primary_risk, control_id
