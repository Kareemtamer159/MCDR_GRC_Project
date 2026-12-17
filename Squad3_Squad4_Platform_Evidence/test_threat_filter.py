from threat_filter import match_asset, match_nvd_cve, filter_kev, map_asset_to_risks

KEV_FIXTURE = [
    {"cveID": "CVE-T-1",  "vendorProject": "Microsoft", "product": "Windows"},
    {"cveID": "CVE-T-2",  "vendorProject": "Microsoft", "product": "Windows Server"},
    {"cveID": "CVE-T-3",  "vendorProject": "Microsoft", "product": "SQL Server"},
    {"cveID": "CVE-T-4",  "vendorProject": "F5",        "product": "BIG-IP"},
    {"cveID": "CVE-T-5",  "vendorProject": "IBM",       "product": "MQ"},
    {"cveID": "CVE-T-6",  "vendorProject": "Red Hat",   "product": "Enterprise Linux"},
    {"cveID": "CVE-T-7",  "vendorProject": "VMware",    "product": "ESXi"},
    {"cveID": "CVE-T-8",  "vendorProject": "Cisco",     "product": "IOS XE"},
    {"cveID": "CVE-T-9",  "vendorProject": "Fortinet",  "product": "FortiOS"},
    {"cveID": "CVE-T-10", "vendorProject": "Oracle",    "product": "WebLogic Server"},
    {"cveID": "CVE-T-11", "vendorProject": "Microsoft", "product": "Microsoft Windows"},
    # Must be dropped (off-stack or cloud/SaaS violating A.5.23 scope)
    {"cveID": "CVE-N-1",  "vendorProject": "Google",     "product": "Chromium V8"},
    {"cveID": "CVE-N-2",  "vendorProject": "Atlassian",  "product": "Confluence"},
    {"cveID": "CVE-N-3",  "vendorProject": "Apple",      "product": "iOS"},
    {"cveID": "CVE-N-4",  "vendorProject": "Microsoft",  "product": "Office"},
    {"cveID": "CVE-N-5",  "vendorProject": "IBM",        "product": "Cognos Analytics"},
    {"cveID": "CVE-N-6",  "vendorProject": "Salesforce", "product": "Oracle Cloud Connector"},
    {"cveID": "CVE-N-7",  "vendorProject": "Oracle",     "product": "Oracle Cloud Infrastructure"},
    {"cveID": "CVE-N-8",  "vendorProject": "Cisco",      "product": "Webex Meetings"},
    {"cveID": "CVE-N-9",  "vendorProject": "Cisco",      "product": "Meraki MX"},
    {"cveID": "CVE-N-10", "vendorProject": "Fortinet",   "product": "FortiCloud"},
]

def test_kev_keeps_onprem_stack_and_drops_cloud_and_others():
    results = list(filter_kev(KEV_FIXTURE))
    kept = {it["cveID"] for it, _, _, _ in results}
    assert kept == {f"CVE-T-{i}" for i in range(1, 12)}
    for _, _, primary_risk, ctrl in results:
        assert primary_risk == "R06"
        assert ctrl == "A.8.8"

def test_windows_product_matches_and_maps_to_r06():
    tag = match_asset("Microsoft", "Windows")
    assert tag == "WIN-SQL"
    assert map_asset_to_risks(tag) == ("R06", ["R06", "R01"], "A.8.8")

def test_cloud_products_under_inscope_vendors_are_dropped():
    assert match_asset("Oracle", "Oracle Cloud Infrastructure") is None
    assert match_asset("Cisco", "Webex") is None
    assert match_asset("Cisco", "Meraki Dashboard") is None
    assert match_asset("Fortinet", "FortiCloud") is None
    assert match_asset("Microsoft", "Azure Windows VM") is None

def test_nvd_uses_cpe_only():
    cve = {"configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:f5:big-ip_local_traffic_manager:17.1:*:*:*:*:*:*:*"}
    ]}]}]}
    assert match_nvd_cve(cve) == "F5"
    cloud_cpe = {"configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:cisco:webex_meetings:43.0:*:*:*:*:*:*:*"}
    ]}]}]}
    assert match_nvd_cve(cloud_cpe) is None
