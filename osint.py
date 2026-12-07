import re, requests, html

def cve_lookup(cve_id):
    cve_id = cve_id.upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
        raise ValueError("صيغة CVE غير صحيحة.")
    response = requests.get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                            params={"cveId": cve_id}, timeout=12)
    response.raise_for_status()
    records = response.json().get("vulnerabilities", [])
    if not records:
        return "لم يتم العثور على " + cve_id
    cve = records[0]["cve"]
    description = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"),
                       "لا يوجد وصف.")
    return f"<b>{cve_id}</b>\n{html.escape(description[:2800])}\nالمصدر: NVD"
