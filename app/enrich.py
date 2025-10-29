import os, requests
VT_KEY = os.getenv("VT_API_KEY")
ABUSE_KEY = os.getenv("ABUSEIPDB_KEY")

def vt_ip(ip):
    if not VT_KEY:
        return {"ok": False, "msg": "VT key not set"}
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    try:
        r = requests.get(url, headers={"x-apikey": VT_KEY}, timeout=10)
    except Exception as e:
        return {"ok": False, "error": str(e)}
    if r.status_code != 200:
        return {"ok": False, "status": r.status_code}
    data = r.json()
    stats = data.get("data",{}).get("attributes",{}).get("last_analysis_stats", {})
    total = sum(stats.values()) or 1
    score = (stats.get("malicious",0)+stats.get("suspicious",0)) / total
    return {"ok": True, "score": score, "stats": stats}

def abuse_ip(ip):
    if not ABUSE_KEY:
        return {"ok": False, "msg": "AbuseIPDB key not set"}
    url = "https://api.abuseipdb.com/api/v2/check"
    try:
        r = requests.get(url, params={"ipAddress": ip, "maxAgeInDays": 90}, headers={"Key": ABUSE_KEY, "Accept": "application/json"}, timeout=10)
    except Exception as e:
        return {"ok": False, "error": str(e)}
    if r.status_code != 200:
        return {"ok": False, "status": r.status_code}
    data = r.json().get("data", {})
    return {"ok": True, "abuseConfidenceScore": data.get("abuseConfidenceScore",0), "raw": data}
