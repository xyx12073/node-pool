import json, os, re, base64, hashlib, time, subprocess, sys, socket
import requests, yaml

# ==================== 节点源 ====================
SOURCES = [
    "https://raw.githubusercontent.com/a2470982985/getNode/main/clash.yaml",
    "https://raw.githubusercontent.com/free18/v2ray/main/c.yaml",
    "https://raw.githubusercontent.com/Ruk1ng001/freeSub/main/clash.yaml",
    "https://raw.githubusercontent.com/anaer/Sub/main/clash.yaml",
    "https://cdn.jsdelivr.net/gh/awesome-vpn/awesome-vpn@master/clash.yaml",
    "https://raw.githubusercontent.com/snakem982/proxypool/main/source/clash-meta.yaml",
]

RESIDENTIAL_HINTS = [
    "comcast", "at&t", "verizon", "deutsche telekom", "orange", "vodafone",
    "ntt", "kddi", "softbank", "charter", "cox", "centurylink", "frontier",
    "british telecom", "bt ", "telstra", "rogers", "bell canada",
    "china telecom", "china unicom", "china mobile",
]
DATACENTER_HINTS = [
    "digitalocean", "linode", "vultr", "hetzner", "ovh", "aws", "amazon",
    "google", "microsoft", "azure", "alibaba", "tencent", "cloudflare",
    "choopa", "contabo", "oracle", "leaseweb", "m247", "cogent", "gtt",
]

TARGET_MIN    = 5
TARGET_MAX    = 10
SPEED_TEST_MAX = 200
ASN_ENRICH_MAX = 200
STRICT_LATENCY = 100
STRICT_SPEED   = 500

def parse_proxies(text):
    proxies = []
    try:
        data = yaml.safe_load(text)
        if isinstance(data, dict) and "proxies" in data:
            for p in data["proxies"]:
                if isinstance(p, dict) and "server" in p:
                    proxies.append({
                        "name":   str(p.get("name", "")),
                        "type":   str(p.get("type", "")).lower(),
                        "server": str(p["server"]).strip(),
                        "port":   int(p.get("port", 0)),
                        "raw":    p,
                    })
            if proxies: return proxies
    except Exception: pass
    try:
        decoded = base64.b64decode(text + "===").decode("utf-8", errors="ignore")
        for line in decoded.splitlines():
            line = line.strip()
            if not line or "://" not in line: continue
            scheme = line.split("://", 1)[0].lower()
            if scheme not in {"vmess", "ss", "trojan", "vless", "hysteria2"}: continue
            m = re.search(r"@([\w.\-]+):(\d+)", line)
            if m:
                proxies.append({
                    "name": line[:60], "type": scheme,
                    "server": m.group(1), "port": int(m.group(2)), "raw": line,
                })
    except Exception: pass
    return proxies

def dedupe(proxies):
    seen, out = set(), []
    for p in proxies:
        key = f"{p['type']}|{p['server']}|{p['port']}"
        h = hashlib.md5(key.encode()).hexdigest()
        if h not in seen:
            seen.add(h); out.append(p)
    return out

# ==================== 修复：支持域名解析的 ASN 查询 ====================
def ripestat_asn(server):
    try:
        # 核心修复：如果是域名，先尝试解析为 IP 地址
        ip = socket.gethostbyname(server)
        url = f"https://stat.ripe.net/data/prefix-overview/data.json?resource={ip}"
        r = requests.get(url, timeout=8)
        asns = r.json().get("data", {}).get("asns", [])
        if asns:
            return str(asns[0].get("holder", "")).lower(), asns[0].get("asn")
    except Exception:
        pass
    return "", None

def enrich_origin(proxies):
    for p in proxies:
        holder, asn = ripestat_asn(p["server"])
        p["asn_holder"] = holder
        p["asn"] = asn
        residential_kw = any(h in holder for h in RESIDENTIAL_HINTS)
        datacenter_kw  = any(h in holder for h in DATACENTER_HINTS)
        
        p["residential_asn"] = bool(residential_kw and not datacenter_kw)
        p["datacenter_asn"]  = bool(datacenter_kw)
        time.sleep(0.1)
    return proxies

# ==================== 修复：换回稳定的 LiteSpeedTest ====================
def speed_test(proxies):
    dict_nodes = [p for p in proxies if isinstance(p.get("raw"), dict)]
    if not dict_nodes:
        for p in proxies: p["latency_ms"] = 9999; p["speed_mbps"] = 0
        return proxies

    config = {
        "proxies": [p["raw"] for p in dict_nodes],
        "proxy-groups": [{"name": "test", "type": "select", "proxies": [p["raw"].get("name", p["name"]) for p in dict_nodes]}],
        "rules": ["MATCH,test"],
    }
    with open("test_config.yaml", "w") as f:
        yaml.safe_dump(config, f, allow_unicode=True)

    try:
        subprocess.run(
            ["./lite", "-c", "test_config.yaml", "-test", "http://cachefly.cachefly.net/10mb.test",
             "-timeout", "5", "-concurrency", "16", "-output", "speed.json"],
            timeout=600, check=False,
        )
    except Exception as e:
        print("speed test failed:", e, file=sys.stderr)
        for p in proxies: p["latency_ms"] = 9999; p["speed_mbps"] = 0
        return proxies

    try:
        if not os.path.exists("speed.json") or os.path.getsize("speed.json") == 0:
            raise ValueError("speed.json is empty")
        with open("speed.json", "r", encoding="utf-8") as f:
            results = json.load(f)
        speed_map = {}
        for item in results:
            nm = item.get("name")
            speed_map[nm] = {
                "latency":    item.get("delay", item.get("latency", 9999)),
                "speed_mbps": round(item.get("speed", 0) / 1_000_000, 1),
            }
        for p in proxies:
            nm = p["raw"].get("name", p["name"]) if isinstance(p.get("raw"), dict) else p["name"]
            m = speed_map.get(nm, {})
            p["latency_ms"] = m.get("latency", 9999)
            p["speed_mbps"] = m.get("speed_mbps", 0)
    except Exception as e:
        print("parse speed.json failed:", e, file=sys.stderr)
        for p in proxies: p["latency_ms"] = 9999; p["speed_mbps"] = 0
    return proxies

def score_proxy(p):
    score = 0
    residential = p.get("residential_asn") and not p.get("datacenter_asn")
    if residential: score += 100
    elif p.get("datacenter_asn"): score -= 50
    lat = p.get("latency_ms", 9999); spd = p.get("speed_mbps", 0)
    if lat <= 50: score += 40
    elif lat <= STRICT_LATENCY: score += 25
    elif lat <= 200: score += 8
    if spd >= 1000: score += 40
    elif spd >= STRICT_SPEED: score += 25
    elif spd >= 100: score += 8
    p["score"] = score
    p["strict_pass"] = bool(residential and lat <= STRICT_LATENCY and spd >= STRICT_SPEED)
    p["renderable"] = isinstance(p.get("raw"), dict)
    return p

def select_nodes(test_pool, uri_pool):
    for p in test_pool: score_proxy(p)
    sort_key = lambda x: (-int(x.get("renderable", False)), -x["score"], x.get("latency_ms", 9999), -x.get("speed_mbps", 0))
    strict  = sorted([p for p in test_pool if p["strict_pass"]], key=sort_key)
    relaxed = sorted([p for p in test_pool if not p["strict_pass"]], key=sort_key)
    
    selected = strict[:TARGET_MAX]
    if len(selected) < TARGET_MIN:
        selected.extend(relaxed[:TARGET_MIN - len(selected)])
    if len(selected) < TARGET_MIN:
        existing = {f"{p['server']}:{p['port']}" for p in selected}
        for p in uri_pool:
            key = f"{p['server']}:{p['port']}"
            if key in existing: continue
            p.update({"latency_ms": 9999, "speed_mbps": 0, "strict_pass": False, "score": -100, "renderable": False, "residential_asn": False, "datacenter_asn": False, "asn_holder": ""})
            selected.append(p); existing.add(key)
            if len(selected) >= TARGET_MIN: break
    return selected[:TARGET_MAX]

def rename(selected):
    for i, p in enumerate(selected, 1):
        safe = f"N{i}-{p['type']}-{p['server']}"
        p["name"] = safe
        if isinstance(p.get("raw"), dict): p["raw"]["name"] = safe
    return selected

def upload_kv(selected):
    account = os.environ["CF_ACCOUNT_ID"]; ns = os.environ["CF_KV_NAMESPACE_ID"]; token = os.environ["CF_API_TOKEN"]
    url = f"https://api.cloudflare.com/client/v4/accounts/{account}/storage/kv/namespaces/{ns}/values/nodes"
    r = requests.put(url, headers={"Authorization": f"Bearer {token}", "Content-Type": "text/plain"}, data=json.dumps(selected, ensure_ascii=False), timeout=60)
    print("KV upload:", r.status_code, r.text[:200])

def main():
    all_proxies = []
    for src in SOURCES:
        try:
            r = requests.get(src, timeout=20, headers={"User-Agent": "Mozilla/5.0"})
            r.raise_for_status()
            all_proxies.extend(parse_proxies(r.text))
        except Exception: pass
    all_proxies = dedupe(all_proxies)
    dict_nodes = [p for p in all_proxies if isinstance(p.get("raw"), dict)]
    uri_nodes  = [p for p in all_proxies if isinstance(p.get("raw"), str)]
    test_pool = dict_nodes[:SPEED_TEST_MAX]
    test_pool = enrich_origin(test_pool[:ASN_ENRICH_MAX]) + test_pool[ASN_ENRICH_MAX:]
    test_pool = speed_test(test_pool)
    selected = select_nodes(test_pool, uri_nodes)
    upload_kv(rename(selected))

if __name__ == "__main__":
    main()
