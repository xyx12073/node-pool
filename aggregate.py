import json, os, re, base64, hashlib, time, subprocess, sys, socket
import requests, yaml

SOURCES = [
    "https://raw.githubusercontent.com/a2470982985/getNode/main/clash.yaml",
    "https://raw.githubusercontent.com/free18/v2ray/main/c.yaml",
    "https://raw.githubusercontent.com/Ruk1ng001/freeSub/main/clash.yaml",
    "https://raw.githubusercontent.com/anaer/Sub/main/clash.yaml",
    "https://cdn.jsdelivr.net/gh/awesome-vpn/awesome-vpn@master/clash.yaml",
    "https://raw.githubusercontent.com/snakem982/proxypool/main/source/clash-meta.yaml",
]

# 门槛大放宽：延迟 < 1000ms，速度 > 1Mbps 就算及格
STRICT_LATENCY = 1000
STRICT_SPEED   = 1

TARGET_MIN, TARGET_MAX = 5, 10
SPEED_TEST_MAX, ASN_ENRICH_MAX = 200, 50 # 减少 ASN 查询数量，加快速度

def parse_proxies(text):
    proxies = []
    try:
        data = yaml.safe_load(text)
        if isinstance(data, dict) and "proxies" in data:
            for p in data["proxies"]:
                if isinstance(p, dict) and "server" in p:
                    proxies.append({"name": str(p.get("name", "")), "type": str(p.get("type", "")).lower(), "server": str(p["server"]).strip(), "port": int(p.get("port", 0)), "raw": p})
            if proxies: return proxies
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

def speed_test(proxies):
    dict_nodes = [p for p in proxies if isinstance(p.get("raw"), dict)]
    if not dict_nodes:
        for p in proxies: p["latency_ms"], p["speed_mbps"] = 9999, 0
        return proxies

    config = {"proxies": [p["raw"] for p in dict_nodes], "proxy-groups": [{"name": "test", "type": "select", "proxies": [p["raw"].get("name", p["name"]) for p in dict_nodes]}], "rules": ["MATCH,test"]}
    with open("test_config.yaml", "w") as f: yaml.safe_dump(config, f, allow_unicode=True)

    try:
        subprocess.run(
            ["./lite", "-c", "test_config.yaml", "-test", "http://cachefly.cachefly.net/10mb.test",
             "-timeout", "5", "-concurrency", "32", "-output", "speed.json"],
            timeout=600, check=False,
        )
    except Exception as e:
        print("speed test failed:", e, file=sys.stderr)
        return proxies

    try:
        if not os.path.exists("speed.json") or os.path.getsize("speed.json") == 0: raise ValueError("speed.json is empty")
        with open("speed.json", "r", encoding="utf-8") as f: results = json.load(f)
        speed_map = {}
        for item in results:
            # LiteSpeedTest 的 JSON 格式
            nm = item.get("name")
            speed_map[nm] = {
                "latency": item.get("delay", 9999),
                "speed_mbps": round(item.get("speed", 0) / 1_000_000, 2),
            }
        for p in proxies:
            nm = p["raw"].get("name", p["name"]) if isinstance(p.get("raw"), dict) else p["name"]
            m = speed_map.get(nm, {})
            p["latency_ms"] = m.get("latency", 9999)
            p["speed_mbps"] = m.get("speed_mbps", 0)
    except Exception as e:
        print("parse speed.json failed:", e, file=sys.stderr)
        for p in proxies: p["latency_ms"], p["speed_mbps"] = 9999, 0
    return proxies

def score_proxy(p):
    score = 0
    lat, spd = p.get("latency_ms", 9999), p.get("speed_mbps", 0)
    # 分数完全按真实测速来，不搞虚的
    if lat <= 200: score += 50
    elif lat <= 500: score += 30
    elif lat <= 1000: score += 10
    
    if spd >= 50: score += 50
    elif spd >= 10: score += 30
    elif spd >= 1: score += 10
    
    p["score"] = score
    # 只要有真实延迟和速度（没被 LiteSpeedTest 拒绝）就算合格
    p["strict_pass"] = bool(lat < STRICT_LATENCY and spd > STRICT_SPEED)
    p["renderable"] = isinstance(p.get("raw"), dict)
    return p

def select_nodes(test_pool):
    for p in test_pool: score_proxy(p)
    # 按分数（也就是速度和延迟）从高到低排序
    sort_key = lambda x: (-x["score"], x.get("latency_ms", 9999), -x.get("speed_mbps", 0))
    valid_nodes = sorted([p for p in test_pool if p["strict_pass"]], key=sort_key)
    
    selected = valid_nodes[:TARGET_MAX]
    
    # 如果合格的不足 5 个，强行拿测速结果里的填充
    if len(selected) < TARGET_MIN:
        invalid_nodes = sorted([p for p in test_pool if not p["strict_pass"]], key=sort_key)
        selected.extend(invalid_nodes[:TARGET_MIN - len(selected)])
        
    return selected[:TARGET_MAX]

def rename(selected):
    for i, p in enumerate(selected, 1):
        safe = f"N{i}-{p['type']}-{p['server']}"
        p["name"] = safe
        if isinstance(p.get("raw"), dict): p["raw"]["name"] = safe
    return selected

def upload_kv(selected):
    account, ns, token = os.environ["CF_ACCOUNT_ID"], os.environ["CF_KV_NAMESPACE_ID"], os.environ["CF_API_TOKEN"]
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
    test_pool = [p for p in all_proxies if isinstance(p.get("raw"), dict)][:SPEED_TEST_MAX]
    test_pool = speed_test(test_pool)
    selected = select_nodes(test_pool)
    upload_kv(rename(selected))

if __name__ == "__main__":
    main()
