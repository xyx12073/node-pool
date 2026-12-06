import json, os, re, base64, hashlib, time, socket, sys
import requests, yaml
from concurrent.futures import ThreadPoolExecutor

SOURCES = [
    "https://raw.githubusercontent.com/a2470982985/getNode/main/clash.yaml",
    "https://raw.githubusercontent.com/free18/v2ray/main/c.yaml",
    "https://raw.githubusercontent.com/Ruk1ng001/freeSub/main/clash.yaml",
    "https://raw.githubusercontent.com/anaer/Sub/main/clash.yaml",
    "https://cdn.jsdelivr.net/gh/awesome-vpn/awesome-vpn@master/clash.yaml",
    "https://raw.githubusercontent.com/snakem982/proxypool/main/source/clash-meta.yaml",
]

TARGET_MIN, TARGET_MAX = 5, 10
SPEED_TEST_MAX = 200  # 测速前 200 个

def parse_proxies(text):
    proxies = []
    try:
        data = yaml.safe_load(text)
        if isinstance(data, dict) and "proxies" in data:
            for p in data["proxies"]:
                if isinstance(p, dict) and "server" in p:
                    proxies.append({
                        "name": str(p.get("name", "")), "type": str(p.get("type", "")).lower(),
                        "server": str(p["server"]).strip(), "port": int(p.get("port", 0)), "raw": p
                    })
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

# ==================== 纯 Python 并发测速引擎 ====================
def test_tcp_latency(proxy):
    server = proxy["server"]
    port = proxy["port"]
    if port <= 0 or port > 65535:
        return 9999
    try:
        start = time.time()
        # 尝试建立 TCP 连接，超时设为 3 秒
        with socket.create_connection((server, port), timeout=3):
            pass
        end = time.time()
        return int((end - start) * 1000)
    except Exception:
        return 9999

def speed_test(proxies):
    print(f"开始使用内置引擎对 {len(proxies)} 个节点进行真实 TCP 延迟测试...")
    # 开 50 个线程并发测速，速度极快
    with ThreadPoolExecutor(max_workers=50) as executor:
        latencies = list(executor.map(test_tcp_latency, proxies))
    
    for p, lat in zip(proxies, latencies):
        p["latency_ms"] = lat
        p["speed_mbps"] = 0  # 纯连测试不计下载速度，但延迟极准

    return proxies

# ==================== 筛选逻辑 ====================
def score_proxy(p):
    lat = p.get("latency_ms", 9999)
    score = 0
    if lat < 100: score += 100
    elif lat < 200: score += 80
    elif lat < 500: score += 50
    elif lat < 1000: score += 20
    
    p["score"] = score
    # 只要延迟在 1000ms 以内，就算能用
    p["strict_pass"] = bool(lat < 1000)
    p["renderable"] = isinstance(p.get("raw"), dict)
    return p

def select_nodes(test_pool):
    for p in test_pool: score_proxy(p)
    
    # 按延迟从低到高排序
    valid_nodes = sorted([p for p in test_pool if p["strict_pass"]], key=lambda x: x.get("latency_ms", 9999))
    selected = valid_nodes[:TARGET_MAX]
    
    # 如果测通的不足 5 个，放宽条件强行凑
    if len(selected) < TARGET_MIN:
        invalid_nodes = sorted([p for p in test_pool if not p["strict_pass"]], key=lambda x: x.get("latency_ms", 9999))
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
    # 只取前 200 个进行 Python 测速
    test_pool = [p for p in all_proxies if isinstance(p.get("raw"), dict)][:SPEED_TEST_MAX]
    
    test_pool = speed_test(test_pool)
    
    selected = select_nodes(test_pool)
    upload_kv(rename(selected))

if __name__ == "__main__":
    main()
