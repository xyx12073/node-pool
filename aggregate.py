def speed_test(proxies):
    dict_nodes = [p for p in proxies if isinstance(p.get("raw"), dict)]
    if not dict_nodes:
        for p in proxies:
            p["latency_ms"] = 9999
            p["speed_mbps"] = 0
        return proxies

    config = {
        "proxies": [p["raw"] for p in dict_nodes],
        "proxy-groups": [{
            "name": "test", "type": "select",
            "proxies": [p["raw"].get("name", p["name"]) for p in dict_nodes],
        }],
        "rules": ["MATCH,test"],
    }
    with open("test_config.yaml", "w") as f:
        yaml.safe_dump(config, f, allow_unicode=True)

    try:
        subprocess.run(
            ["./lite", "-c", "test_config.yaml",
             "-test", "http://cachefly.cachefly.net/10mb.test",
             "-timeout", "5", "-concurrency", "32", "-output", "speed.json"],
            timeout=600, check=False,
        )
    except Exception as e:
        print("speed test failed:", e, file=sys.stderr)
        for p in proxies:
            p["latency_ms"] = 9999
            p["speed_mbps"] = 0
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
        for p in proxies:
            p["latency_ms"] = 9999
            p["speed_mbps"] = 0
    return proxies
