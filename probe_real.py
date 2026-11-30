#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
真实协议测速（在 GitHub Actions Ubuntu 上运行）
--------------------------------------------------
用 mihomo 内核实际发起代理请求，筛出协议真正可用的节点。
TCP 通但协议失效的节点会被剔除。

流程：
1. 合并多源 -> 去重 -> 得候选节点（纯 ASCII 名 N00001...）
2. 生成临时 mihomo 配置（带 external-controller），启动内核
3. 对每个节点调用 /proxies/{name}/delay?url=...&timeout=... 真实测速
4. 保留能成功代理访问 google 的节点，按延迟排序
5. 生成最终 sub-free.yaml（复用 sub.yaml 策略组）
"""
import os, sys, ssl, time, json, gzip, urllib.request, urllib.parse, subprocess
import concurrent.futures
import yaml

MIHOMO_API = "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest"

SOURCES = [
    "https://raw.githubusercontent.com/anaer/Sub/main/clash.yaml",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/clash.yaml",
    "https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml",
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/clash.yml",
    "https://raw.githubusercontent.com/zhuhaiuk/free-nodes/main/clash_config.yaml",
]
CANDIDATE_POOL = 600      # 参与真实测速的候选数（真实测速慢，不宜太多）
DELAY_TIMEOUT = 5000      # 单节点测速超时 ms
MIN_WORKING = 1           # 至少保留几个可用节点
CTRL = "127.0.0.1:9097"
TEST_URL = "http://www.gstatic.com/generate_204"

UA = "clash-verge/v2.4.2"
CTX = ssl.create_default_context(); CTX.check_hostname = False; CTX.verify_mode = ssl.CERT_NONE


def log(m): print(m, flush=True)


def fetch(url, timeout=40, headers=None):
    h = {"User-Agent": UA}
    if headers: h.update(headers)
    req = urllib.request.Request(url, headers=h)
    with urllib.request.urlopen(req, timeout=timeout, context=CTX) as r:
        return r.read()


def get_mihomo_url():
    """从 GitHub API 动态获取 linux-amd64 内核下载地址。"""
    data = json.loads(fetch(MIHOMO_API, 30,
                            {"Accept": "application/vnd.github+json"}).decode("utf-8", "ignore"))
    for a in data.get("assets", []):
        if a["name"] == "mihomo-linux-amd64-v1.19.34.gz" or (
            a["name"].startswith("mihomo-linux-amd64-") and a["name"].endswith(".gz")
            and "-go" not in a["name"] and "compatible" not in a["name"] and "v2-" not in a["name"]
            and "v3-" not in a["name"]
        ):
            return a["browser_download_url"]
    raise RuntimeError("未找到 mihomo linux-amd64 内核")


def load_proxies(url):
    data = yaml.safe_load(fetch(url).decode("utf-8", "ignore"))
    if not isinstance(data, dict): return []
    return [p for p in (data.get("proxies") or [])
            if isinstance(p, dict) and p.get("server") and p.get("port")]


def api(path, timeout=10):
    req = urllib.request.Request(f"http://{CTRL}{path}")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read()
        return json.loads(raw) if raw else None


def main():
    # 1. 下载内核
    log("获取 mihomo 内核地址...")
    mihomo_url = get_mihomo_url()
    log(f"下载内核: {mihomo_url}")
    gz = fetch(mihomo_url, 180, {"Accept": "application/octet-stream"})
    with open("mihomo.gz", "wb") as f: f.write(gz)
    with gzip.open("mihomo.gz", "rb") as f: core = f.read()
    with open("mihomo", "wb") as f: f.write(core)
    os.chmod("mihomo", 0o755)
    log(f"内核就绪 {len(core)} 字节")

    # 2. 合并去重
    allp = []
    for u in SOURCES:
        try:
            ps = load_proxies(u); log(f"源 {u.split('/')[3]}: {len(ps)}"); allp.extend(ps)
        except Exception as e:
            log(f"源失败 {u.split('/')[3]}: {e}")
    seen, uniq = set(), []
    for p in allp:
        k = (str(p.get("server")), str(p.get("port")), p.get("type"))
        if k in seen: continue
        seen.add(k); uniq.append(p)
    log(f"去重后 {len(uniq)} 个")
    pool = uniq[:CANDIDATE_POOL]

    # 3. 命名并生成 mihomo 配置
    named = []
    for i, p in enumerate(pool, 1):
        q = dict(p); q["name"] = f"N{i:05d}"; named.append(q)
    names = [p["name"] for p in named]
    probe_cfg = {
        "port": 17890, "socks-port": 17891, "allow-lan": False,
        "mode": "rule", "log-level": "error",
        "external-controller": CTRL,
        "proxies": named,
        "proxy-groups": [
            {"name": "PROBE", "type": "select", "proxies": names},
        ],
        "rules": ["MATCH,PROBE"],
    }
    with open("probe.yaml", "w", encoding="utf-8") as f:
        yaml.safe_dump(probe_cfg, f, allow_unicode=False, sort_keys=False)

    # 4. 启动内核
    log("启动 mihomo...")
    proc = subprocess.Popen(["./mihomo", "-d", ".", "-f", "probe.yaml"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(30):
            try:
                api("/version"); break
            except Exception:
                time.sleep(0.5)
        else:
            log("内核启动失败"); return 2
        log("内核已启动，开始真实测速...")

        # 5. 并发测速
        def probe_one(n):
            try:
                r = api(f"/proxies/{n}/delay?url={urllib.parse.quote(TEST_URL, safe='')}&timeout={DELAY_TIMEOUT}",
                        timeout=DELAY_TIMEOUT/1000+3)
                if isinstance(r, dict) and "delay" in r:
                    return (r["delay"], n)
            except Exception:
                pass
            return None

        working = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=40) as ex:
            for i, res in enumerate(ex.map(probe_one, names), 1):
                if res: working.append(res)
                if i % 100 == 0:
                    log(f"  进度 {i}/{len(names)}，已可用 {len(working)}")
        log(f"真实可用节点：{len(working)} / {len(names)}")
    finally:
        proc.terminate()
        try: proc.wait(timeout=5)
        except Exception: proc.kill()

    if not working:
        log("警告：真实测速无可用节点")
        working = []

    # 6. 按延迟排序，生成最终配置
    working.sort()
    order = [n for d, n in working]
    name2p = {p["name"]: p for p in named}
    best = [name2p[n] for n in order]
    # 若可用数不足，用未测的补足（标记为待定）
    if len(best) < 50:
        log(f"可用仅 {len(best)}，保留全部可用节点（免费节点真实可用率本就很低）")

    # 复用 sub.yaml 策略模板
    tpl = {}
    if os.path.exists("sub.yaml"):
        t = yaml.safe_load(open("sub.yaml", encoding="utf-8"))
        if isinstance(t, dict):
            tpl = {k: t.get(k) for k in ("proxy-groups", "rule-providers", "rules")}

    import copy
    final_names = [p["name"] for p in best]
    groups = copy.deepcopy(tpl.get("proxy-groups")) if tpl.get("proxy-groups") else None
    if groups:
        gnames = {g.get("name") for g in groups if isinstance(g, dict)}
        for g in groups:
            if not isinstance(g, dict): continue
            pl = g.get("proxies")
            if not isinstance(pl, list): continue
            newpl, seen2 = [], set()
            for x in pl:
                if x in ("DIRECT", "REJECT") or x in gnames:
                    cand = [x]
                else:
                    cand = final_names
                for c in cand:
                    if c not in seen2:
                        seen2.add(c); newpl.append(c)
            g["proxies"] = newpl
    cfg = {
        "port": 7890, "socks-port": 7891, "allow-lan": False,
        "mode": "rule", "log-level": "warning",
        "proxies": best,
    }
    if groups: cfg["proxy-groups"] = groups
    if tpl.get("rule-providers"): cfg["rule-providers"] = tpl["rule-providers"]
    if tpl.get("rules"): cfg["rules"] = tpl["rules"]
    if "proxy-groups" not in cfg:
        cfg["proxy-groups"] = [{"name":"SELECT","type":"select","proxies":["DIRECT"]+final_names}]
        cfg["rules"] = ["MATCH,SELECT"]

    out = yaml.safe_dump(cfg, allow_unicode=False, sort_keys=False)
    yaml.safe_load(out)  # 自检
    with open("sub-free.yaml", "w", encoding="utf-8") as f: f.write(out)
    log(f"生成 sub-free.yaml：真实可用 {len(best)} 节点，{len(out)} 字节")


if __name__ == "__main__":
    main()
