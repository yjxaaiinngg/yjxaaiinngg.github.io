#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
多源免费 Clash 订阅合并器 v4
--------------------------------------------------
1. 抓取多个免费源 -> PyYAML 解析 -> 按 server:port 去重
2. 延迟+稳定评分：每个节点测 3 次 TCP，按 (成功率, 平均延迟) 排序
3. 优选前 500 个（稳定、快速），多余的丢弃
4. 策略组复用同目录 sub.yaml 的模板（节点选择/自动选择/国外媒体/... + rule-providers + rules）
   只把节点引用替换为优选节点名。

依赖：PyYAML（工作流 pip install pyyaml）
"""

import os
import sys
import ssl
import socket
import time
import argparse
import concurrent.futures
import urllib.request

import yaml

# ----------------------------- 可配置区 -----------------------------
SOURCES = [
    ("anaer",      "https://raw.githubusercontent.com/anaer/Sub/main/clash.yaml"),
    ("radikal",    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/clash.yaml"),
    ("looomix",    "https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml"),
    ("ermaozi",    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/clash.yml"),
    ("zhuhaiuk",   "https://raw.githubusercontent.com/zhuhaiuk/free-nodes/main/clash_config.yaml"),
]

FINAL_COUNT = 500        # 最终保留的优选节点数
CANDIDATE_POOL = 1800    # 参与测速的候选池大小
PROBES = 3               # 每个节点测几次（稳定性）
TCP_TIMEOUT = 2.0        # 单次 TCP 超时秒数
MAX_WORKERS = 100        # 并发线程数
TEMPLATE_FILE = "sub.yaml"   # 策略组模板（与输出文件同目录）

UA = "clash-verge/v2.4.2"
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def log(msg):
    print(msg, flush=True)


def fetch(url, timeout=40):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout, context=CTX) as r:
        return r.read().decode("utf-8", "ignore")


def load_proxies(url):
    data = yaml.safe_load(fetch(url))
    if not isinstance(data, dict):
        return []
    return [p for p in (data.get("proxies") or [])
            if isinstance(p, dict) and p.get("server") and p.get("port")]


def node_key(p):
    return (str(p.get("server", "")).strip(), str(p.get("port", "")).strip(), p.get("type", ""))


def probe_once(p):
    """测一次 TCP 连接，返回延迟毫秒；失败返回 None。"""
    host, port = str(p.get("server")), int(p.get("port"))
    t0 = time.monotonic()
    try:
        s = socket.create_connection((host, port), timeout=TCP_TIMEOUT)
        s.close()
        return (time.monotonic() - t0) * 1000
    except Exception:
        return None


def probe_node(p):
    """测 PROBES 次，返回 (成功率, 平均延迟ms, 节点)。"""
    lat = []
    for _ in range(PROBES):
        r = probe_once(p)
        if r is not None:
            lat.append(r)
    if not lat:
        return (0, 99999, p)
    success = len(lat) / PROBES
    avg = sum(lat) / len(lat)
    return (success, avg, p)


def load_template():
    """从 sub.yaml 读取策略组模板；失败则回退到内置模板。"""
    tpl = {}
    if os.path.exists(TEMPLATE_FILE):
        try:
            data = yaml.safe_load(open(TEMPLATE_FILE, encoding="utf-8"))
            if isinstance(data, dict):
                tpl["proxy-groups"] = data.get("proxy-groups")
                tpl["rule-providers"] = data.get("rule-providers")
                tpl["rules"] = data.get("rules")
                log(f"已加载策略模板 {TEMPLATE_FILE}")
        except Exception as e:
            log(f"读取策略模板失败: {e}")
    return tpl


def build_config(nodes, tpl):
    """生成配置：优选节点 + 复用 sub.yaml 策略（节点引用替换为优选节点名）。"""
    named = []
    for i, p in enumerate(nodes, 1):
        p = dict(p)
        p["name"] = f"N{i:05d}"
        named.append(p)
    names = [p["name"] for p in named]
    nset = set(names)

    cfg = {
        "port": 7890,
        "socks-port": 7891,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "warning",
        "proxies": named,
    }

    groups = tpl.get("proxy-groups")
    if groups:
        # 深拷贝并替换每个组里的节点引用：
        # 凡是存在于旧模板节点名里的 -> 换成优选节点；保留 DIRECT/REJECT 和组间引用
        import copy
        groups = copy.deepcopy(groups)
        group_names = {g.get("name") for g in groups if isinstance(g, dict)}
        special = {"DIRECT", "REJECT"}
        for g in groups:
            if not isinstance(g, dict):
                continue
            pl = g.get("proxies")
            if not isinstance(pl, list):
                continue
            newpl = []
            for x in pl:
                if x in special or x in group_names:
                    newpl.append(x)          # 保留 DIRECT/REJECT/组引用
                elif g.get("type") in ("url-test", "fallback", "select"):
                    newpl.extend(names)      # 原节点列表 -> 全部优选节点
            # 去重并保持顺序
            seen, uniq = set(), []
            for x in newpl:
                if x not in seen:
                    seen.add(x)
                    uniq.append(x)
            g["proxies"] = uniq
        cfg["proxy-groups"] = groups
        if tpl.get("rule-providers"):
            cfg["rule-providers"] = tpl["rule-providers"]
        if tpl.get("rules"):
            cfg["rules"] = tpl["rules"]
    else:
        # 内置回退策略
        cfg["proxy-groups"] = [
            {"name": "节点选择", "type": "select", "proxies": ["自动选择", "DIRECT"] + names},
            {"name": "自动选择", "type": "url-test", "proxies": names,
             "url": "http://www.gstatic.com/generate_204", "interval": 300},
        ]
        cfg["rules"] = ["MATCH,节点选择"]

    return yaml.safe_dump(cfg, allow_unicode=False, sort_keys=False, default_flow_style=False)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="sub-free.yaml")
    ap.add_argument("--no-probe", action="store_true", help="跳过测速（调试用）")
    args = ap.parse_args()

    all_p = []
    for name, url in SOURCES:
        try:
            ps = load_proxies(url)
            log(f"[源:{name}] 节点 {len(ps)} 个")
            all_p.extend(ps)
        except Exception as e:
            log(f"[源:{name}] 失败: {type(e).__name__} {e}")
    if not all_p:
        log("错误：所有源都失败")
        return 2

    seen, uniq = set(), []
    for p in all_p:
        k = node_key(p)
        if k in seen:
            continue
        seen.add(k)
        uniq.append(p)
    log(f"去重后：{len(uniq)}（原始 {len(all_p)}）")

    if args.no_probe:
        best = [p for p, ok in [(p, True) for p in uniq[:FINAL_COUNT]] if ok]
    else:
        pool = uniq[:CANDIDATE_POOL]
        log(f"测速评分：候选 {len(pool)} 个 × {PROBES} 次 ...")
        with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
            results = list(ex.map(probe_node, pool))
        # 排序：成功率降序，平均延迟升序
        results.sort(key=lambda x: (-x[0], x[1]))
        best = [p for success, avg, p in results if success > 0][:FINAL_COUNT]
        okcnt = sum(1 for r in results if r[0] > 0)
        log(f"可用节点：{okcnt} / {len(pool)}，优选保留 {len(best)} 个")
        if len(best) < FINAL_COUNT:
            # 不够 500 时，用未测的补足（仍保持可用优先）
            best += uniq[CANDIDATE_POOL:][: FINAL_COUNT - len(best)]
            log(f"可用不足 500，已用未测节点补足至 {len(best)}")

    tpl = load_template()
    out = build_config(best, tpl)
    chk = yaml.safe_load(out)
    assert isinstance(chk, dict) and len(chk.get("proxies", [])) == len(best), "自检失败"
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(out)
    log(f"已生成 {args.out}：{len(best)} 节点，{len(out)} 字节，策略组 {len(chk.get('proxy-groups', []))} 个，自检通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
