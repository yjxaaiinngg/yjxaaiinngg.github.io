#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
多源免费 Clash 订阅合并器 v3
--------------------------------------------------
用 PyYAML 结构化加载 -> 合并去重 -> TCP 筛选 -> safe_dump 生成标准 YAML。
safe_dump 保证输出 100% 合法 YAML 且中文转义为 \uXXXX（避免乱码/语法错误）。

用法：
    python merge_free_subs.py                 # 正常生成 sub-free.yaml
    python merge_free_subs.py --no-filter     # 跳过 TCP 筛选
    python merge_free_subs.py --out xxx.yaml  # 指定输出

依赖：PyYAML（工作流里 pip install pyyaml）
"""

import os
import sys
import ssl
import socket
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

MIN_NODES = 50
TCP_TIMEOUT = 2.5
MAX_WORKERS = 80
PROBE_LIMIT = 800
# --------------------------------------------------------------------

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
    """加载单个源的 proxies 列表。"""
    txt = fetch(url)
    data = yaml.safe_load(txt)
    if not isinstance(data, dict):
        return []
    ps = data.get("proxies") or []
    out = []
    for p in ps:
        if isinstance(p, dict) and p.get("server") and p.get("port"):
            out.append(p)
    return out


def node_key(p):
    return (str(p.get("server", "")).strip(), str(p.get("port", "")).strip(), p.get("type", ""))


def tcp_ok(p):
    host, port = node_key(p)[:2]
    try:
        s = socket.create_connection((host, int(port)), timeout=TCP_TIMEOUT)
        s.close()
        return True
    except Exception:
        return False


def build_config(proxies):
    """生成标准 Clash 配置：proxies 用纯 ASCII 名字，策略组引用之。"""
    # 统一改成纯 ASCII 安全名字
    named = []
    for i, p in enumerate(proxies, 1):
        p = dict(p)
        p["name"] = f"N{i:05d}"
        named.append(p)
    names = [p["name"] for p in named]

    cfg = {
        "port": 7890,
        "socks-port": 7891,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "warning",
        "proxies": named,
        "proxy-groups": [
            {
                "name": "AUTO",
                "type": "url-test",
                "proxies": names,
                "url": "http://www.gstatic.com/generate_204",
                "interval": 300,
            },
            {
                "name": "FALLBACK",
                "type": "fallback",
                "proxies": names,
                "url": "http://www.gstatic.com/generate_204",
                "interval": 300,
            },
            {
                "name": "SELECT",
                "type": "select",
                "proxies": ["AUTO", "FALLBACK"] + names,
            },
        ],
        "rules": ["MATCH,SELECT"],
    }
    # allow_unicode=False -> 所有非 ASCII 转义为 \uXXXX（FlClash 解析后正常显示）
    return yaml.safe_dump(cfg, allow_unicode=False, sort_keys=False, default_flow_style=False)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-filter", action="store_true")
    ap.add_argument("--out", default="sub-free.yaml")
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

    final = uniq
    if not args.no_filter:
        probe = uniq[:PROBE_LIMIT]
        log(f"TCP 筛选 {len(probe)} 个...")
        with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
            results = list(ex.map(tcp_ok, probe))
        alive = [p for p, ok in zip(probe, results) if ok]
        log(f"TCP 可用：{len(alive)} / {len(probe)}")
        combined = alive + uniq[len(probe):]
        if len(combined) >= MIN_NODES:
            final = combined
        else:
            log("可用不足，回退全量")
            final = uniq

    out = build_config(final)
    # 生成后再自检：能否被 safe_load 解析
    check = yaml.safe_load(out)
    assert isinstance(check, dict) and len(check.get("proxies", [])) == len(final), "生成结果自检失败"

    with open(args.out, "w", encoding="utf-8") as f:
        f.write(out)
    log(f"已生成 {args.out}：{len(final)} 节点，{len(out)} 字节，YAML 自检通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
