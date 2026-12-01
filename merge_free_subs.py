#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
多源免费 Clash 订阅合并器 v6
--------------------------------------------------
v6 变更：
  - 精选池扩大到 800（提升用户侧真实可用节点数到 20+）
  - 配额：美国/日本 >= 40，韩国/香港/俄罗斯 >= 20
  - 节点名按地区前缀 + 地区内独立编号：美国N0001 / 日本N0001 ...
  - 必需地区配额从全量池保底（机房 TCP 会误杀 HK/KR 等节点）
  - 策略组/规则复用 sub.yaml；PyYAML safe_dump 保证语法合法

依赖：PyYAML
"""

import os
import re
import ssl
import sys
import socket
import argparse
import concurrent.futures
import urllib.request

import yaml

# ----------------------------- 可配置区 -----------------------------
SOURCES = [
    "https://raw.githubusercontent.com/anaer/Sub/main/clash.yaml",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/clash.yaml",
    "https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml",
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/clash.yml",
    "https://raw.githubusercontent.com/zhuhaiuk/free-nodes/main/clash_config.yaml",
    "https://raw.githubusercontent.com/free18/v2ray/main/c.yaml",
    "https://kzeng.github.io/docs/clash.yaml",
    "https://raw.githubusercontent.com/VPN-Subcription-Links/ClashX-V2Ray-TopFreeProxy/main/combine/clash.config.yaml",
]

TARGET_TOTAL = 800          # 精选节点总数（扩大池 -> 更多真实可用）
REGION_MIN = {
    "US": 40, "JP": 40, "KR": 20, "HK": 20, "RU": 20,
}
REQUIRED_REGIONS = list(REGION_MIN.keys())
PROBE_POOL = 4000           # TCP 存活探测上限
TCP_TIMEOUT = 2.0
MAX_WORKERS = 150
TEMPLATE_FILE = "sub.yaml"

REGION_CN = {
    "US": "美国", "JP": "日本", "KR": "韩国", "HK": "香港", "RU": "俄罗斯",
    "SG": "新加坡", "TW": "台湾", "GB": "英国", "DE": "德国", "FR": "法国",
    "CA": "加拿大", "AU": "澳大利亚", "OTHER": "其他",
}
# --------------------------------------------------------------------

UA = "clash-verge/v2.4.2"
CTX = ssl.create_default_context(); CTX.check_hostname = False; CTX.verify_mode = ssl.CERT_NONE


def log(m):
    print(m, flush=True)


def fetch(url, timeout=45):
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
    return (str(p.get("server", "")).strip(), str(p.get("port", "")).strip(), str(p.get("type", "")))


def region_of(p):
    """按节点名旗帜/关键词判断地区（返回代码）。"""
    name = str(p.get("name", ""))
    n = name.lower()
    rules = [
        ("HK", ["🇭🇰", "香港", "hong kong", "hongkong", "hkg", "hk-", "hk_", "-hk"]),
        ("TW", ["🇹🇼", "台湾", "taiwan", "tw-", "tw_"]),
        ("JP", ["🇯🇵", "日本", "japan", "东京", "大阪", "jp-", "jp_", "-jp"]),
        ("KR", ["🇰🇷", "韩国", "korea", "首尔", "kr-", "kr_", "-kr"]),
        ("US", ["🇺🇸", "美国", "usa", "united states", "洛杉矶", "纽约", "硅谷", "us_", "_us", "-us"]),
        ("RU", ["🇷🇺", "俄罗斯", "russia", "莫斯科", "圣彼得堡", "ru-", "ru_"]),
        ("SG", ["🇸🇬", "新加坡", "singapore", "sg-", "sg_"]),
        ("GB", ["🇬🇧", "英国", "uk", "london", "伦敦"]),
        ("DE", ["🇩🇪", "德国", "germany", "法兰克福", "de-", "de_"]),
        ("FR", ["🇫🇷", "法国", "france", "fr-", "fr_"]),
        ("CA", ["🇨🇦", "加拿大", "canada", "ca-", "ca_"]),
        ("AU", ["🇦🇺", "澳大利亚", "australia", "悉尼", "au-", "au_"]),
    ]
    for code, kws in rules:
        for kw in kws:
            if kw in n:
                return code
    return "OTHER"


def tcp_alive(p):
    try:
        s = socket.create_connection((str(p["server"]), int(p["port"])), timeout=TCP_TIMEOUT)
        s.close()
        return True
    except Exception:
        return False


def load_template():
    tpl = {}
    if os.path.exists(TEMPLATE_FILE):
        try:
            data = yaml.safe_load(open(TEMPLATE_FILE, encoding="utf-8"))
            if isinstance(data, dict):
                tpl = {k: data.get(k) for k in ("proxy-groups", "rule-providers", "rules")}
                log(f"已加载策略模板 {TEMPLATE_FILE}")
        except Exception as e:
            log(f"读取策略模板失败: {e}")
    return tpl


def select_nodes(alive, dead, full_pool):
    """按地区配额精选：必需地区从全量池保底，其余用机房存活节点填充。"""
    by_region = {}
    for p in alive:
        by_region.setdefault(region_of(p), []).append(p)

    # 全量池按地区分组
    full_by_region = {}
    for p in full_pool:
        full_by_region.setdefault(region_of(p), []).append(p)

    alive_keys = {node_key(p) for p in alive}
    chosen, seen = [], set()

    def add_from(pool, n):
        cnt = 0
        for p in pool:
            k = node_key(p)
            if k in seen:
                continue
            seen.add(k)
            chosen.append(p)
            cnt += 1
            if cnt >= n:
                break
        return cnt

    # 1) 必需地区配额：机房存活优先，不足则从全量池补（避免机房误杀）
    for r, need in REGION_MIN.items():
        got = add_from(by_region.get(r, []), need)
        if got < need:
            extra = [p for p in full_by_region.get(r, []) if node_key(p) not in alive_keys]
            got2 = add_from(extra, need - got)
            log(f"  {r} 机房存活 {got} + 全量池补 {got2} = {got+got2}")
        else:
            log(f"  {r} 机房存活配额 {got}")

    # 2) 补足到目标总数：先按各必需地区继续补，再补其他地区
    def fill(limit):
        order = list(REGION_MIN.keys()) + [r for r in full_by_region if r not in REGION_MIN] + ["OTHER"]
        progress = True
        while len(chosen) < limit and progress:
            progress = False
            for r in order:
                if len(chosen) >= limit:
                    break
                before = len(chosen)
                add_from(by_region.get(r, []), 30)
                if len(chosen) == before:
                    add_from(full_by_region.get(r, []), 30)
                if len(chosen) > before:
                    progress = True

    fill(TARGET_TOTAL)
    if len(chosen) < TARGET_TOTAL:
        log(f"警告：全量池不足 {TARGET_TOTAL}，最终 {len(chosen)} 个")
    # 最终严格按 node_key 去重一次，保证节点数 == 名字数 == 引用数
    final, seen2 = [], set()
    for p in chosen[:max(TARGET_TOTAL, 200)]:
        k = node_key(p)
        if k in seen2:
            continue
        seen2.add(k)
        final.append(p)
    log(f"最终严格去重后 {len(final)} 个")
    return final


def build_config(nodes, tpl):
    """生成配置：地区前缀命名 + 地区内独立编号 + 复用 sub.yaml 策略。"""
    import copy
    named = []
    counters = {}
    for p in nodes:
        q = dict(p)
        r = region_of(q)
        counters[r] = counters.get(r, 0) + 1
        q["name"] = f"{REGION_CN.get(r, '其他')}N{counters[r]:04d}"
        named.append(q)
    names = [p["name"] for p in named]
    assert len(names) == len(set(names)), "节点名出现重复，无法生成有效配置"

    cfg = {
        "port": 7890, "socks-port": 7891, "allow-lan": False,
        "mode": "rule", "log-level": "warning",
        "proxies": named,
    }

    groups = copy.deepcopy(tpl.get("proxy-groups")) if tpl.get("proxy-groups") else None
    if groups:
        gnames = {g.get("name") for g in groups if isinstance(g, dict)}
        special = {"DIRECT", "REJECT"}
        for g in groups:
            if not isinstance(g, dict):
                continue
            pl = g.get("proxies")
            if not isinstance(pl, list):
                continue
            newpl, seen = [], set()
            for x in pl:
                cand = [x] if (x in special or x in gnames) else names
                for c in cand:
                    if c not in seen:
                        seen.add(c)
                        newpl.append(c)
            g["proxies"] = newpl
        cfg["proxy-groups"] = groups
        if tpl.get("rule-providers"):
            cfg["rule-providers"] = tpl["rule-providers"]
        if tpl.get("rules"):
            cfg["rules"] = tpl["rules"]
    else:
        cfg["proxy-groups"] = [
            {"name": "SELECT", "type": "select", "proxies": ["AUTO", "DIRECT"] + names},
            {"name": "AUTO", "type": "url-test", "proxies": names,
             "url": "http://www.gstatic.com/generate_204", "interval": 300},
        ]
        cfg["rules"] = ["MATCH,SELECT"]
    return yaml.safe_dump(cfg, allow_unicode=False, sort_keys=False, default_flow_style=False)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="sub-free.yaml")
    args = ap.parse_args()

    allp = []
    for u in SOURCES:
        try:
            ps = load_proxies(u)
            log(f"[源 {u.split('/')[3]}] {len(ps)} 个")
            allp.extend(ps)
        except Exception as e:
            log(f"[源 {u.split('/')[3]}] 失败: {type(e).__name__} {e}")
    if not allp:
        log("错误：所有源失败")
        return 2

    seen, uniq = set(), []
    for p in allp:
        k = node_key(p)
        if k in seen:
            continue
        seen.add(k)
        uniq.append(p)
    log(f"去重后 {len(uniq)} 个")

    probe = uniq[:PROBE_POOL]
    log(f"TCP 存活探测 {len(probe)} 个 ...")
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        flags = list(ex.map(tcp_alive, probe))
    alive = [p for p, ok in zip(probe, flags) if ok]
    dead = [p for p, ok in zip(probe, flags) if not ok] + uniq[PROBE_POOL:]
    log(f"TCP 存活 {len(alive)} / {len(probe)}")

    chosen = select_nodes(alive, dead, full_pool=uniq)

    from collections import Counter
    c = Counter(region_of(p) for p in chosen)
    log(f"精选 {len(chosen)} 个，地区分布: {dict(c)}")
    for r, need in REGION_MIN.items():
        flag = "OK" if c.get(r, 0) >= need else "不足"
        log(f"  {flag} {r}: {c.get(r,0)} / {need}")

    tpl = load_template()
    out = build_config(chosen, tpl)
    chk = yaml.safe_load(out)
    assert isinstance(chk, dict) and len(chk.get("proxies", [])) == len(chosen), "自检失败"
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(out)
    log(f"生成 {args.out}: {len(chosen)} 节点, {len(out)} 字节, 自检通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
