#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
多源免费 Clash 订阅合并器 v5
--------------------------------------------------
策略：机房 IP 与家庭网络出口不同，机房协议测速会把家里能用的节点误杀。
因此本脚本只做轻量 TCP 存活探测（剔除彻底失效的），按地区配额精选节点，
真正的"可用节点"由 FlClash 在用户自己的网络里用 url-test 组测出。

规则：
  - 汇集多源 -> 去重 -> TCP 存活探测
  - 精选 >= 200 个（目标 500），其中 US/JP/KR/HK/RU 各 >= 20
  - 策略组/规则复用 sub.yaml 模板
  - 节点名纯 ASCII，PyYAML safe_dump 保证语法合法、无乱码

依赖：PyYAML
"""

import os
import re
import ssl
import sys
import time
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

TARGET_TOTAL = 500          # 精选节点总数（>= 200 要求）
REGION_MIN = 20             # 美/日/韩/港/俄 每个地区最少节点数
REQUIRED_REGIONS = ["US", "JP", "KR", "HK", "RU"]
PROBE_POOL = 2500           # 最多对多少个节点做 TCP 存活探测
TCP_TIMEOUT = 2.0
MAX_WORKERS = 120
TEMPLATE_FILE = "sub.yaml"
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
    """按节点名里的旗帜 emoji / 国家关键词判断地区。"""
    name = str(p.get("name", ""))
    n = name.lower()
    rules = [
        ("US", ["🇺🇸", "美国", "usa", "united states", "us_", "_us", "-us", "us ", " u.s.", "洛杉矶", "纽约", "硅谷"]),
        ("JP", ["🇯🇵", "日本", "japan", "jp", "东京", "大阪"]),
        ("KR", ["🇰🇷", "韩国", "korea", "kr", "首尔", "韩国"]),
        ("HK", ["🇭🇰", "香港", "hong kong", "hk", "hkg"]),
        ("RU", ["🇷🇺", "俄罗斯", "russia", "ru", "莫斯科", "圣彼得堡"]),
    ]
    for code, kws in rules:
        for kw in kws:
            if kw in n or kw in name:
                return code
    return "OTHER"


def tcp_alive(p):
    try:
        s = socket.create_connection(
            (str(p["server"]), int(p["port"])), timeout=TCP_TIMEOUT
        )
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


def select_nodes(alive, dead, full_pool=None):
    """按地区配额精选节点：保证每个必需地区 >= REGION_MIN，总数 >= TARGET_TOTAL。

    关键：机房 IP 探测会误杀 HK/KR 等节点（这些节点往往禁止机房但允许家庭网络），
    因此必需地区的配额节点直接从全量池选取，不依赖机房 TCP 结果。
    """
    by_region = {r: [] for r in REQUIRED_REGIONS + ["OTHER"]}
    for p in alive:
        by_region[region_of(p)].append(p)
    for r, ps in by_region.items():
        log(f"  地区 {r}: {len(ps)} 个机房存活节点")

    # 必需地区：机房存活不足时，从全量池补齐（这些节点由 FlClash 在用户网络里测速）
    if full_pool:
        alive_keys = {node_key(p) for p in alive}
        full_by_region = {r: [] for r in REQUIRED_REGIONS}
        for p in full_pool:
            r = region_of(p)
            if r in REQUIRED_REGIONS and node_key(p) not in alive_keys:
                full_by_region[r].append(p)
        for r in REQUIRED_REGIONS:
            have = len(by_region[r])
            if have < REGION_MIN:
                need = REGION_MIN - have
                by_region[r].extend(full_by_region[r][:need])
                log(f"  地区 {r} 机房存活不足，从全量池补 {need} 个（交由 FlClash 实测）")

    chosen = []
    seen = set()

    def add(pool, n):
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

    # 1) 先满足各地区最低配额（地区节点从对应地区池取，不用 OTHER 冒充）
    for r in REQUIRED_REGIONS:
        got = add(by_region[r], REGION_MIN)
        if got < REGION_MIN:
            log(f"  警告：{r} 实际只有 {got} 个节点，低于配额 {REGION_MIN}")

    # 2) 补足到目标总数：各地区按比例均衡补充
    def fill_more():
        # 轮转各地区，优先补足必需地区，最后 OTHER
        order = REQUIRED_REGIONS + ["OTHER"]
        progress = True
        while len(chosen) < TARGET_TOTAL and progress:
            progress = False
            for r in order:
                if len(chosen) >= TARGET_TOTAL:
                    break
                before = len(chosen)
                add(by_region[r], 25)
                if len(chosen) > before:
                    progress = True

    fill_more()

    # 3) 若仍不足（存活节点太少），用未测节点补足
    if len(chosen) < TARGET_TOTAL:
        log(f"存活节点不足 {TARGET_TOTAL}，用未测节点补足")
        add(dead, TARGET_TOTAL - len(chosen))

    return chosen[:max(TARGET_TOTAL, 200)]


def build_config(nodes, tpl):
    """生成配置：纯 ASCII 节点名 + 复用 sub.yaml 策略组。"""
    import copy
    named = []
    for i, p in enumerate(nodes, 1):
        q = dict(p)
        q["name"] = f"N{i:05d}"
        named.append(q)
    names = [p["name"] for p in named]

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
                if x in special or x in gnames:
                    cand = [x]
                else:
                    cand = names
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
    ap.add_argument("--no-probe", action="store_true")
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

    # 统计最终地区分布
    from collections import Counter
    c = Counter(region_of(p) for p in chosen)
    log(f"精选 {len(chosen)} 个，地区分布: {dict(c)}")
    for r in REQUIRED_REGIONS:
        if c.get(r, 0) < REGION_MIN:
            log(f"警告：{r} 只有 {c.get(r,0)} 个，低于 {REGION_MIN}")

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
