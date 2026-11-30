#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
多源免费 Clash 订阅合并器
--------------------------------------------------
每天抓取多个免费 Clash 订阅源 -> 解析 proxies -> 按 server:port 去重
-> TCP 并发筛选可用节点 -> 生成 sub-free.yaml （标准 Clash 配置）

不依赖 PyYAML，纯标准库，可在本地和 GitHub Actions 直接运行。
生成文件至少保留 MIN_NODES 个节点；不足时回退为"不去重不过滤的全量节点"。

用法：
    python merge_free_subs.py                        # 生成 sub-free.yaml
    python merge_free_subs.py --no-filter            # 跳过 TCP 筛选（快速）
    python merge_free_subs.py --out xxx.yaml         # 指定输出文件
"""

import os
import re
import sys
import ssl
import socket
import argparse
import concurrent.futures
import urllib.request

# ----------------------------- 可配置区 -----------------------------
SOURCES = [
    ("anaer",      "https://raw.githubusercontent.com/anaer/Sub/main/clash.yaml"),
    ("radikal",    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/clash.yaml"),
    ("looomix",    "https://raw.githubusercontent.com/looomix/Node-Configs/refs/heads/main/configs/clash/config.yaml"),
    ("ermaozi",    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/clash.yml"),
    ("zhuhaiuk",   "https://raw.githubusercontent.com/zhuhaiuk/free-nodes/main/clash_config.yaml"),
]

MIN_NODES = 50          # 生成文件至少保留的节点数（低于此数则回退全量）
TCP_TIMEOUT = 2.5       # TCP 连接超时秒数
MAX_WORKERS = 80        # 并发测试线程数
PROBE_LIMIT = 800       # 最多对多少个节点做 TCP 测试（控制运行时间）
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


def parse_proxies(text):
    """从 Clash YAML 中提取 proxies 段的节点块（纯文本）。"""
    lines = text.splitlines()
    start = None
    for i, ln in enumerate(lines):
        if re.match(r"^proxies\s*:\s*$", ln):
            start = i + 1
            break
    if start is None:
        return []
    blocks, cur = [], []
    for ln in lines[start:]:
        # 遇到顶层新段（非缩进、且不是 "- "）即结束
        if ln and not ln[0].isspace() and not ln.startswith("-"):
            break
        if re.match(r"^\s*-\s", ln):
            if cur:
                blocks.append("\n".join(cur))
            cur = [ln]
        elif cur:
            cur.append(ln)
    if cur:
        blocks.append("\n".join(cur))
    return blocks


def node_key(block):
    """用 server:port 作为去重键。"""
    s = re.search(r'(?m)^\s*server:\s*["\']?([^"\'\s]+)', block)
    p = re.search(r'(?m)^\s*port:\s*["\']?(\d+)', block)
    if s and p:
        return (s.group(1).strip(), p.group(1).strip())
    m = re.search(r'["\']([^"\']+)["\']', block)
    return (m.group(1), "") if m else (block[:60], "")


def node_name(block):
    m = re.search(r'(?m)^\s*-\s*name:\s*["\']?(.+?)(["\']?)\s*$', block)
    if not m:
        m = re.search(r'(?m)^\s*name:\s*["\']?(.+?)(["\']?)\s*$', block)
    if m:
        name = m.group(1).strip().strip('"\'')
        name = name.replace('"', "").replace("'", "")
        return name[:60] if name else "node"
    return "node"


def tcp_ok(key):
    host, port = key
    if not port:
        return False
    try:
        s = socket.create_connection((host, int(port)), timeout=TCP_TIMEOUT)
        s.close()
        return True
    except Exception:
        return False


def build_config(nodes):
    """生成标准 Clash 配置：节点 + 自动选择/故障转移/直连策略组 + 基础规则。"""
    names = [node_name(b) for b in nodes]
    out = []
    out.append("# 由 merge_free_subs.py 自动生成，多源合并 + TCP 筛选")
    out.append("# 生成时间见 GitHub Actions 提交记录")
    out.append("port: 7890")
    out.append("socks-port: 7891")
    out.append("allow-lan: false")
    out.append("mode: rule")
    out.append("log-level: warning")
    out.append("")
    out.append("proxies:")
    for b in nodes:
        for ln in b.splitlines():
            out.append(ln.rstrip())
    out.append("")
    out.append("proxy-groups:")
    out.append("  - name: 自动选择")
    out.append("    type: url-test")
    out.append("    proxies:")
    for n in names:
        out.append(f"      - {n}")
    out.append("    url: http://www.gstatic.com/generate_204")
    out.append("    interval: 300")
    out.append("  - name: 故障转移")
    out.append("    type: fallback")
    out.append("    proxies:")
    for n in names:
        out.append(f"      - {n}")
    out.append("    url: http://www.gstatic.com/generate_204")
    out.append("    interval: 300")
    out.append("  - name: 手动选择")
    out.append("    type: select")
    out.append("    proxies:")
    out.append("      - 自动选择")
    out.append("      - 故障转移")
    for n in names:
        out.append(f"      - {n}")
    out.append("  - name: DIRECT")
    out.append("    type: select")
    out.append("    proxies: [DIRECT]")
    out.append("")
    out.append("rules:")
    out.append("  - MATCH,手动选择")
    out.append("")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-filter", action="store_true", help="跳过 TCP 筛选")
    ap.add_argument("--out", default="sub-free.yaml", help="输出文件名")
    args = ap.parse_args()

    all_blocks = []
    for name, url in SOURCES:
        try:
            txt = fetch(url)
            blocks = parse_proxies(txt)
            log(f"[源:{name}] 抓取成功，节点 {len(blocks)} 个")
            all_blocks.extend(blocks)
        except Exception as e:
            log(f"[源:{name}] 抓取失败: {type(e).__name__} {e}")

    if not all_blocks:
        log("错误：所有源都未抓到节点")
        return 2

    # 去重（按 server:port）
    seen, uniq = set(), []
    for b in all_blocks:
        k = node_key(b)
        if k in seen:
            continue
        seen.add(k)
        uniq.append(b)
    log(f"去重后节点：{len(uniq)} 个（原始 {len(all_blocks)}）")

    final = uniq
    if not args.no_filter:
        probe = uniq[:PROBE_LIMIT]
        log(f"开始 TCP 筛选（测试 {len(probe)} 个）...")
        with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
            results = list(ex.map(lambda b: tcp_ok(node_key(b)), probe))
        alive = [b for b, ok in zip(probe, results) if ok]
        log(f"TCP 可用节点：{len(alive)} / {len(probe)}")
        # 保留未测的节点，保证数量；可用节点排前面
        rest = uniq[len(probe):]
        combined = alive + rest
        if len(combined) >= MIN_NODES:
            final = combined
            log(f"采用筛选结果 + 未测节点，共 {len(final)} 个")
        else:
            log(f"可用节点不足 {MIN_NODES}，回退全量去重节点")
            final = uniq
    else:
        log("跳过 TCP 筛选")

    out = build_config(final)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(out)
    log(f"已生成 {args.out}，最终节点数：{len(final)}，大小：{len(out)} 字节")
    return 0


if __name__ == "__main__":
    sys.exit(main())
