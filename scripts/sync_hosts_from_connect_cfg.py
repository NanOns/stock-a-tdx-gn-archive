#!/usr/bin/env python3
"""从本机通达信 connect.cfg 同步最新可用行情主站至 config/tdx-hosts.json。

对齐 Stock A 主项目 `tdx_online_gn.py` 的安全解析与 16 线程业务级验活规则：
1. 只读解析本机通达信 `connect.cfg` 的 `[HQHOST]` 节（支持 IPv4 与域名解析，严格公网 IPv4 校验，仅限 7709 端口）；
2. 与现有 `config/tdx-hosts.json` 合并去重后，全池并发做 `0x000D + 0x02C5` 业务级真验活；
3. 仅当实测可用节点 >= 5 台时才原子写回 `config/tdx-hosts.json`（防止本机断网时误清空主站池）；
4. 传入 `--push` 时，若 `config/tdx-hosts.json` 有实质变更则自动提交并推送 `origin/main`。
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from archive_tdx_gn import (  # noqa: E402
    HostCandidate,
    _atomic_write_bytes,
    is_public_ipv4,
    rank_best_hosts,
)

DEFAULT_TDX_ROOT = Path(r"D:\new_tdx")
ALLOWED_PORTS = {7709}
MIN_HEALTHY_HOSTS_TO_WRITE = 5
MAX_CONNECT_CFG_BYTES = 262_144


def _resolve_host_to_public_ipv4(host_raw: str, *, port: int) -> list[str]:
    cleaned = host_raw.strip()
    if not cleaned:
        return []
    if is_public_ipv4(cleaned):
        return [cleaned]
    if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", cleaned):
        return []
    ips: list[str] = []
    seen: set[str] = set()
    try:
        infos = socket.getaddrinfo(cleaned, port, family=socket.AF_INET, type=socket.SOCK_STREAM)
    except OSError:
        return []
    for info in infos:
        ip_s = str(info[4][0])
        if is_public_ipv4(ip_s) and ip_s not in seen:
            seen.add(ip_s)
            ips.append(ip_s)
    return ips


def parse_connect_cfg_file(cfg_path: Path) -> list[tuple[str, str, int]]:
    """只读解析通达信 connect.cfg 的 [HQHOST] 节，返回 [(name, ip, port), ...]。"""
    resolved = cfg_path.resolve(strict=True)
    if not resolved.is_file():
        raise FileNotFoundError(f"未找到 connect.cfg：{resolved}")
    st = resolved.stat()
    if st.st_size <= 0 or st.st_size > MAX_CONNECT_CFG_BYTES:
        raise ValueError(f"connect.cfg 体积异常：{st.st_size} 字节")

    text = resolved.read_bytes().decode("gb18030", errors="replace")
    section = ""
    values: dict[str, str] = {}
    for line_raw in text.splitlines():
        line = line_raw.strip()
        if not line or line.startswith((";", "#")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().upper()
            continue
        if section != "HQHOST" or "=" not in line:
            continue
        k, v = line.split("=", 1)
        values[k.strip().upper()] = v.strip()

    host_num_s = values.get("HOSTNUM", "")
    if not host_num_s.isdecimal():
        raise ValueError("connect.cfg 缺少合法的 [HQHOST] HostNum")
    host_num = min(256, int(host_num_s))
    if host_num <= 0:
        return []

    out: list[tuple[str, str, int]] = []
    seen: set[tuple[str, int]] = set()
    for idx in range(1, host_num + 1):
        suf = f"{idx:02d}"
        host_raw = values.get(f"IPADDRESS{suf}")
        port_raw = values.get(f"PORT{suf}")
        name_raw = (values.get(f"HOSTNAME{suf}") or f"通达信主站{suf}").strip()
        if not host_raw or not port_raw or not port_raw.isdecimal():
            continue
        port = int(port_raw)
        if port not in ALLOWED_PORTS:
            continue
        for ip_s in _resolve_host_to_public_ipv4(host_raw, port=port):
            key = (ip_s, port)
            if key in seen:
                continue
            seen.add(key)
            out.append((name_raw, ip_s, port))
    return out


def sync_hosts(
    *,
    connect_cfg_path: Path,
    config_path: Path,
    dry_run: bool = False,
) -> dict[str, Any]:
    existing_doc = json.loads(config_path.read_text(encoding="utf-8-sig"))
    existing_seeds = existing_doc.get("seed_hosts") or []
    policy = existing_doc.get("probe_policy") or {}

    name_by_key: dict[tuple[str, int], str] = {}
    order_keys: list[tuple[str, int]] = []
    existing_keys: set[tuple[str, int]] = set()
    for item in existing_seeds:
        h = str(item.get("host") or "").strip()
        p = int(item.get("port") or 7709)
        if not is_public_ipv4(h) or p not in ALLOWED_PORTS:
            continue
        key = (h, p)
        if key not in name_by_key:
            name_by_key[key] = str(item.get("name") or f"通达信主站({h})").strip()
            order_keys.append(key)
            existing_keys.add(key)

    cfg_entries = parse_connect_cfg_file(connect_cfg_path)
    new_from_cfg = 0
    for name, ip_s, port in cfg_entries:
        key = (ip_s, port)
        if key not in name_by_key:
            name_by_key[key] = name
            order_keys.append(key)
            new_from_cfg += 1

    candidates = [
        HostCandidate(
            host=h,
            port=p,
            source="EXISTING" if (h, p) in existing_keys else "LOCAL_CONNECT_CFG",
        )
        for h, p in order_keys
    ]
    ranked = rank_best_hosts(
        candidates,
        max_workers=int(policy.get("probe_workers", 16)),
        probe_timeout=float(policy.get("probe_timeout_seconds", 1.5)),
    )
    alive_keys = {(c.host, c.port) for c in ranked}

    if len(alive_keys) < MIN_HEALTHY_HOSTS_TO_WRITE:
        raise RuntimeError(
            f"实测可用主站仅 {len(alive_keys)}/{len(candidates)} 台（低于安全写回门槛 {MIN_HEALTHY_HOSTS_TO_WRITE}），"
            "已中止写回以防本机断网误清空主站池。"
        )

    kept_keys = [k for k in order_keys if k in alive_keys]
    added_keys = [k for k in kept_keys if k not in existing_keys]
    removed_keys = [k for k in existing_keys if k not in alive_keys]
    changed = bool(added_keys or removed_keys)

    updated_doc = {
        **existing_doc,
        "seed_hosts": [
            {"name": name_by_key[k], "host": k[0], "port": k[1]} for k in kept_keys
        ],
    }

    print(
        f"[SYNC] connect.cfg 解析 {len(cfg_entries)} 台（新增候选 {new_from_cfg} 台）| "
        f"合并验活 {len(alive_keys)}/{len(candidates)} 台 | "
        f"新增存活 {len(added_keys)} 台 / 剔除失联 {len(removed_keys)} 台 | changed={changed}"
    )

    if not dry_run and changed:
        payload = (json.dumps(updated_doc, ensure_ascii=False, indent=2) + "\n").encode(
            "utf-8"
        )
        _atomic_write_bytes(config_path, payload)
        print(f"[UPDATED] 已原子更新 {config_path}（共 {len(kept_keys)} 台可用主站）")
    elif not changed:
        print("[NO_CHANGE] 现役主站池已全部最新且存活，无需写入。")

    return {
        "changed": changed,
        "total_alive": len(kept_keys),
        "added": len(added_keys),
        "removed": len(removed_keys),
    }


def _git_commit_and_push(repo_root: Path, summary: dict[str, Any]) -> None:
    def _run(*args: str) -> None:
        subprocess.run(
            ["git", "-C", str(repo_root), *args],
            check=True,
        )

    _run("pull", "--rebase", "origin", "main")
    _run("add", "config/tdx-hosts.json")
    diff = subprocess.run(
        ["git", "-C", str(repo_root), "diff", "--cached", "--quiet"],
        check=False,
    )
    if diff.returncode == 0:
        print("[GIT] config/tdx-hosts.json 无待提交变更。")
        return
    msg = (
        f"chore(hosts): 从本机 connect.cfg 同步通达信主站池"
        f"（共 {summary['total_alive']} 台，+{summary['added']}/-{summary['removed']}）"
    )
    _run("commit", "-m", msg)
    _run("push", "origin", "main")
    print("[GIT] 已推送更新至 origin/main。")


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parents[1]
    env_tdx_root = (os.environ.get("STOCK_A_TDX_ROOT") or "").strip()
    default_cfg = (
        Path(env_tdx_root) / "connect.cfg"
        if env_tdx_root
        else DEFAULT_TDX_ROOT / "connect.cfg"
    )
    parser = argparse.ArgumentParser(
        description="从本机通达信 connect.cfg 业务验活并同步更新归档仓库主站池"
    )
    parser.add_argument(
        "--connect-cfg",
        default=str(default_cfg),
        help=f"本机通达信 connect.cfg 路径（默认 {default_cfg}）",
    )
    parser.add_argument(
        "--config",
        default=str(repo_root / "config" / "tdx-hosts.json"),
        help="目标 tdx-hosts.json 路径",
    )
    parser.add_argument("--dry-run", action="store_true", help="仅验活比对，不写回")
    parser.add_argument(
        "--push",
        action="store_true",
        help="若主站池有变更，自动 commit 并推送 origin/main",
    )
    args = parser.parse_args(argv)

    summary = sync_hosts(
        connect_cfg_path=Path(args.connect_cfg),
        config_path=Path(args.config),
        dry_run=bool(args.dry_run),
    )
    if args.push and not args.dry_run and summary["changed"]:
        _git_commit_and_push(repo_root, summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
