#!/usr/bin/env python3
"""通达信概念板块（infoharbor_block.dat）每日静默自动归档脚本。

设计特点：
1. 纯 Python 3.10+ 标准库实现（零第三方依赖），适用于 GitHub Actions 秒级运行；
2. 动态主站发现 + 并发测速（BestIP）：
   - 从 config/tdx-hosts.json 读取白名单公开清单 URL（正则静态提取公网 IPv4+7709，绝不执行远端代码）
     与兜底公网种子池；
   - 8 线程并发执行 TCP + 0x000D 握手 + 0x02C5 元信息验活，按真实 RTT 优选最快可用节点；
3. 完整性校验（与 Stock A 解析口径 100% 一致）：
   - 完整分块校验字节长度；
   - 内存解析校验合法 GN 概念数、标的数与成员数均 > 0，防止上游异常写入脏文件；
4. 不可变按日分区归档 + 幂等补漏：
   - 归档至 data/raw/YYYY/YYYY-MM-DD_infoharbor_block.dat.gz；
   - 更新 data/manifest.json（含 raw_sha256 / gzip_sha256 / 概念数 / 成员数 / 捕获时间）；
   - 当日已归档且未指定 --force 时秒级跳过，天然适配 16:05 主抓 + 18:35 幂等补漏。
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import ipaddress
import json
import re
import socket
import ssl
import struct
import sys
import time
import zlib
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

SHANGHAI_TZ = timezone(timedelta(hours=8))
TARGET_FILE = "infoharbor_block.dat"
PROTOCOL_NAME = "TDX_ONLINE_TCP_06B9"

_PREFIX_REQ = 0x0C
_PREFIX_RESP = b"\xb1\xcb\x74\x00"
_CTRL_STANDARD = 0x01
_TYPE_CONNECT = 0x000D
_TYPE_BLOCK_META = 0x02C5
_TYPE_BLOCK_INFO = 0x06B9
_CHUNK_SIZE = 0x7530  # 30,000 字节/块

_PYTDX_HOST_TUPLE_RE = re.compile(
    r"""\(\s*(['"])[^'"\r\n]{0,160}\1\s*,\s*(['"])([0-9]{1,3}(?:\.[0-9]{1,3}){3})\2\s*,\s*(\d{2,5})\s*\)"""
)
_RE_CONCEPT_MEMBER = re.compile(rb"^([012])#([0-9]{6})$")
_TDX_MARKET_SUFFIX: dict[bytes, str] = {b"0": "SZ", b"1": "SH", b"2": "BJ"}

# 与 Stock A 保持 100% 一致：排除挂在 #GN_ 前缀下的非题材概念板块
EXCLUDED_NON_CONCEPT_GN_IDS: frozenset[str] = frozenset(
    {"880501", "880502", "880515", "880516", "880524", "880529", "880634"}
)


@dataclass(frozen=True)
class HostCandidate:
    host: str
    port: int
    source: str
    latency_ms: int | None = None


@dataclass(frozen=True)
class DownloadResult:
    raw_bytes: bytes
    host: str
    port: int
    latency_ms: int
    discovery_source: str
    probed_candidates: int


def now_cst() -> datetime:
    return datetime.now(SHANGHAI_TZ)


def is_public_ipv4(host: str) -> bool:
    try:
        addr = ipaddress.ip_address(host.strip())
    except ValueError:
        return False
    return (
        addr.version == 4
        and addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
    )


def parse_public_host_list(
    text: str, *, max_bytes: int = 262_144, allowed_ports: set[int] | None = None
) -> tuple[tuple[str, int], ...]:
    if not isinstance(text, str) or len(text.encode("utf-8")) > max_bytes:
        return ()
    ports_ok = allowed_ports if allowed_ports is not None else {7709}
    out: list[tuple[str, int]] = []
    seen: set[tuple[str, int]] = set()
    for match in _PYTDX_HOST_TUPLE_RE.finditer(text):
        host = match.group(3).strip()
        port = int(match.group(4))
        if port not in ports_ok or not is_public_ipv4(host):
            continue
        pair = (host, port)
        if pair not in seen:
            seen.add(pair)
            out.append(pair)
    return tuple(out)


def _fetch_public_list_text(
    url: str, *, allowed_host: str, timeout_seconds: float, max_bytes: int
) -> str:
    parsed = urlsplit(url)
    if parsed.scheme != "https" or parsed.hostname != allowed_host:
        raise ValueError("公开主站清单 URL 不符合白名单约束")

    class _LockedRedirectHandler(HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            np = urlsplit(newurl)
            if (
                np.scheme != "https"
                or np.hostname != allowed_host
                or np.port not in (None, 443)
                or np.query
            ):
                raise URLError("公开主站清单重定向超出批准主机")
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    opener = build_opener(
        _LockedRedirectHandler(), HTTPSHandler(context=ssl.create_default_context())
    )
    req = Request(url, headers={"User-Agent": "Stock-A-TDX-GN-Archive/1"})
    with opener.open(req, timeout=timeout_seconds) as resp:
        final_p = urlsplit(resp.geturl())
        if (
            final_p.scheme != "https"
            or final_p.hostname != allowed_host
            or getattr(resp, "status", 200) != 200
        ):
            raise ValueError("公开主站清单响应非法")
        payload = resp.read(max_bytes + 1)
    if not payload or len(payload) > max_bytes:
        raise ValueError("公开主站清单为空或超出字节上限")
    return payload.decode("utf-8", errors="replace")


def discover_candidates(
    config_path: Path, *, enable_online_list: bool = True
) -> tuple[list[HostCandidate], dict[str, Any]]:
    raw = json.loads(config_path.read_text(encoding="utf-8-sig"))
    policy = dict(raw.get("discovery_policy") or {})
    max_candidates = int(policy.get("max_candidates", 32))
    list_timeout = float(policy.get("list_fetch_timeout_seconds", 6.0))
    max_list_bytes = int(policy.get("max_list_bytes", 262_144))

    candidates: list[HostCandidate] = []
    seen: set[tuple[str, int]] = set()

    def _add(host: str, port: int, source: str) -> None:
        if len(candidates) >= max_candidates:
            return
        if not is_public_ipv4(host) or not (1 <= int(port) <= 65535):
            return
        key = (host.strip(), int(port))
        if key not in seen:
            seen.add(key)
            candidates.append(HostCandidate(host=key[0], port=key[1], source=source))

    if enable_online_list:
        for src in raw.get("public_list_sources") or ():
            if not isinstance(src, Mapping) or not src.get("enabled", True):
                continue
            url = str(src.get("url") or "").strip()
            allowed_host = str(src.get("allowed_host") or "").strip()
            src_name = str(src.get("name") or "PUBLIC_LIST").strip()
            if not url or not allowed_host:
                continue
            try:
                text = _fetch_public_list_text(
                    url,
                    allowed_host=allowed_host,
                    timeout_seconds=list_timeout,
                    max_bytes=max_list_bytes,
                )
                for h, p in parse_public_host_list(text, max_bytes=max_list_bytes):
                    _add(h, p, f"ONLINE_LIST:{src_name}")
            except Exception as exc:  # noqa: BLE001
                print(
                    f"[WARN] 拉取公开主站清单 {src_name} 失败（自动降级种子池）：{exc}",
                    file=sys.stderr,
                )

    for item in raw.get("seed_hosts") or ():
        if not isinstance(item, Mapping):
            continue
        _add(
            str(item.get("host") or ""), int(item.get("port") or 7709), "CONTRACT_SEED"
        )

    return candidates, policy


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise EOFError("通达信行情站提前关闭连接")
        buf.extend(chunk)
    return bytes(buf)


def _send_frame(
    sock: socket.socket, msg_id: int, frame_type: int, data: bytes
) -> bytes:
    length = len(data) + 2
    packet = (
        struct.pack(
            "<BIBHHH",
            _PREFIX_REQ,
            msg_id,
            _CTRL_STANDARD,
            length,
            length,
            frame_type,
        )
        + data
    )
    sock.sendall(packet)
    hdr4 = bytearray(_recv_exact(sock, 4))
    scan_guard = 0
    while bytes(hdr4) != _PREFIX_RESP:
        scan_guard += 1
        if scan_guard > 4096:
            raise ValueError("通达信响应帧头对齐失败")
        hdr4 = hdr4[1:] + _recv_exact(sock, 1)
    rest = _recv_exact(sock, 12)
    _ctrl, _resp_mid, _unk, _resp_type, zip_len, raw_len = struct.unpack(
        "<BIBHHH", rest
    )
    payload = _recv_exact(sock, zip_len)
    if zip_len != raw_len:
        payload = zlib.decompress(payload)
    if len(payload) != raw_len:
        raise ValueError(f"响应解压长度不匹配：预期 {raw_len}，实得 {len(payload)}")
    return payload


def _probe_single_host(
    cand: HostCandidate, *, timeout_seconds: float
) -> HostCandidate | None:
    t0 = time.perf_counter()
    name_bytes = TARGET_FILE.encode("ascii")
    try:
        with socket.create_connection(
            (cand.host, cand.port), timeout=timeout_seconds
        ) as sock:
            sock.settimeout(timeout_seconds)
            _send_frame(sock, 1, _TYPE_CONNECT, b"\x01")
            meta = _send_frame(
                sock, 2, _TYPE_BLOCK_META, name_bytes.ljust(40, b"\x00")[:40]
            )
            if len(meta) < 4:
                return None
            total_size = struct.unpack("<I", meta[:4])[0]
            if total_size <= 0 or total_size > 32 * 1024 * 1024:
                return None
        elapsed_ms = int(round((time.perf_counter() - t0) * 1000))
        return HostCandidate(
            host=cand.host,
            port=cand.port,
            source=cand.source,
            latency_ms=elapsed_ms,
        )
    except Exception:  # noqa: BLE001
        return None


def rank_best_hosts(
    candidates: Sequence[HostCandidate],
    *,
    probe_timeout: float = 2.5,
    max_workers: int = 8,
) -> list[HostCandidate]:
    if not candidates:
        return []
    workers = max(1, min(int(max_workers), len(candidates)))
    alive: list[HostCandidate] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [
            pool.submit(_probe_single_host, c, timeout_seconds=probe_timeout)
            for c in candidates
        ]
        for fut in as_completed(futs):
            res = fut.result()
            if res is not None:
                alive.append(res)
    alive.sort(
        key=lambda item: (
            item.latency_ms if item.latency_ms is not None else 999_999,
            item.host,
        )
    )
    return alive


def _download_from_host(
    cand: HostCandidate, *, timeout_seconds: float, probed_candidates: int
) -> DownloadResult:
    t0 = time.perf_counter()
    name_bytes = TARGET_FILE.encode("ascii")
    with socket.create_connection(
        (cand.host, cand.port), timeout=timeout_seconds
    ) as sock:
        sock.settimeout(timeout_seconds)
        msg_id = 1
        _send_frame(sock, msg_id, _TYPE_CONNECT, b"\x01")

        msg_id += 1
        meta = _send_frame(
            sock, msg_id, _TYPE_BLOCK_META, name_bytes.ljust(40, b"\x00")[:40]
        )
        if len(meta) < 4:
            raise ValueError(f"板块元信息帧过短：{len(meta)} 字节")
        total_size = struct.unpack("<I", meta[:4])[0]
        if total_size <= 0 or total_size > 32 * 1024 * 1024:
            raise ValueError(f"文件 {TARGET_FILE} 元信息大小异常：{total_size}")

        out = bytearray()
        offset = 0
        while offset < total_size:
            req_size = min(_CHUNK_SIZE, total_size - offset)
            msg_id += 1
            req_payload = (
                struct.pack("<II", offset, req_size)
                + name_bytes.ljust(100, b"\x00")[:100]
            )
            resp = _send_frame(sock, msg_id, _TYPE_BLOCK_INFO, req_payload)
            if len(resp) < 4:
                raise EOFError(f"分块响应过短（offset={offset}）")
            chunk_len = struct.unpack("<I", resp[:4])[0]
            if chunk_len == 0 or chunk_len != len(resp) - 4:
                raise ValueError(
                    f"分块长度校验失败（声明 {chunk_len}，实得 {len(resp) - 4}）"
                )
            out.extend(resp[4 : 4 + chunk_len])
            offset += chunk_len
        if len(out) != total_size:
            raise EOFError(f"文件下载不完整：预期 {total_size}，实得 {len(out)}")

    elapsed_ms = int(round((time.perf_counter() - t0) * 1000))
    return DownloadResult(
        raw_bytes=bytes(out),
        host=cand.host,
        port=cand.port,
        latency_ms=elapsed_ms,
        discovery_source=cand.source,
        probed_candidates=probed_candidates,
    )


def validate_gn_bytes(raw_bytes: bytes) -> dict[str, int]:
    """与 Stock A 100% 同源的 GN 概念解析完整性校验。"""
    gn_codes: set[str] = set()
    stocks: set[str] = set()
    pairs: set[tuple[str, str]] = set()
    current_gn: str | None = None

    for raw_line in raw_bytes.splitlines():
        if not raw_line or b"\x00" in raw_line:
            continue
        if raw_line.startswith(b"#"):
            try:
                fields = raw_line[1:].decode("gb18030", errors="strict").split(",")
            except UnicodeDecodeError:
                current_gn = None
                continue
            if len(fields) >= 3 and fields[0].startswith("GN_"):
                gn_name = fields[0].split("_", 1)[1].strip()
                gn_code = fields[2].strip()
                if (
                    gn_name
                    and gn_code.isdigit()
                    and len(gn_code) == 6
                    and gn_code not in EXCLUDED_NON_CONCEPT_GN_IDS
                ):
                    current_gn = gn_code
                else:
                    current_gn = None
            else:
                current_gn = None
            continue
        if current_gn is None:
            continue
        for token in raw_line.split(b","):
            if not token:
                continue
            m = _RE_CONCEPT_MEMBER.fullmatch(token.strip())
            if m is None:
                continue
            suffix = _TDX_MARKET_SUFFIX[m.group(1)]
            ts_code = f"{m.group(2).decode('ascii')}.{suffix}"
            pair = (current_gn, ts_code)
            if pair not in pairs:
                pairs.add(pair)
                gn_codes.add(current_gn)
                stocks.add(ts_code)

    if not gn_codes or not stocks or not pairs:
        raise ValueError(
            f"下载到 {len(raw_bytes)} 字节但未解析出有效 GN 概念（疑似协议或文件格式变更）"
        )
    return {
        "concept_count": len(gn_codes),
        "stock_count": len(stocks),
        "member_count": len(pairs),
    }


def download_best_gn(
    config_path: Path, *, enable_online_list: bool = True
) -> tuple[DownloadResult, dict[str, int]]:
    candidates, policy = discover_candidates(
        config_path, enable_online_list=enable_online_list
    )
    if not candidates:
        raise RuntimeError("动态发现未获得任何有效公网通达信行情主站候选")

    probe_timeout = float(policy.get("probe_timeout_seconds", 2.5))
    probe_workers = int(policy.get("probe_workers", 8))
    download_timeout = float(policy.get("download_timeout_seconds", 10.0))

    ranked = rank_best_hosts(
        candidates, probe_timeout=probe_timeout, max_workers=probe_workers
    )
    attempt_order = ranked if ranked else list(candidates[:8])
    errors: list[str] = []
    for cand in attempt_order:
        try:
            dl = _download_from_host(
                cand,
                timeout_seconds=download_timeout,
                probed_candidates=len(candidates),
            )
            stats = validate_gn_bytes(dl.raw_bytes)
            return dl, stats
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{cand.host}:{cand.port}({type(exc).__name__}: {exc})")

    raise RuntimeError(
        f"动态探测 {len(candidates)} 个主站后全部下载或校验失败："
        + "; ".join(errors[:4])
    )


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run_archive(
    *,
    repo_root: Path,
    config_path: Path,
    output_dir: Path,
    observed_date: date,
    force: bool = False,
    dry_run: bool = False,
    enable_online_list: bool = True,
) -> dict[str, Any]:
    date_str = observed_date.isoformat()
    year_str = f"{observed_date.year:04d}"
    rel_file = f"raw/{year_str}/{date_str}_{TARGET_FILE}.gz"
    target_path = output_dir / rel_file
    manifest_path = output_dir / "manifest.json"

    if not dry_run and not force and target_path.is_file():
        print(f"[SKIP] {date_str} 已归档（{target_path}），幂等跳过。")
        return {"status": "SKIPPED_EXISTS", "observed_date": date_str, "file": rel_file}

    dl, stats = download_best_gn(config_path, enable_online_list=enable_online_list)
    raw_sha = _sha256_hex(dl.raw_bytes)
    # 固定 mtime=0 确保相同原始字节压缩出完全确定性的 gzip 哈希
    gz_bytes = gzip.compress(dl.raw_bytes, compresslevel=9, mtime=0)
    gz_sha = _sha256_hex(gz_bytes)
    captured_at = now_cst().isoformat(timespec="seconds")

    record: dict[str, Any] = {
        "observed_date": date_str,
        "file": rel_file,
        "protocol": PROTOCOL_NAME,
        "raw_bytes": len(dl.raw_bytes),
        "gzip_bytes": len(gz_bytes),
        "raw_sha256": raw_sha,
        "gzip_sha256": gz_sha,
        "concept_count": stats["concept_count"],
        "stock_count": stats["stock_count"],
        "member_count": stats["member_count"],
        "host": f"{dl.host}:{dl.port}",
        "discovery_source": dl.discovery_source,
        "probed_candidates": dl.probed_candidates,
        "latency_ms": dl.latency_ms,
        "captured_at_cst": captured_at,
    }

    if dry_run:
        print(
            f"[DRY-RUN OK] {date_str} | {stats['concept_count']} 概念 / "
            f"{stats['stock_count']} 标的 / {stats['member_count']} 成员 | "
            f"主站 {dl.host}:{dl.port} [{dl.discovery_source}] | "
            f"探测 {dl.probed_candidates} 节点 | 耗时 {dl.latency_ms} ms | "
            f"raw={len(dl.raw_bytes)}B -> gz={len(gz_bytes)}B"
        )
        return {"status": "DRY_RUN_OK", **record}

    manifest: dict[str, Any]
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    else:
        manifest = {
            "schema": "STOCK-A-TDX-GN-ARCHIVE/R1",
            "target_file": TARGET_FILE,
            "updated_at_cst": captured_at,
            "total_days": 0,
            "entries": {},
        }

    entries: dict[str, Any] = dict(manifest.get("entries") or {})
    prev_dates = sorted(d for d in entries if d < date_str)
    prev_raw_sha = entries[prev_dates[-1]].get("raw_sha256") if prev_dates else None
    record["same_as_prev_raw"] = bool(prev_raw_sha == raw_sha)

    target_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target_path.with_suffix(".gz.tmp")
    tmp_path.write_bytes(gz_bytes)
    tmp_path.replace(target_path)

    entries[date_str] = record
    sorted_entries = {k: entries[k] for k in sorted(entries)}
    manifest["updated_at_cst"] = captured_at
    manifest["total_days"] = len(sorted_entries)
    manifest["latest_date"] = max(sorted_entries) if sorted_entries else None
    manifest["entries"] = sorted_entries

    manifest_tmp = manifest_path.with_suffix(".json.tmp")
    manifest_tmp.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    manifest_tmp.replace(manifest_path)

    print(
        f"[ARCHIVED] {date_str} -> {rel_file} | {stats['concept_count']} 概念 / "
        f"{stats['stock_count']} 标的 / {stats['member_count']} 成员 | "
        f"主站 {dl.host}:{dl.port} [{dl.discovery_source}] | "
        f"耗时 {dl.latency_ms} ms | same_as_prev={record['same_as_prev_raw']}"
    )
    return {"status": "ARCHIVED", **record}


def main(argv: Sequence[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(
        description="通达信概念板块（infoharbor_block.dat）每日静默归档工具"
    )
    parser.add_argument(
        "--date",
        default=None,
        help="归档业务日期 YYYY-MM-DD（默认东八区北京时间今日）",
    )
    parser.add_argument(
        "--config",
        default=str(repo_root / "config" / "tdx-hosts.json"),
        help="主站发现配置文件路径",
    )
    parser.add_argument(
        "--output-dir",
        default=str(repo_root / "data"),
        help="归档输出根目录（默认仓库内 data/）",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="强制覆盖当日已存在的归档文件",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="仅动态探测下载并校验解析，不写入磁盘",
    )
    parser.add_argument(
        "--no-online-list",
        action="store_true",
        help="禁用在线公开清单拉取，仅使用配置种子池",
    )
    args = parser.parse_args(argv)

    obs_date = date.fromisoformat(args.date) if args.date else now_cst().date()
    run_archive(
        repo_root=repo_root,
        config_path=Path(args.config),
        output_dir=Path(args.output_dir),
        observed_date=obs_date,
        force=bool(args.force),
        dry_run=bool(args.dry_run),
        enable_online_list=not bool(args.no_online_list),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
