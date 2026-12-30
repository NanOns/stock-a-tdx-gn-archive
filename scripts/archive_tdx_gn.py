#!/usr/bin/env python3
"""通达信概念板块（infoharbor_block.dat）每日静默自动归档脚本。

100% 对齐 Stock A 主项目最新中心方案（commit 76ae94e）：
1. 零第三方依赖、零外部停更 GitHub 清单依赖、零源码 IP 硬编码；
2. 候选池来源优先级：
   - 环境变量 `STOCK_A_TDX_HOSTS`（可选手动覆盖/追加，逗号分隔 `host:port`）；
   - 配置契约基准池（`config/tdx-hosts.json` 的 49 台官方多云双线 7709 主站）；
3. 业务级真验活：16 线程并发对全池发 `0x000D` 握手 + `0x02C5` 校验 `infoharbor_block.dat`
   合法字节数 > 0，彻底过滤“TCP 连通但返回空壳”的坏节点，按实测 RTT 排序择优下载；
4. 协议安全护栏：
   - 严格公网 IPv4 校验防 SSRF；
   - `zlib.decompressobj().decompress(payload, raw_len + 1)` 配合 EOF 校验防 zip bomb；
   - 分块次数上限 `max_chunks` + 总下载 `deadline` 保护防慢速异常主站拖死；
   - 与 Stock A 同源的 GN 概念解析校验（过滤非题材 ID，确认概念/标的/成员数均 > 0）；
5. 不可变按日分区归档 + 幂等补漏：
   - 归档至 `data/raw/YYYY/YYYY-MM-DD_infoharbor_block.dat.gz`（固定 `mtime=0` 确定性压缩）；
   - 原子更新 `data/manifest.json`（含 `raw_sha256` / `gzip_sha256` / 概念数 / 成员数 / 捕获时间）；
   - 当日已归档且未传 `--force` 时秒级跳过，天然适配 16:05 主抓 + 18:35 幂等补漏。
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import ipaddress
import json
import os
import re
import socket
import struct
import threading
import time
import zlib
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

SHANGHAI_TZ = timezone(timedelta(hours=8))
EOD_CUTOFF_HM = (15, 5)
TARGET_FILE = "infoharbor_block.dat"
PROTOCOL_NAME = "TDX_ONLINE_TCP_06B9"
ENV_HOSTS_KEY = "STOCK_A_TDX_HOSTS"

_PREFIX_REQ = 0x0C
_PREFIX_RESP = b"\xb1\xcb\x74\x00"
_CTRL_STANDARD = 0x01
_TYPE_CONNECT = 0x000D
_TYPE_BLOCK_META = 0x02C5
_TYPE_BLOCK_INFO = 0x06B9
_CHUNK_SIZE = 0x7530  # 30,000 字节/块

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
    reachable_candidates: int


def now_cst() -> datetime:
    return datetime.now(SHANGHAI_TZ)


def resolve_default_observed_date(now: datetime | None = None) -> date:
    """按北京时间 15:05 盘后切日：00:00~15:04 归属上一自然日，防止 GitHub 定时拖过零点提前占坑次日。"""
    dt = (now or now_cst()).astimezone(SHANGHAI_TZ)
    if (dt.hour, dt.minute) >= EOD_CUTOFF_HM:
        return dt.date()
    return dt.date() - timedelta(days=1)


def _write_github_output(values: Mapping[str, str]) -> None:
    out_path = (os.environ.get("GITHUB_OUTPUT") or "").strip()
    if not out_path:
        return
    with Path(out_path).open("a", encoding="utf-8") as fh:
        for k, v in values.items():
            fh.write(f"{k}={v}\n")


def is_public_ipv4(host: str) -> bool:
    """仅允许全局可路由公网 IPv4，防止私网/回环/保留段 SSRF。"""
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


def _parse_env_override_hosts() -> list[HostCandidate]:
    raw = (os.environ.get(ENV_HOSTS_KEY) or "").strip()
    if not raw:
        return []
    out: list[HostCandidate] = []
    seen: set[tuple[str, int]] = set()
    for token in raw.split(","):
        item = token.strip()
        if not item:
            continue
        if ":" in item:
            h, p_s = item.rsplit(":", 1)
            if not p_s.isdecimal():
                continue
            port = int(p_s)
        else:
            h, port = item, 7709
        if is_public_ipv4(h) and (1 <= port <= 65535) and (h, port) not in seen:
            seen.add((h, port))
            out.append(HostCandidate(host=h, port=port, source="ENV_OVERRIDE"))
    return out


def load_candidates_and_policy(
    config_path: Path,
) -> tuple[list[HostCandidate], dict[str, Any]]:
    raw = json.loads(config_path.read_text(encoding="utf-8-sig"))
    if (
        not isinstance(raw, dict)
        or raw.get("contract") != "STOCK-A-TDX-HOSTS/R1"
        or not isinstance(raw.get("seed_hosts"), list)
    ):
        raise ValueError("tdx-hosts.json 合同标识或 seed_hosts 节点非法")

    policy = (
        dict(raw.get("probe_policy"))
        if isinstance(raw.get("probe_policy"), Mapping)
        else {}
    )
    out: list[HostCandidate] = []
    seen: set[tuple[str, int]] = set()

    for cand in _parse_env_override_hosts():
        key = (cand.host, cand.port)
        if key not in seen:
            seen.add(key)
            out.append(cand)

    for item in raw.get("seed_hosts") or ():
        if not isinstance(item, Mapping):
            continue
        h = str(item.get("host") or "").strip()
        p = int(item.get("port") or 7709)
        if is_public_ipv4(h) and (1 <= p <= 65535) and (h, p) not in seen:
            seen.add((h, p))
            out.append(HostCandidate(host=h, port=p, source="CONTRACT_SEED"))

    return out, policy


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
            raise ValueError("通达信响应帧头对齐失败（疑似协议变更或异常响应）")
        hdr4 = hdr4[1:] + _recv_exact(sock, 1)
    rest = _recv_exact(sock, 12)
    _ctrl, _resp_mid, _unk, _resp_type, zip_len, raw_len = struct.unpack(
        "<BIBHHH", rest
    )
    payload = _recv_exact(sock, zip_len)
    if zip_len != raw_len:
        decomp = zlib.decompressobj()
        payload = decomp.decompress(payload, raw_len + 1)
        if not decomp.eof or len(payload) != raw_len:
            raise ValueError(
                f"通达信响应解压长度超限或未完整结束：预期 {raw_len} 字节，实际 {len(payload)} 字节"
            )
    if len(payload) != raw_len:
        raise ValueError(
            f"通达信响应解压长度不匹配：预期 {raw_len} 字节，实际 {len(payload)} 字节"
        )
    return payload


def _probe_single_host(
    cand: HostCandidate, *, timeout_seconds: float
) -> HostCandidate | None:
    """业务级真验活：TCP + 0x000D 握手 + 0x02C5 校验目标板块文件字节数 > 0，过滤空壳节点。"""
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
    probe_timeout: float = 1.5,
    max_workers: int = 16,
) -> list[HostCandidate]:
    """并发业务级验活测速全部候选主站，返回按实测延迟升序排列的真可用列表。"""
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
    cand: HostCandidate,
    *,
    timeout_seconds: float,
    probed_candidates: int,
    reachable_candidates: int,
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
        max_chunks = (total_size // _CHUNK_SIZE) * 4 + 64
        deadline = time.perf_counter() + max(float(timeout_seconds) * 4.0, 30.0)
        chunk_count = 0
        while offset < total_size:
            chunk_count += 1
            if chunk_count > max_chunks:
                raise ValueError(
                    f"文件 {TARGET_FILE} 分块次数超限（{chunk_count} > {max_chunks}），疑似异常主站"
                )
            if time.perf_counter() > deadline:
                raise TimeoutError(
                    f"文件 {TARGET_FILE} 下载总耗时超限（offset={offset}/{total_size}）"
                )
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
        reachable_candidates=reachable_candidates,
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


def download_best_gn(config_path: Path) -> tuple[DownloadResult, dict[str, int]]:
    candidates, policy = load_candidates_and_policy(config_path)
    if not candidates:
        raise RuntimeError("配置基准池未获得任何有效公网通达信行情主站候选")

    probe_timeout = float(policy.get("probe_timeout_seconds", 1.5))
    probe_workers = int(policy.get("probe_workers", 16))
    fast_pool_size = int(policy.get("fast_pool_size", 5))
    download_timeout = float(policy.get("download_timeout_seconds", 8.0))

    ranked = rank_best_hosts(
        candidates, probe_timeout=probe_timeout, max_workers=probe_workers
    )
    if not ranked:
        raise RuntimeError(
            f"49 台官方主站池并发业务验活全挂（共探测 {len(candidates)} 台），拒绝写入脏数据"
        )

    errors: list[str] = []
    for cand in ranked[: max(fast_pool_size, 8)]:
        try:
            dl = _download_from_host(
                cand,
                timeout_seconds=download_timeout,
                probed_candidates=len(candidates),
                reachable_candidates=len(ranked),
            )
            stats = validate_gn_bytes(dl.raw_bytes)
            return dl, stats
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{cand.host}:{cand.port}({type(exc).__name__}: {exc})")

    raise RuntimeError(
        f"业务验活通过 {len(ranked)}/{len(candidates)} 台，但下载或解析失败："
        + "; ".join(errors[:4])
    )


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _atomic_write_bytes(target: Path, content: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    try:
        tmp.write_bytes(content)
        os.replace(tmp, target)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def run_archive(
    *,
    config_path: Path,
    output_dir: Path,
    observed_date: date,
    force: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    date_str = observed_date.isoformat()
    year_str = f"{observed_date.year:04d}"
    rel_file = f"raw/{year_str}/{date_str}_{TARGET_FILE}.gz"
    target_path = output_dir / rel_file
    manifest_path = output_dir / "manifest.json"

    if not dry_run and not force and target_path.is_file():
        print(f"[SKIP] {date_str} 已归档（{target_path}），幂等跳过。")
        return {"status": "SKIPPED_EXISTS", "observed_date": date_str, "file": rel_file}

    dl, stats = download_best_gn(config_path)
    raw_sha = _sha256_hex(dl.raw_bytes)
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
        "reachable_candidates": dl.reachable_candidates,
        "latency_ms": dl.latency_ms,
        "captured_at_cst": captured_at,
    }

    if dry_run:
        print(
            f"[DRY-RUN OK] {date_str} | {stats['concept_count']} 概念 / "
            f"{stats['stock_count']} 标的 / {stats['member_count']} 成员 | "
            f"主站 {dl.host}:{dl.port} [{dl.discovery_source}] | "
            f"验活 {dl.reachable_candidates}/{dl.probed_candidates} 台 | "
            f"耗时 {dl.latency_ms} ms | raw={len(dl.raw_bytes)}B -> gz={len(gz_bytes)}B"
        )
        return {"status": "DRY_RUN_OK", **record}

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

    _atomic_write_bytes(target_path, gz_bytes)

    entries[date_str] = record
    sorted_entries = {k: entries[k] for k in sorted(entries)}
    manifest["updated_at_cst"] = captured_at
    manifest["total_days"] = len(sorted_entries)
    manifest["latest_date"] = max(sorted_entries) if sorted_entries else None
    manifest["entries"] = sorted_entries

    _atomic_write_bytes(
        manifest_path,
        (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
    )

    print(
        f"[ARCHIVED] {date_str} -> {rel_file} | {stats['concept_count']} 概念 / "
        f"{stats['stock_count']} 标的 / {stats['member_count']} 成员 | "
        f"主站 {dl.host}:{dl.port} [{dl.discovery_source}] | "
        f"验活 {dl.reachable_candidates}/{dl.probed_candidates} 台 | "
        f"耗时 {dl.latency_ms} ms | same_as_prev={record['same_as_prev_raw']}"
    )
    return {"status": "ARCHIVED", **record}


def main(argv: Sequence[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(
        description="通达信概念板块（infoharbor_block.dat）每日静默归档工具（49台官方主站池中心方案）"
    )
    parser.add_argument(
        "--date",
        default=None,
        help="归档业务日期 YYYY-MM-DD（默认按北京时间 15:05 盘后切日，15:05 前自动回退昨日）",
    )
    parser.add_argument(
        "--config",
        default=str(repo_root / "config" / "tdx-hosts.json"),
        help="官方主站池契约配置文件路径",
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
        help="仅并发验活下载并校验解析，不写入磁盘",
    )
    parser.add_argument(
        "--health-threshold",
        type=int,
        default=10,
        help="可用主站告警下限（实测验活节点低于该值时向 GITHUB_OUTPUT 标记 low_health=true，默认 10）",
    )
    args = parser.parse_args(argv)

    obs_date = (
        date.fromisoformat(args.date)
        if args.date
        else resolve_default_observed_date()
    )
    result = run_archive(
        config_path=Path(args.config),
        output_dir=Path(args.output_dir),
        observed_date=obs_date,
        force=bool(args.force),
        dry_run=bool(args.dry_run),
    )
    reachable = result.get("reachable_candidates")
    probed = result.get("probed_candidates")
    low_health = (
        isinstance(reachable, int)
        and int(args.health_threshold) > 0
        and reachable < int(args.health_threshold)
    )
    if low_health:
        print(
            f"[WARN] 通达信可用主站数偏低：{reachable}/{probed}（低于告警阈值 {args.health_threshold}），"
            "请运行本机 scripts/sync_hosts_from_connect_cfg.py 刷新主站池。"
        )
    _write_github_output(
        {
            "observed_date": str(result.get("observed_date") or obs_date.isoformat()),
            "status": str(result.get("status") or ""),
            "reachable_candidates": "" if reachable is None else str(reachable),
            "probed_candidates": "" if probed is None else str(probed),
            "low_health": "true" if low_health else "false",
        }
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
