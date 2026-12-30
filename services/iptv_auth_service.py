#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""IPTV DHCP authentication helper and guarded experimental executor."""
from __future__ import annotations

import json
import ipaddress
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Sequence

from config import APP_VERSION
from services.backup_service import STORAGE_LOCK, auth_interfaces, read_auth_backup
from services.log_service import AppLogger


def _safe_load_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except Exception:
        return default


def _atomic_dump_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2, sort_keys=True)
            handle.write("\n")
        os.replace(tmp_name, path)
    finally:
        try:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        except OSError:
            pass


def _run(cmd: Sequence[str], timeout: int = 12, check: bool = False) -> dict[str, Any]:
    proc = subprocess.run(
        list(cmd),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        check=False,
    )
    result = {
        "cmd": " ".join(str(x) for x in cmd),
        "returncode": proc.returncode,
        "stdout": proc.stdout.strip(),
        "stderr": proc.stderr.strip(),
    }
    if check and proc.returncode != 0:
        raise RuntimeError(result["stderr"] or result["stdout"] or f"命令执行失败：{result['cmd']}")
    return result


def _normalize_hex(value: str) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    hex_only = re.sub(r"[^0-9a-fA-F]", "", raw)
    if len(hex_only) == len(raw):
        # Pure hex string (possibly with no separators)
        text = hex_only.lower()
    else:
        # Contains non-hex characters → treat entire input as ASCII text to be hex-encoded
        # e.g. "dhcpcd-5.5.6" → "6468637063642d352e352e36"
        try:
            text = raw.encode("ascii").hex()
        except UnicodeEncodeError:
            text = raw.encode("utf-8").hex()
    if len(text) % 2:
        raise ValueError("Option60 十六进制长度必须是偶数")
    if len(text) > 1024:
        raise ValueError("Option60 过长，疑似粘贴内容不正确")
    return text


def _colon_hex(value: str) -> str:
    text = _normalize_hex(value)
    return ":".join(text[i : i + 2] for i in range(0, len(text), 2))


def _valid_iface(value: str) -> str:
    iface = str(value or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,48}", iface):
        raise ValueError("接口名不合法")
    if iface == "any":
        raise ValueError("IPTV 认证不能使用 any，请选择真实网口")
    return iface


def _valid_mac(value: str) -> str:
    mac = str(value or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", mac):
        raise ValueError("MAC 地址格式不正确")
    return mac


def _usable_ipv4_addresses(snapshot: dict[str, Any]) -> list[str]:
    """Return configured unicast IPv4 addresses without assuming a 10/8 lease."""
    addresses: list[str] = []
    for item in snapshot.get("ipv4") or []:
        try:
            address = ipaddress.ip_address(str(item.get("local") or ""))
        except ValueError:
            continue
        if (
            address.version != 4
            or address.is_unspecified
            or address.is_loopback
            or address.is_link_local
            or address.is_multicast
            or address.is_reserved
        ):
            continue
        addresses.append(str(address))
    return addresses


def _mask_to_prefix(mask: str) -> int | None:
    try:
        parts = [int(x) for x in str(mask or "").split(".")]
        if len(parts) != 4 or any(x < 0 or x > 255 for x in parts):
            return None
        bits = "".join(f"{x:08b}" for x in parts)
        if "01" in bits:
            return None
        return bits.count("1")
    except Exception:
        return None


class IptvAuthService:
    """Validates IPTV auth payloads and runs a guarded udhcpc-based flow."""

    def __init__(self, backup_path: Path, data_dir: Path, logger: AppLogger) -> None:
        self.backup_path = backup_path
        self.data_dir = data_dir
        self.logger = logger
        self._backup_lock = STORAGE_LOCK
        self.bpf_watch_path = data_dir / "egress_bpf_watch.json"
        self._watch_lock = threading.RLock()
        self._watch_stop = threading.Event()
        self._watch_thread: threading.Thread | None = None
        self._watch_runtime: dict[str, Any] = {
            "running": False,
            "check_count": 0,
            "fix_count": 0,
            "last_checked_at": 0,
            "last_action_at": 0,
            "last_error": "",
            "last_status": None,
            "last_result": None,
        }

    def _backup_data(self) -> dict[str, Any]:
        with self._backup_lock:
            return read_auth_backup(self.backup_path)

    def _write_backup_data(self, data: dict[str, Any]) -> None:
        _atomic_dump_json(self.backup_path, data)

    def _bpf_watch_config(self) -> dict[str, Any]:
        data = _safe_load_json(self.bpf_watch_path, {})
        if not isinstance(data, dict):
            data = {}
        interval = int(data.get("interval_seconds") or 30)
        interval = max(10, min(3600, interval))
        return {
            "enabled": bool(data.get("enabled")),
            "interface": str(data.get("interface") or "").strip(),
            "interval_seconds": interval,
            "updated_at": float(data.get("updated_at") or 0),
        }

    def _write_bpf_watch_config(self, data: dict[str, Any]) -> None:
        payload = self._bpf_watch_config()
        payload.update(data)
        payload["interval_seconds"] = max(10, min(3600, int(payload.get("interval_seconds") or 30)))
        payload["updated_at"] = time.time()
        _atomic_dump_json(self.bpf_watch_path, payload)

    def _json_cmd(self, cmd: Sequence[str]) -> Any:
        result = _run(cmd, timeout=8, check=False)
        if result["returncode"] != 0 or not result["stdout"]:
            return []
        try:
            return json.loads(result["stdout"])
        except Exception:
            return []

    def _interface_exists(self, iface: str) -> bool:
        return _run(["ip", "link", "show", "dev", iface], timeout=5)["returncode"] == 0

    def snapshot(self, interface: str) -> dict[str, Any]:
        iface = _valid_iface(interface)
        link_json = self._json_cmd(["ip", "-j", "link", "show", "dev", iface])
        addr_json = self._json_cmd(["ip", "-j", "addr", "show", "dev", iface])
        route_json = self._json_cmd(["ip", "-j", "-4", "route", "show", "dev", iface])
        link = link_json[0] if isinstance(link_json, list) and link_json else {}
        addr = addr_json[0] if isinstance(addr_json, list) and addr_json else {}
        mac = ""
        if isinstance(addr, dict):
            mac = str(addr.get("address") or "").lower()
        if not mac:
            try:
                mac = Path(f"/sys/class/net/{iface}/address").read_text(encoding="utf-8").strip().lower()
            except Exception:
                mac = ""
        ipv4 = [
            {
                "local": item.get("local"),
                "prefixlen": item.get("prefixlen"),
                "broadcast": item.get("broadcast", ""),
            }
            for item in (addr.get("addr_info") or [])
            if item.get("family") == "inet" and item.get("local") and item.get("prefixlen") is not None
        ] if isinstance(addr, dict) else []
        routes = route_json if isinstance(route_json, list) else []
        has_multicast_route = any(
            str(r.get("dst") or "").startswith("224.") for r in routes
        )
        has_private_route = any(
            str(r.get("dst") or "") == "10.0.0.0/8"
            and (not r.get("dev") or str(r.get("dev")) == iface)
            for r in routes
        )
        return {
            "created_at": time.time(),
            "interface": iface,
            "exists": bool(link or addr),
            "mac": mac,
            "operstate": str(addr.get("operstate") or link.get("operstate") or ""),
            "flags": list(link.get("flags") or addr.get("flags") or []),
            "ipv4": ipv4,
            "routes": routes,
            "has_multicast_route": has_multicast_route,
            "has_private_route": has_private_route,
            "link": link,
            "addr": addr,
        }

    def _ensure_backup(self, interface: str) -> dict[str, Any]:
        iface = _valid_iface(interface)
        snap = self.snapshot(iface)
        with self._backup_lock:
            data = self._backup_data()
            entry = data["interfaces"].setdefault(iface, {"history": []})
            if "initial" not in entry:
                entry["initial"] = snap
            entry.setdefault("history", []).append({"kind": "pre_apply", **snap})
            entry["latest_pre_apply"] = snap
            self._write_backup_data(data)
            return entry

    def backup_summary(self, interface: str) -> dict[str, Any]:
        iface = _valid_iface(interface)
        entry = self._backup_data().get("interfaces", {}).get(iface) or {}
        initial = entry.get("initial") or None
        latest = entry.get("latest_pre_apply") or None
        _, legacy_repair_available = self._restore_point(entry)
        return {
            "has_initial": bool(initial),
            "initial": initial,
            "latest_pre_apply": latest,
            "history_count": len(entry.get("history") or []),
            "legacy_repair_available": legacy_repair_available,
        }

    @staticmethod
    def _restore_point(entry: dict[str, Any]) -> tuple[dict[str, Any] | None, bool]:
        """Recover a v1.3.3 initial snapshot overwritten after authentication.

        v1.3.3 refreshed ``initial`` after a successful apply, but retained the
        real pre-apply state in ``latest_pre_apply`` and ``history``.  Only use
        that state when the overwritten MAC can be tied to ``last_apply``.
        """
        initial = entry.get("initial")
        if not isinstance(initial, dict):
            return None, False
        last_apply = entry.get("last_apply") or {}
        applied_macs = {
            str((last_apply.get("payload") or {}).get("mac") or "").lower(),
            str((last_apply.get("snapshot") or {}).get("mac") or "").lower(),
        }
        applied_macs.discard("")
        initial_mac = str(initial.get("mac") or "").lower()
        if initial_mac in applied_macs:
            candidates = [
                item for item in (entry.get("history") or [])
                if isinstance(item, dict) and item.get("kind") == "pre_apply"
            ]
            latest = entry.get("latest_pre_apply")
            if isinstance(latest, dict):
                candidates.append(latest)
            for candidate in candidates:
                candidate_mac = str(candidate.get("mac") or "").lower()
                if candidate_mac and candidate_mac != initial_mac:
                    return dict(candidate), True
        return initial, False

    def _payload(self, data: dict[str, Any], auth_info: dict[str, Any] | None = None) -> dict[str, Any]:
        auth = auth_info or {}
        interface = _valid_iface(data.get("interface") or data.get("iface") or "")
        mac = _valid_mac(data.get("mac") or auth.get("mac") or "")
        hostname = str(data.get("hostname") or auth.get("hostname") or "").strip()
        option60 = _normalize_hex(data.get("vendor_class") or data.get("option60") or auth.get("vendor_class") or "")
        if not hostname:
            raise ValueError("Hostname 不能为空，请先捕获机顶盒认证信息")
        if not option60:
            raise ValueError("Option60 不能为空，请先捕获机顶盒认证信息")
        requested_ip = str(data.get("requested_ip") or auth.get("assigned_ip") or "").strip()
        route_mode = str(data.get("route_mode") or "multicast").strip()
        if route_mode not in {"none", "multicast", "iptv_private"}:
            route_mode = "multicast"
        gateway = str(data.get("gateway") or auth.get("gateway") or "").strip()
        client_id = _normalize_hex(data.get("client_id") or auth.get("client_id") or "")
        option125 = _normalize_hex(data.get("vendor_specific_125_raw") or auth.get("vendor_specific_125_raw") or "")
        unicast_hosts = data.get("unicast_hosts") or []
        if not isinstance(unicast_hosts, list) or len(unicast_hosts) > 32:
            raise ValueError("IPTV 单播服务器列表无效")
        validated_hosts = []
        for value in unicast_hosts:
            try:
                address = ipaddress.IPv4Address(value)
            except (ValueError, TypeError):
                raise ValueError("IPTV 单播服务器必须是 IPv4 地址") from None
            if address.is_loopback or address.is_multicast or address.is_unspecified or address.is_link_local:
                raise ValueError("IPTV 单播服务器地址无效")
            validated_hosts.append(str(address))
        return {
            "interface": interface,
            "mac": mac,
            "hostname": hostname,
            "vendor_class": option60,
            "vendor_class_colon": _colon_hex(option60),
            "requested_ip": requested_ip,
            "gateway": gateway,
            "route_mode": route_mode,
            "client_id": client_id,
            "option125": option125,
            "unicast_hosts": sorted(set(validated_hosts)) if route_mode != "none" else [],
        }

    def _udhcpc_hook_content(self, interface: str, route_mode: str, unicast_hosts=()) -> str:
        iface = _valid_iface(interface)
        route_mode = route_mode if route_mode in {"none", "multicast", "iptv_private"} else "multicast"
        return f"""#!/bin/sh
set -eu
# udhcpc runs hooks with a minimal PATH on FNOS.  The image-provided Python
# lives in /usr/local/bin; without it, a successful DHCP bound event exits
# while calculating the netmask and leaves the interface unconfigured.
PATH="/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export PATH
LOG="/app/data/iptv-auth-{iface}.log"
[ "${{interface:-}}" = "{iface}" ] || exit 1
mask2cidr() {{
  python3 - "$1" <<'PY'
import sys
mask = sys.argv[1] if len(sys.argv) > 1 else ""
try:
    nums = [int(x) for x in mask.split(".")]
    bits = "".join(f"{{x:08b}}" for x in nums)
    print(bits.count("1") if len(nums) == 4 and "01" not in bits else 24)
except Exception:
    print(24)
PY
}}
echo "$(date '+%F %T') udhcpc event=$1 iface=$interface ip=${{ip:-}} router=${{router:-}}" >> "$LOG"
case "$1" in
  deconfig)
    # FNOS may issue ``deconfig`` as the first half of a normal renew/rebind,
    # then deliver ``bound`` a few seconds later.  Flushing here creates an
    # avoidable outage in which an in-flight EPG or RTSP request times out.
    # ``apply()`` already flushes the interface before a *new* authentication
    # attempt, so keep the current address during a renewal transition and
    # replace it atomically when the next bound event arrives.
    echo "$(date '+%F %T') udhcpc hook_stage=deconfig_preserved" >> "$LOG"
    ;;
  bound|renew)
    prefix="$(mask2cidr "${{subnet:-255.255.255.0}}")" || {{
      echo "$(date '+%F %T') udhcpc hook_stage=mask2cidr_failed" >> "$LOG"
      exit 1
    }}
    ip -4 addr flush dev "$interface" || true
    if [ -n "${{broadcast:-}}" ]; then
      ip -4 addr add "$ip/$prefix" broadcast "$broadcast" dev "$interface" || {{
        echo "$(date '+%F %T') udhcpc hook_stage=addr_add_failed" >> "$LOG"
        exit 1
      }}
    else
      ip -4 addr add "$ip/$prefix" dev "$interface" || {{
        echo "$(date '+%F %T') udhcpc hook_stage=addr_add_failed" >> "$LOG"
        exit 1
      }}
    fi
    ip link set "$interface" up || {{
      echo "$(date '+%F %T') udhcpc hook_stage=link_up_failed" >> "$LOG"
      exit 1
    }}
    if [ "{route_mode}" = "multicast" ] || [ "{route_mode}" = "iptv_private" ]; then
      ip -4 route replace 224.0.0.0/4 dev "$interface" || true
    fi
    if [ "{route_mode}" = "iptv_private" ] && [ -n "${{router:-}}" ]; then
      # IPTV DHCP may advertise an off-link gateway with a /32 or non-standard
      # mask.  In that case iproute needs ``onlink`` or the 10/8 RTSP route is
      # rejected and unicast playback falls back to the ordinary LAN route.
      ip -4 route replace 10.0.0.0/8 via "$router" dev "$interface" onlink metric 50 || true
    fi
    if [ -n "${{router:-}}" ]; then
      # UIOS uses public-addressed EPG/media servers on the IPTV access port.
      # Install only captured /32 destinations; preserve the household default.
      for server in {" ".join(unicast_hosts)}; do
        ip -4 route replace "$server/32" via "${{router%% *}}" dev "$interface" onlink metric 50 || true
      done
    fi
    echo "$(date '+%F %T') udhcpc hook_stage=bound_configured" >> "$LOG"
    ;;
esac
exit 0
"""

    def status(self, interface: str, auth_info: dict[str, Any] | None = None) -> dict[str, Any]:
        iface = _valid_iface(interface)
        snap = self.snapshot(iface)
        tools = {
            "ip": bool(shutil.which("ip")),
            "udhcpc": bool(shutil.which("udhcpc")),
        }
        caps = {
            "root": os.geteuid() == 0 if hasattr(os, "geteuid") else False,
            "net_admin_hint": self._capability_enabled(12),
            "net_raw_hint": self._capability_enabled(13),
        }
        # Create once; status refreshes must preserve the pre-auth/imported point.
        with self._backup_lock:
            bk_data = self._backup_data()
            iface_entry = bk_data["interfaces"].setdefault(iface, {"history": []})
            if "initial" not in iface_entry:
                iface_entry["initial"] = snap
                self._write_backup_data(bk_data)
        auth = auth_info or {}
        has_auth = bool(auth.get("mac") and auth.get("hostname") and auth.get("vendor_class"))
        has_iptv_ip = bool(_usable_ipv4_addresses(snap))
        return {
            "interface": iface,
            "snapshot": snap,
            "tools": tools,
            "caps": caps,
            "auth_ready": has_auth,
            "has_iptv_ip": has_iptv_ip,
            "backup": self.backup_summary(iface),
        }

    def _capability_enabled(self, cap_number: int) -> bool:
        try:
            text = Path("/proc/self/status").read_text(encoding="utf-8", errors="replace")
            match = re.search(r"^CapEff:\s*([0-9a-fA-F]+)$", text, re.MULTILINE)
            if not match:
                return False
            value = int(match.group(1), 16)
            return bool(value & (1 << cap_number))
        except Exception:
            return False

    def apply(self, data: dict[str, Any], auth_info: dict[str, Any] | None = None) -> dict[str, Any]:
        if data.get("confirmed") is not True:
            raise ValueError("请在页面完成两次确认后再执行")
        p = self._payload(data, auth_info)
        iface = p["interface"]
        if not self._interface_exists(iface):
            raise ValueError(f"接口不存在：{iface}")
        if not shutil.which("udhcpc"):
            raise RuntimeError("容器内未找到 udhcpc，无法执行一键认证")

        self._ensure_backup(iface)
        hook_content = self._udhcpc_hook_content(iface, p["route_mode"], p["unicast_hosts"])
        hook_path = self.data_dir / f"iptv-auth-{iface}.udhcpc.sh"
        hook_path.write_text(hook_content, encoding="utf-8")
        hook_path.chmod(0o700)

        steps: list[dict[str, Any]] = []

        def run_step(cmd: Sequence[str], timeout: int = 12, check: bool = True) -> None:
            res = _run(cmd, timeout=timeout, check=False)
            steps.append(res)
            if check and res["returncode"] != 0:
                raise RuntimeError(res["stderr"] or res["stdout"] or f"命令执行失败：{res['cmd']}")

        pid_path = self.data_dir / f"iptv-auth-{iface}.pid"
        if pid_path.exists():
            try:
                pid = int(pid_path.read_text(encoding="utf-8").strip())
                run_step(["kill", str(pid)], timeout=3, check=False)
            except Exception:
                pass

        run_step(["ip", "-4", "addr", "flush", "dev", iface], check=False)
        run_step(["ip", "link", "set", "dev", iface, "down"])
        run_step(["ip", "link", "set", "dev", iface, "address", p["mac"]])
        run_step(["ip", "link", "set", "dev", iface, "up"])

        suppress_default_clientid = bool(p["client_id"])
        dhcp_opts = [
            "-i", iface,
            *(["-C"] if suppress_default_clientid else []),
            "-s", str(hook_path),
            "-p", str(pid_path),
            "-x", f"hostname:{p['hostname']}",
            "-x", f"0x3c:{p['vendor_class_colon']}",
        ]
        if p["client_id"]:
            dhcp_opts.extend(["-x", f"0x3d:{_colon_hex(p['client_id'])}"])
        if p["requested_ip"]:
            dhcp_opts.extend(["-r", p["requested_ip"]])

        # Start one long-lived DHCP client.  The old two-phase flow first
        # acquired a lease and then started a second client for renewal; that
        # second client emitted ``deconfig`` and flushed the working address.
        # Keep one foreground client in a detached session and wait only until
        # its hook has installed an IPv4 lease.
        dhcp_cmd = ["udhcpc", "-f", "-n", "-t", "4", "-T", "3"] + dhcp_opts
        try:
            dhcp_proc = subprocess.Popen(
                dhcp_cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        except OSError as exc:
            raise RuntimeError(f"启动 DHCP 客户端失败：{exc}") from exc
        steps.append({
            "cmd": "udhcpc <已脱敏 DHCP 认证参数>",
            "returncode": 0,
            "stdout": "",
            "stderr": "",
            "pid": dhcp_proc.pid,
        })
        deadline = time.monotonic() + 35
        lease_ready = False
        while time.monotonic() < deadline:
            snap = self.snapshot(iface)
            if _usable_ipv4_addresses(snap):
                lease_ready = True
                break
            if dhcp_proc.poll() is not None:
                break
            time.sleep(0.5)
        if not lease_ready:
            if dhcp_proc.poll() is None:
                try:
                    dhcp_proc.terminate()
                except OSError:
                    pass
            raise RuntimeError("IPTV DHCP 认证未在 35 秒内取得可用 IPv4 租约")

        # Belt-and-suspenders: explicitly set multicast route after udhcpc.
        # The udhcpc hook does this too, but runs in a subprocess and may race
        # with the snapshot; doing it here ensures the route is present.
        if p["route_mode"] in {"multicast", "iptv_private"}:
            run_step(["ip", "-4", "route", "replace", "224.0.0.0/4", "dev", iface], check=False)
        if p["route_mode"] == "iptv_private":
            snap_for_gw = self.snapshot(iface)
            gw = p.get("gateway") or next(
                (r.get("gateway") for r in snap_for_gw.get("routes", []) if r.get("gateway")),
                "",
            )
            if gw:
                run_step([
                    "ip", "-4", "route", "replace", "10.0.0.0/8", "via", gw,
                    "dev", iface, "onlink", "metric", "50",
                ], check=False)

        if p["unicast_hosts"]:
            snap_for_gw = self.snapshot(iface)
            gateway = p.get("gateway") or next((r.get("gateway") for r in snap_for_gw.get("routes", []) if r.get("gateway")), "")
            if not gateway:
                raise RuntimeError("未取得 IPTV 网关，无法添加回看服务器路由")
            for server in p["unicast_hosts"]:
                run_step(["ip", "-4", "route", "replace", f"{server}/32", "via", gateway,
                          "dev", iface, "onlink", "metric", "50"])
        snap = self.snapshot(iface)
        with self._backup_lock:
            data_store = self._backup_data()
            entry = data_store["interfaces"].setdefault(iface, {"history": []})
            entry["last_apply"] = {"created_at": time.time(), "payload": p, "snapshot": snap}
            self._write_backup_data(data_store)
        self.logger.warning(f"实验性 IPTV 认证已执行：接口={iface}，MAC={p['mac']}，route_mode={p['route_mode']}")
        return {"interface": iface, "payload": p, "snapshot": snap, "steps": steps, "backup": self.backup_summary(iface)}

    def restore(self, data: dict[str, Any]) -> dict[str, Any]:
        if data.get("confirmed") is not True:
            raise ValueError("请在页面完成两次确认后再恢复")
        iface = _valid_iface(data.get("interface") or "")
        entry = self._backup_data().get("interfaces", {}).get(iface) or {}
        initial, repaired_legacy_backup = self._restore_point(entry)
        if not initial:
            raise ValueError("没有可恢复的初始备份")
        if not self._interface_exists(iface):
            raise ValueError(f"接口不存在：{iface}")

        steps: list[dict[str, Any]] = []

        def run_step(cmd: Sequence[str], timeout: int = 12, check: bool = True) -> None:
            res = _run(cmd, timeout=timeout, check=False)
            steps.append(res)
            if check and res["returncode"] != 0:
                raise RuntimeError(res["stderr"] or res["stdout"] or f"命令执行失败：{res['cmd']}")

        pid_path = self.data_dir / f"iptv-auth-{iface}.pid"
        if pid_path.exists():
            try:
                pid = int(pid_path.read_text(encoding="utf-8").strip())
                run_step(["kill", str(pid)], timeout=3, check=False)
            except Exception:
                pass

        run_step(["ip", "-4", "addr", "flush", "dev", iface], check=False)
        run_step(["ip", "-4", "route", "flush", "dev", iface], check=False)
        run_step(["ip", "link", "set", "dev", iface, "down"])
        if initial.get("mac"):
            run_step(["ip", "link", "set", "dev", iface, "address", str(initial["mac"])])
        run_step(["ip", "link", "set", "dev", iface, "up"])

        for item in initial.get("ipv4") or []:
            local = item.get("local")
            prefix = item.get("prefixlen")
            if not local or prefix is None:
                continue
            cmd = ["ip", "-4", "addr", "add", f"{local}/{prefix}"]
            if item.get("broadcast"):
                cmd.extend(["broadcast", str(item["broadcast"])])
            cmd.extend(["dev", iface])
            run_step(cmd, check=False)

        for route in initial.get("routes") or []:
            dst = str(route.get("dst") or "default")
            cmd = ["ip", "-4", "route", "replace", dst]
            if route.get("gateway"):
                cmd.extend(["via", str(route["gateway"])])
            cmd.extend(["dev", iface])
            if route.get("prefsrc"):
                cmd.extend(["src", str(route["prefsrc"])])
            if route.get("metric") is not None:
                cmd.extend(["metric", str(route["metric"])])
            run_step(cmd, check=False)

        if str(initial.get("operstate", "")).upper() == "DOWN":
            run_step(["ip", "link", "set", "dev", iface, "down"], check=False)

        dhcp_triggered = False
        if not list(initial.get("ipv4") or []) and shutil.which("udhcpc"):
            # Initial snapshot had no IPv4 (captured before normal DHCP ran).
            # Run plain DHCP to restore normal LAN connectivity after restore.
            run_step(["udhcpc", "-q", "-n", "-t", "4", "-T", "3", "-i", iface], timeout=35, check=False)
            dhcp_triggered = True

        snap = self.snapshot(iface)
        expected_mac = str(initial.get("mac") or "").lower()
        actual_mac = str(snap.get("mac") or "").lower()
        if expected_mac and actual_mac != expected_mac:
            raise RuntimeError(
                f"MAC 恢复验证失败：期望 {expected_mac}，实际 {actual_mac or '未读取到'}"
            )
        if repaired_legacy_backup:
            with self._backup_lock:
                raw = self._backup_data()
                saved_entry = raw["interfaces"].setdefault(iface, {"history": []})
                previous_initial = saved_entry.get("initial")
                saved_entry["initial"] = initial
                saved_entry.setdefault("history", []).append({
                    "kind": "repair_initial_from_pre_apply",
                    "created_at": time.time(),
                    "previous_initial": previous_initial,
                })
                self._write_backup_data(raw)
        self.logger.warning(f"IPTV 认证恢复已执行：接口={iface}，恢复到初始备份，DHCP补救={'是' if dhcp_triggered else '否'}")
        return {"interface": iface, "snapshot": snap, "steps": steps, "backup": self.backup_summary(iface),
                "dhcp_triggered": dhcp_triggered, "legacy_backup_repaired": repaired_legacy_backup}

    def backup_export(self, iface: str) -> dict[str, Any]:
        entry = self._backup_data().get("interfaces", {}).get(iface) or {}
        initial = entry.get("initial")
        if not initial:
            raise ValueError(f"接口 {iface} 尚无初始备份，请先刷新状态以创建备份。")
        return {
            "_app_version": APP_VERSION,
            "_exported_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "interface": iface,
            "initial": initial,
        }

    def backup_import(self, data: dict[str, Any]) -> dict[str, Any]:
        iface = str(data.get("interface") or "").strip()
        initial = data.get("initial")
        if not iface or not isinstance(initial, dict):
            raise ValueError("备份文件格式无效，需包含 interface 和 initial 字段。")
        auth_interfaces({"interfaces": {iface: {"initial": initial}}})
        with self._backup_lock:
            raw = self._backup_data()
            if iface in raw["interfaces"] and data.get("overwrite_auth_backups") is not True:
                raise FileExistsError("已有同名接口快照，请明确确认覆盖")
            entry = raw["interfaces"].setdefault(iface, {"history": []})
            entry["initial"] = initial
            self._write_backup_data(raw)
        self.logger.info(f"IPTV 认证备份已导入：接口={iface}")
        no_ipv4 = not list(initial.get("ipv4") or [])
        return {"interface": iface, "saved": True, "warn_no_ipv4": no_ipv4}

    def egress_bpf_status(self, interface: str) -> dict[str, Any]:
        """Inspect TC/XDP state that may block IGMP on the selected IPTV port."""
        iface = _valid_iface(interface)
        if not self._interface_exists(iface):
            raise ValueError(f"接口不存在：{iface}")

        tools = {
            "ip": bool(shutil.which("ip")),
            "tc": bool(shutil.which("tc")),
        }
        link = _run(["ip", "-details", "link", "show", "dev", iface], timeout=5, check=False) if tools["ip"] else {
            "returncode": 127, "stdout": "", "stderr": "缺少 ip 命令", "cmd": "ip -details link show",
        }
        qdisc = _run(["tc", "-s", "qdisc", "show", "dev", iface], timeout=5, check=False) if tools["tc"] else {
            "returncode": 127, "stdout": "", "stderr": "缺少 tc 命令", "cmd": "tc -s qdisc show",
        }
        egress = _run(["tc", "-s", "filter", "show", "dev", iface, "egress"], timeout=5, check=False) if tools["tc"] else {
            "returncode": 127, "stdout": "", "stderr": "缺少 tc 命令", "cmd": "tc -s filter show",
        }

        link_text = link.get("stdout", "")
        qdisc_text = qdisc.get("stdout", "")
        egress_text = egress.get("stdout", "")
        drop_match = re.search(r"qdisc\s+clsact\b.*?\n\s*Sent\b.*?\(dropped\s+(\d+),", qdisc_text, re.DOTALL)
        clsact_dropped = int(drop_match.group(1)) if drop_match else 0
        pref_match = re.search(r"\bpref\s+(\d+)\b.*?\bbpf\b", egress_text, re.IGNORECASE | re.DOTALL)
        pref = pref_match.group(1) if pref_match else ""
        egress_bpf_present = bool(re.search(r"\bbpf\b", egress_text, re.IGNORECASE))
        handle_egress_present = "handle_egress" in egress_text
        suspected = bool(egress_bpf_present and (clsact_dropped > 0 or handle_egress_present))
        return {
            "interface": iface,
            "tools": tools,
            "xdp_present": "prog/xdp" in link_text,
            "clsact_present": "qdisc clsact" in qdisc_text,
            "clsact_dropped": clsact_dropped,
            "egress_bpf_present": egress_bpf_present,
            "handle_egress_present": handle_egress_present,
            "egress_pref": pref or "49152",
            "suspected_igmp_block": suspected,
            "command_preview": f"tc filter del dev {iface} egress protocol all pref {pref or '49152'}",
            "link": link,
            "qdisc": qdisc,
            "egress": egress,
        }

    def clear_egress_bpf(self, data: dict[str, Any]) -> dict[str, Any]:
        """Temporarily remove the selected interface's egress BPF filter."""
        if data.get("confirmed") is not True:
            raise ValueError("请在页面完成两次确认后再解除")
        iface = _valid_iface(data.get("interface") or "")
        before = self.egress_bpf_status(iface)
        if not before["tools"]["tc"]:
            raise RuntimeError("缺少 tc 命令，无法检查或解除 egress BPF")

        fix_dir = self.data_dir / "network-fixes"
        fix_dir.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime())
        backup_path = fix_dir / f"{iface}-egress-bpf-{stamp}.json"
        _atomic_dump_json(backup_path, {
            "created_at": time.time(),
            "interface": iface,
            "kind": "pre_clear_egress_bpf",
            "before": before,
        })

        pref = str(before.get("egress_pref") or "49152")
        steps: list[dict[str, Any]] = []
        delete_cmd = ["tc", "filter", "del", "dev", iface, "egress", "protocol", "all", "pref", pref]
        result = _run(delete_cmd, timeout=8, check=False)
        steps.append(result)
        if result["returncode"] != 0:
            fallback_cmd = ["tc", "filter", "del", "dev", iface, "egress", "pref", pref]
            result = _run(fallback_cmd, timeout=8, check=False)
            steps.append(result)

        after = self.egress_bpf_status(iface)
        changed = bool(before.get("egress_bpf_present") and not after.get("egress_bpf_present"))
        if before.get("egress_bpf_present") and after.get("egress_bpf_present"):
            last = steps[-1]
            raise RuntimeError(last.get("stderr") or last.get("stdout") or "解除 egress BPF 失败")

        _atomic_dump_json(backup_path, {
            "created_at": time.time(),
            "interface": iface,
            "kind": "clear_egress_bpf",
            "before": before,
            "after": after,
            "steps": steps,
            "changed": changed,
        })
        self.logger.warning(f"已临时解除选定接口 egress BPF：接口={iface}，备份={backup_path}")
        return {
            "interface": iface,
            "changed": changed,
            "backup_path": str(backup_path),
            "before": before,
            "after": after,
            "steps": steps,
        }

    def egress_bpf_watch_status(self) -> dict[str, Any]:
        with self._watch_lock:
            runtime = dict(self._watch_runtime)
        return {
            "config": self._bpf_watch_config(),
            "runtime": runtime,
        }

    def configure_egress_bpf_watch(self, data: dict[str, Any]) -> dict[str, Any]:
        enabled = bool(data.get("enabled"))
        raw_iface = str(data.get("interface") or "").strip()
        if raw_iface:
            iface = _valid_iface(raw_iface)
        elif enabled:
            raise ValueError("请先选择 IPTV 上游接口")
        else:
            iface = str(self._bpf_watch_config().get("interface") or "")
        try:
            interval = int(data.get("interval_seconds") or 30)
        except (TypeError, ValueError):
            raise ValueError("检测间隔必须是数字")
        interval = max(10, min(3600, interval))
        if enabled:
            if data.get("confirmed") is not True:
                raise ValueError("请在页面完成两次确认后再开启自动修复")
            if not self._interface_exists(iface):
                raise ValueError(f"接口不存在：{iface}")
        self._write_bpf_watch_config({
            "enabled": enabled,
            "interface": iface,
            "interval_seconds": interval,
        })
        with self._watch_lock:
            self._watch_runtime["last_error"] = ""
        self.logger.warning(
            f"egress BPF 自动修复已{'开启' if enabled else '关闭'}：接口={iface}，间隔={interval}秒"
        )
        return self.egress_bpf_watch_status()

    def _egress_bpf_watch_tick(self, iface: str) -> dict[str, Any]:
        status = self.egress_bpf_status(iface)
        result: dict[str, Any] | None = None
        if status.get("suspected_igmp_block"):
            result = self.clear_egress_bpf({
                "interface": iface,
                "confirmed": True,
            })
        with self._watch_lock:
            self._watch_runtime["check_count"] += 1
            self._watch_runtime["last_checked_at"] = time.time()
            self._watch_runtime["last_status"] = status
            self._watch_runtime["last_error"] = ""
            if result:
                self._watch_runtime["last_result"] = result
                if result.get("changed"):
                    self._watch_runtime["fix_count"] += 1
                    self._watch_runtime["last_action_at"] = time.time()
        return {"status": status, "result": result}

    def start_egress_bpf_watchdog(self) -> None:
        with self._watch_lock:
            if self._watch_thread and self._watch_thread.is_alive():
                return
            self._watch_stop.clear()
            self._watch_runtime["running"] = True
            self._watch_thread = threading.Thread(
                target=self._egress_bpf_watch_loop,
                daemon=True,
                name="egress-bpf-watchdog",
            )
            self._watch_thread.start()

    def _egress_bpf_watch_loop(self) -> None:
        last_run = 0.0
        while not self._watch_stop.is_set():
            try:
                cfg = self._bpf_watch_config()
                if cfg.get("enabled") and cfg.get("interface"):
                    now = time.time()
                    interval = int(cfg.get("interval_seconds") or 30)
                    if now - last_run >= interval:
                        last_run = now
                        self._egress_bpf_watch_tick(str(cfg["interface"]))
                else:
                    last_run = 0.0
            except Exception as exc:
                with self._watch_lock:
                    self._watch_runtime["last_checked_at"] = time.time()
                    self._watch_runtime["last_error"] = str(exc)
                self.logger.warning(f"egress BPF 自动修复检测失败：{exc}")
            self._watch_stop.wait(2)

    def stop_egress_bpf_watchdog(self) -> None:
        self._watch_stop.set()
        with self._watch_lock:
            self._watch_runtime["running"] = False
