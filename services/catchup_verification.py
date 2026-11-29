"""Bounded media decoding and local evidence for the catch-up player."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import subprocess
import threading
from datetime import datetime, timezone
from urllib.parse import urlsplit

from services.storage_service import _atomic_dump_json, _safe_load_json


SAMPLE_BYTES = 16 * 1024 * 1024
SAMPLE_SECONDS = 6


def playseek_for(start, end):
    return "-".join(datetime.fromtimestamp(value, timezone.utc).strftime("%Y%m%d%H%M%S")
                    for value in (start, end))


def verify_frames(sample):
    """Decode video and audio independently so one can finish before the other."""
    try:
        video = _decode_frame(sample, ["-map", "0:v:0", "-frames:v", "1", "-vf", "scale=32:32", "-threads:v", "1"], 6)
    except FileNotFoundError:
        return False, False, "ffmpeg_unavailable"
    except subprocess.TimeoutExpired:
        return False, False, "decode_timeout"
    try:
        audio = _decode_frame(sample, ["-map", "0:a:0", "-frames:a", "1"], 3)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        audio = False
    return video, audio, "" if video else "no_decoded_video"


def _decode_frame(sample, options, timeout):
    proc = subprocess.run([
        "ffmpeg", "-nostdin", "-loglevel", "error", "-protocol_whitelist", "pipe",
        "-f", "mpegts", "-threads", "2", "-i", "pipe:0", *options, "-f", "framehash", "pipe:1",
    ], input=sample, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout, check=False)
    return bool(re.search(rb"^0,", proc.stdout, re.MULTILINE))


def route_interface(peer, local="", bound=""):
    """Read the kernel route for the observed connection without changing it."""
    try:
        ip = ipaddress.ip_address(peer)
        command = ["ip", "-j", f"-{ip.version}", "route", "get", str(ip)]
        if local:
            command.extend(("from", str(ipaddress.ip_address(local))))
        if bound:
            command.extend(("oif", bound))
        proc = subprocess.run(command, capture_output=True, check=True, timeout=1)
        routes = json.loads(proc.stdout)
        return str(routes[0].get("dev") or "") if routes else ""
    except (OSError, ValueError, subprocess.SubprocessError):
        return ""


def source_identity(entry, uios):
    row, operator = entry["row"], entry["operator"]
    try:
        parts = urlsplit(str(operator.get("backtv_url") or ""))
        endpoint = (parts.scheme, parts.hostname, parts.port, parts.path)
    except ValueError:
        endpoint = ()
    fields = (row.get("key"), endpoint, operator.get("channel_id"), bool(uios))
    return hashlib.sha256(repr(fields).encode()).hexdigest()[:24]


class CatchupVerificationStore:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()

    def load(self):
        data = _safe_load_json(self.path, {})
        return data if isinstance(data, dict) else {}

    def record(self, stable_id, identity, result):
        with self.lock:
            data = self.load()
            key = f"{stable_id}:{identity}"
            modes = data.get(key, {})
            modes[result["mode"]] = result
            data[key] = modes
            if len(data) > 2048:
                data = dict(sorted(data.items(), key=lambda entry: max(
                    result.get("checked_at", 0) for result in entry[1].values()), reverse=True)[:2048])
            _atomic_dump_json(self.path, data)
