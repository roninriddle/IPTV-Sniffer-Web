"""Validate a complete restore plan, then commit or roll back every file."""
import json
import os
import re
import stat
from pathlib import Path
import shutil
import tempfile
import threading

STORAGE_LOCK = threading.RLock()


class BackupReadError(Exception):
    """Existing state could not be read safely. Never substitute an empty module."""


class AuthConflict(Exception):
    def __init__(self, interfaces):
        self.interfaces = interfaces


def read_object(path, default=None):
    path = Path(path)
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return default
    except OSError:
        raise BackupReadError from None
    if not stat.S_ISREG(mode):
        raise BackupReadError
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        raise BackupReadError from None
    if not isinstance(value, dict):
        raise BackupReadError
    return value


def auth_interfaces(value, *, local=False):
    interfaces = value.get("interfaces") if isinstance(value, dict) else None
    if not isinstance(interfaces, dict):
        raise ValueError("接口快照格式无效")
    for iface, entry in interfaces.items():
        if (not re.fullmatch(r"[A-Za-z0-9_.:-]{1,48}", iface) or iface == "any"
                or not isinstance(entry, dict) or not isinstance(entry.get("history", []), list)
                or any(not isinstance(item, dict) for item in entry.get("history", []))):
            raise ValueError("接口快照标识、初始值或历史记录无效")
        if local and "initial" not in entry and isinstance(entry.get("last_apply"), dict):
            continue
        if not isinstance(entry.get("initial"), dict) or not entry["initial"]:
            raise ValueError("缺少有效的接口初始快照")
        initial = entry["initial"]
        if initial.get("interface", iface) != iface or any(
                not isinstance(initial.get(field, []), list) for field in ("ipv4", "routes")):
            raise ValueError("快照与接口不匹配或地址、路由格式无效")
    return interfaces


def read_auth_backup(path):
    data = read_object(path, {"interfaces": {}})
    try:
        auth_interfaces(data, local=True)
    except ValueError:
        raise BackupReadError from None
    return data


def merge_auth_backup(path, incoming, overwrite, confirmed):
    # Called under STORAGE_LOCK. Merge from the exact file we will replace,
    # even if an interface was added between the preview and final submission.
    current = read_auth_backup(path)
    interfaces = current["interfaces"]
    additions = auth_interfaces(incoming)
    conflicts = sorted(interfaces.keys() & additions.keys())
    if conflicts and (overwrite is not True or (confirmed is not None and confirmed != conflicts)):
        raise AuthConflict(conflicts)
    for iface, entry in additions.items():
        # A legacy single-interface backup only has an initial snapshot.
        interfaces[iface] = {**interfaces.get(iface, {}), **entry}
    return current, conflicts


def validate_modules(payload, known):
    version = payload.get("schema_version", payload.get("_version", 1))
    if type(version) is not int or version not in (1, 2):
        raise ValueError("不支持的备份 schema 版本")
    for key in set(known) | {"credentials"}:
        value = payload.get(key)
        if value is not None and not isinstance(value, dict):
            raise ValueError(f"备份模块 {key} 必须为对象")
    if payload.get("iptv_auth_backups") is not None:
        auth_interfaces(payload["iptv_auth_backups"])
    credentials = payload.get("credentials") or {}
    if any(not isinstance(v, str) for k, v in credentials.items() if k in {"iptv_password", "epg_des3_key"}):
        raise ValueError("凭据字段必须为字符串")
    subscription = payload.get("subscription_candidates") or {}
    ids = subscription.get("candidate_ids", [])
    if not isinstance(ids, list) or any(not isinstance(v, str) for v in ids):
        raise ValueError("订阅候选列表必须为字符串数组")
    for key in ("channels", "operator_channels", "discovered_channels", "fcc", "channel_snapshots"):
        if any(not isinstance(v, dict) for v in (payload.get(key) or {}).values()):
            raise ValueError(f"备份模块 {key} 的记录必须为对象")


class RestoreTransaction:
    """Stage alongside the destination volume; keep private originals on disk.

    Handles synchronous write failures. A failed rollback retains its journal
    for manual recovery; it is never silently reported as a successful import.
    """
    def __init__(self, root):
        root = Path(root)
        root.mkdir(parents=True, exist_ok=True)
        self.directory = Path(tempfile.mkdtemp(prefix=".restore-", dir=root))
        self.entries = {}
        self.create_only = set()

    def stage(self, target, content, *, create_only=False):
        target = Path(target)
        if target in self.entries:
            raise ValueError("备份包含重复写入目标")
        if create_only:
            self.create_only.add(target)
        staged = self.directory / f"new-{len(self.entries)}"
        with staged.open("xb") as out:
            os.chmod(staged, 0o600)
            if isinstance(content, bytes):
                out.write(content)
            else:
                shutil.copyfileobj(content, out, 1024*1024)
            out.flush()
            os.fsync(out.fileno())
        self.entries[target] = staged

    def stage_json(self, target, value):
        self.stage(target, (json.dumps(value, ensure_ascii=False, indent=2)+"\n").encode())

    def stage_delete(self, target):
        self.entries[Path(target)] = None

    def commit(self):
        originals, written = {}, []
        with STORAGE_LOCK:
            try:
                for index, target in enumerate(self.entries):
                    if target.is_symlink() or target.parent.resolve() != target.parent.absolute():
                        raise OSError("不允许修改符号链接")
                    if target.exists():
                        if target in self.create_only:
                            raise FileExistsError
                        original = self.directory / f"old-{index}"
                        shutil.copy2(target, original)
                        os.chmod(original, 0o600)
                        originals[target] = original
                    else:
                        originals[target] = None
                (self.directory / "journal.json").write_text(json.dumps(
                    {str(k): str(v) if v else None for k,v in originals.items()}))
                for target, staged in self.entries.items():
                    if staged is None:
                        if originals[target] is None:
                            continue
                        target.unlink()
                    else:
                        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                        if target in self.create_only:
                            os.link(staged, target)
                        else:
                            os.replace(staged, target)
                    written.append(target)
            except Exception:
                failures = []
                for target in reversed(written):
                    try:
                        if originals[target]:
                            os.replace(originals[target], target)
                        elif target in self.create_only and not self.entries[target].samefile(target):
                            raise OSError("目标已被替换")
                        else:
                            target.unlink(missing_ok=True)
                    except OSError:
                        failures.append(str(target))
                if failures:
                    raise RuntimeError(f"恢复失败且回滚未完成；保留恢复日志于 {self.directory}") from None
                shutil.rmtree(self.directory)
                raise
        shutil.rmtree(self.directory)

    def abort(self):
        shutil.rmtree(self.directory, ignore_errors=True)


def restore_modules(payload, selected_keys, *, files, root, settings_store, epg_key_store,
                    credential_keys, validate_settings, transaction=None,
                    overwrite_auth_backups=False, confirmed_interfaces=None):
    """Build one validated restore plan for JSON state and optional staged archives."""
    validate_modules(payload, [key for key, _ in files])
    tx = transaction or RestoreTransaction(root)
    restored, skipped, conflicts = [], [], []
    try:
        # Compose settings once so restoring public settings cannot erase secrets.
        settings = settings_store.load(strict=True) if {"settings", "credentials"}.intersection(selected_keys) else {}
        for key, path in files:
            if key not in selected_keys:
                continue
            value = payload.get(key)
            if value is None:
                skipped.append(key)
                continue
            if key == "settings":
                value = {k:v for k,v in value.items() if k not in credential_keys}
                validate_settings(value)
                settings.update(value)
            elif key == "iptv_auth_backups":
                merged, conflicts = merge_auth_backup(path, value, overwrite_auth_backups, confirmed_interfaces)
                tx.stage_json(path, merged)
            else:
                tx.stage_json(path, value)
            restored.append(key)
        if "credentials" in selected_keys:
            credentials = payload.get("credentials")
            if credentials is None:
                skipped.append("credentials")
            else:
                if "iptv_password" in credentials:
                    settings["iptv_password"] = credentials["iptv_password"]
                if "epg_des3_key" in credentials:
                    tx.stage_json(epg_key_store.path, {"epg_des3_key": credentials["epg_des3_key"].strip()})
                restored.append("credentials")
        if "settings" in restored or "credentials" in restored:
            tx.stage_json(settings_store.path, settings)
        tx.commit()
    except Exception:
        # commit preserves a journal when rollback itself fails.
        if not (tx.directory / "journal.json").exists():
            tx.abort()
        raise
    return restored, skipped, conflicts
