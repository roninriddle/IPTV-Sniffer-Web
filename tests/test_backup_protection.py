"""Local, synthetic regression cases for management and restore boundaries."""
import io
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

import app as a
from services.storage_service import StbTokenStore
from test_regression_v134 import isolated


@pytest.fixture
def client(isolated, monkeypatch, tmp_path):
    auth = tmp_path / "interfaces.json"
    tokens = StbTokenStore(tmp_path / "tokens.json")
    monkeypatch.setattr(a.iptv_auth_service, "backup_path", auth)
    monkeypatch.setattr(a, "token_store", tokens)
    monkeypatch.setattr(a, "stb_discovery_service", SimpleNamespace(archive_dir=tmp_path / "archive"))
    monkeypatch.setattr(a, "_BACKUP_FILES", [
        *a._BACKUP_FILES, ("iptv_auth_backups", auth), ("stb_token", tokens.path),
        ("operator_channels", a.operator_channel_store.path),
    ])
    return isolated


def put_snapshot(name):
    return {"initial": {"label": name}, "history": [{"label": "earlier"}]}


def test_merge_different_interface_preserves_history_and_requires_real_confirmation(client):
    path = a.iptv_auth_service.backup_path
    original = {"interfaces": {"a": put_snapshot("old")}, "metadata": {"v": 1}}
    path.write_text(json.dumps(original))
    incoming = {"interface": "b", "initial": {"label": "new"}}
    body = {"backup": incoming, "modules": ["iptv_auth_backups"]}
    assert client.post("/api/backup/inspect", json=body).json["data"]["auth_conflicts"] == []
    assert client.post("/api/backup/import", json=body).status_code == 200
    both = json.loads(path.read_bytes())
    assert both["interfaces"]["a"] == original["interfaces"]["a"]
    assert both["interfaces"]["b"]["initial"] == incoming["initial"]
    assert both["metadata"] == original["metadata"]
    incoming["interface"] = "a"
    for flag in (False, "false", 1):
        body["overwrite_auth_backups"] = flag
        assert client.post("/api/backup/import", json=body).status_code == 409
    assert client.post("/api/iptv-auth/backup-import", json=incoming).status_code == 409
    assert json.loads(path.read_bytes()) == both
    body.update(overwrite_auth_backups=True, confirmed_interfaces=["b"])
    assert client.post("/api/backup/import", json=body).status_code == 409
    body.update(confirmed_interfaces=["a"])
    assert client.post("/api/backup/import", json=body).status_code == 200
    both["interfaces"]["a"]["initial"] = incoming["initial"]
    assert json.loads(path.read_bytes()) == both


@pytest.mark.parametrize("bad", [None, [], {"a": {}}, {"a": {"initial": {}}}, {"a": {"initial": 1}}])
def test_bad_interface_module_is_rejected_before_any_writes(client, bad):
    before = a.settings_store.path.read_bytes()
    response = client.post("/api/backup/import", json={
        "modules": ["settings", "iptv_auth_backups"],
        "backup": {"settings": {"http_port": 5141}, "iptv_auth_backups": {"interfaces": bad}},
    })
    assert response.status_code == 400
    assert a.settings_store.path.read_bytes() == before
    assert not a.iptv_auth_service.backup_path.exists()


def test_empty_and_damaged_interface_stores(client):
    path = a.iptv_auth_service.backup_path
    path.write_text(json.dumps({"interfaces": {"a": put_snapshot("old")}}))
    body = {"backup": {"iptv_auth_backups": {"interfaces": {}}}, "modules": ["iptv_auth_backups"]}
    assert client.post("/api/backup/import", json=body).status_code == 200
    assert json.loads(path.read_text())["interfaces"]["a"] == put_snapshot("old")
    path.write_bytes(b"broken")
    assert client.post("/api/backup/import", json=body).status_code == 500
    assert path.read_bytes() == b"broken"


def test_zip_conflict_requires_exact_selection_and_preserves_other_interfaces(client):
    path = a.iptv_auth_service.backup_path
    path.write_text(json.dumps({"interfaces": {"a": put_snapshot("new"), "c": put_snapshot("c")}}))
    package = client.post("/api/backup/disaster-export", json={
        "confirmed": True, "modules": ["iptv_auth_backups", "settings"]})
    assert package.status_code == 200
    blob = package.get_data()
    package.close()
    a.settings_store.save({"http_port": 5151})
    path.write_text(json.dumps({"interfaces": {"a": put_snapshot("old"), "b": put_snapshot("b")}}))
    before = path.read_bytes()
    def restore(names):
        return client.post("/api/backup/disaster-import", data={
            "file": (io.BytesIO(blob), "test.zip"), "confirmed": "true", "confirmed_interfaces": names})
    for names in ([], ["c"]):
        resp = restore(names)
        assert resp.status_code == 409 and resp.json["auth_conflicts"] == ["a"]
        assert path.read_bytes() == before
        assert a.settings_store.load()["http_port"] == 5151
    assert restore(["a"]).status_code == 200
    assert json.loads(path.read_text())["interfaces"] == {
        "a": put_snapshot("new"), "b": put_snapshot("b"), "c": put_snapshot("c")}
    assert not list(a.DATA_DIR.glob(".restore-*"))


def test_private_modules_opt_in_and_uios_never_exported(client):
    a.token_store.save_token({"token": "synthetic-marker"})
    a.token_store.save_uios_session({"endpoint": "https://test.invalid", "authorization": "uios-marker"})
    a.operator_channel_store.path.write_text(json.dumps({"x": {"backtv_url": "synthetic-marker"}}))
    a.iptv_auth_service.backup_path.write_text(json.dumps({"interfaces": {"a": put_snapshot("synthetic-marker")}}))
    default = client.get("/api/backup/export")
    assert default.status_code == 200 and not a._PRIVATE_MODULES.intersection(default.json)
    assert b"marker" not in default.data
    explicit = client.post("/api/backup/export", json={"modules": sorted(a._PRIVATE_MODULES)})
    assert explicit.status_code == 200 and a._PRIVATE_MODULES.issubset(explicit.json)
    assert b"synthetic-marker" in explicit.data and b"uios-marker" not in explicit.data
    assert client.post("/api/backup/import", json={"backup": {"stb_token": {}}}).status_code == 200
    assert a.token_store.load()["latest"]["token"] == "synthetic-marker"


@pytest.mark.parametrize("module", ["channels", "settings", "credentials"])
def test_broken_selected_module_aborts_json_and_zip(client, module):
    path = {"channels": a.channel_store.path, "settings": a.settings_store.path,
            "credentials": a.epg_key_store.path}[module]
    path.write_bytes(b"broken-synthetic-marker")
    for endpoint in ("export", "disaster-export"):
        res = client.post("/api/backup/" + endpoint, json={"modules": [module], "confirmed": True})
        assert res.status_code == 500 and not res.json["success"]
        assert b"synthetic-marker" not in res.data
    assert path.read_bytes() == b"broken-synthetic-marker"
    assert not list(a.DATA_DIR.glob(".iptv-disaster-*"))


@pytest.mark.parametrize("fail", [False, True])
def test_clear_includes_session_keeps_pcaps_and_rolls_back_on_error(client, monkeypatch, fail):
    a.token_store.save_uios_session({"endpoint": "https://test.invalid", "authorization": "synthetic"})
    a.epg_key_store.set_epg_key("synthetic")
    pcap = a.DATA_DIR / "keep.pcap"
    pcap.write_bytes(b"sample")
    paths = [a.settings_store.path, a.epg_key_store.path, a.token_store.uios_session_path]
    before = {p: p.read_bytes() for p in paths}
    unlink = Path.unlink
    def maybe_fail(self, *args, **kwargs):
        if fail and self == paths[-1]:
            raise OSError("synthetic")
        return unlink(self, *args, **kwargs)
    monkeypatch.setattr(Path, "unlink", maybe_fail)
    response = client.post("/api/backup/clear-all", json={"confirmed": True})
    assert response.status_code == (500 if fail else 200)
    if fail:
        assert all(p.read_bytes() == original for p, original in before.items())
    else:
        assert all(not p.exists() for p in paths)
        assert not client.get("/api/settings").json["data"]["catchup_auth"]["session_saved"]
    assert pcap.read_bytes() == b"sample"
    assert not list(a.DATA_DIR.glob(".restore-*"))


def test_commit_failure_redacts_body_and_rolls_back(client, monkeypatch):
    before = a.settings_store.path.read_bytes()
    original = os.replace
    failures = []
    def replace(src, dst):
        if Path(dst) == a.settings_store.path and Path(src).name.startswith("new-"):
            failures.append(True)
            raise OSError("sensitive-marker")
        return original(src, dst)
    monkeypatch.setattr(os, "replace", replace)
    response = client.post("/api/backup/import", json={
        "modules": ["credentials", "channels"],
        "backup": {"credentials": {"iptv_password": "sensitive-marker"}, "channels": {"x": {}}}})
    assert failures == [True] and response.status_code == 500
    assert b"sensitive-marker" not in response.data
    assert a.settings_store.path.read_bytes() == before and not a.channel_store.path.exists()


@pytest.mark.parametrize("address", [
    "192.168.3.55", "10.3.20.4", "172.16.0.10", "172.31.255.254",
    "::ffff:192.168.10.4", "fd00::15", "fe80::42",
])
def test_lan_management_optional_password(client, tmp_path, monkeypatch, address):
    base = "http://nas.local:8787"
    lan = {"base_url": base, "environ_overrides": {"REMOTE_ADDR": address}}
    monkeypatch.setitem(a.app.config, "ADMIN_PASSWORD_FILE", "")
    assert client.get("/", **lan).status_code == 200
    assert client.get("/api/settings", **lan).status_code == 200
    assert client.post("/api/backup/export", headers={"Origin": base},
                       json={"modules": ["settings"]}, **lan).status_code == 200
    assert client.post("/api/backup/clear-all", headers={"Origin": "http://external.invalid"},
                       json={"confirmed": True}, **lan).status_code == 403
    for header in ("Forwarded", "X-Forwarded-For", "X-Real-IP"):
        assert client.get("/api/settings", headers={header: "10.0.0.2"}, **lan).status_code == 403
    path = tmp_path / "admin"
    path.write_text("synthetic-password\n")
    monkeypatch.setitem(a.app.config, "ADMIN_PASSWORD_FILE", str(path))
    assert client.get("/api/settings", **lan).status_code == 401
    assert client.get("/api/settings", auth=("admin", "synthetic-password"), **lan).status_code == 200
    assert client.get("/playlist.m3u", **lan).status_code == 200


def test_non_lan_management_closed_by_default_and_public_player_unchanged(client, tmp_path, monkeypatch):
    remote = {"environ_overrides": {"REMOTE_ADDR": "192.0.2.42"}}
    monkeypatch.setitem(a.app.config, "ADMIN_PASSWORD_FILE", "")
    for address in ("172.15.255.255", "172.32.0.1", "2001:db8::1", "::ffff:192.0.2.7", ""):
        assert client.get("/api/settings", environ_overrides={"REMOTE_ADDR": address}).status_code == 403
    for url in ("/", "/api/settings", "/api/backup/export", "/api/stb-token", "/api/logs"):
        assert client.get(url, **remote).status_code == 403
    assert client.get("/api/settings", base_url="http://not-local.invalid").status_code == 403
    assert client.get("/api/settings", headers={"X-Forwarded-For": "192.0.2.42"}).status_code == 403
    assert client.post("/api/backup/clear-all", json={"confirmed": True}, **remote).status_code == 403
    assert client.post("/api/backup/clear-all", json={"confirmed": True},
                       headers={"Origin": "http://elsewhere.invalid"}).status_code == 403
    path = tmp_path / "admin"
    monkeypatch.setitem(a.app.config, "ADMIN_PASSWORD_FILE", str(path))
    assert client.get("/api/settings", **remote).status_code == 503
    path.write_text("synthetic-password\n")
    assert client.get("/api/settings", **remote).status_code == 401
    assert client.get("/api/settings", auth=("admin", "incorrect"), **remote).status_code == 401
    assert client.get("/api/settings", auth=("admin", "synthetic-password"), **remote).status_code == 200
    assert client.get("/playlist.m3u", **remote).status_code == 200
    assert a.settings_store.path.exists()


def test_partial_local_state_survives_legacy_merge_but_cannot_replace_initial(client):
    path = a.iptv_auth_service.backup_path
    history_only = {"last_apply": {"snapshot": {"label": "legacy"}}}
    path.write_text(json.dumps({"interfaces": {"a": history_only}}))
    legacy = {"interface": "b", "initial": {"interface": "b"}}
    response = client.post("/api/backup/import", json={"backup": legacy})
    assert response.status_code == 200
    snapshots = json.loads(path.read_text())["interfaces"]
    assert snapshots["a"] == history_only and snapshots["b"]["initial"] == legacy["initial"]
    assert client.post("/api/backup/import", json=legacy).status_code == 409
    before = path.read_bytes()
    for bad in (history_only, {"initial": {"interface": "c"}}, {"initial": {"ipv4": 5}}):
        response = client.post("/api/backup/import", json={
            "backup": {"iptv_auth_backups": {"interfaces": {"a": bad}}},
            "overwrite_auth_backups": True, "modules": ["iptv_auth_backups"]})
        assert response.status_code == 400
        assert path.read_bytes() == before


def test_zip_never_overwrites_pcap_created_after_inspection(client, monkeypatch):
    archive = a.stb_discovery_service.archive_dir
    archive.mkdir()
    pcap = archive / "stb-boot-archive.pcap"
    pcap.write_bytes(b"original")
    package = client.post("/api/backup/disaster-export", json={
        "confirmed": True, "modules": ["settings", "pcap_archives"]})
    assert package.status_code == 200
    data = package.data
    package.close()
    pcap.unlink()
    a.settings_store.save({"http_port": 6001})
    real_link = os.link
    def race(stage, target, *args, **kwargs):
        assert target == pcap
        target.write_bytes(b"concurrent")
        return real_link(stage, target, *args, **kwargs)
    monkeypatch.setattr(os, "link", race)
    restored = client.post("/api/backup/disaster-import", data={
        "confirmed": "true", "file": (io.BytesIO(data), "test.zip")})
    assert restored.status_code == 409
    assert pcap.read_bytes() == b"concurrent"
    assert a.settings_store.load()["http_port"] == 6001


def test_export_fails_closed_on_linked_archives(client):
    archive = a.stb_discovery_service.archive_dir
    archive.mkdir()
    (archive / "stb-boot-linked.pcap").symlink_to(a.settings_store.path)
    res = client.post("/api/backup/disaster-export", json={
        "confirmed": True, "modules": ["pcap_archives"]})
    assert res.status_code == 400 and not list(a.DATA_DIR.glob(".iptv-disaster-*"))


def test_authenticated_proxy_preserves_host_and_origin(client, monkeypatch):
    path = a.DATA_DIR / "admin"
    path.write_text("synthetic-password")
    monkeypatch.setitem(a.app.config, "ADMIN_PASSWORD_FILE", str(path))
    args = {"base_url": "http://tv.example.invalid", "auth": ("admin", "synthetic-password"),
            "json": {"modules": ["settings"]}}
    for origin, expected in [("https://tv.example.invalid", 200), ("https://other.invalid", 403)]:
        response = client.post("/api/backup/export", **args, headers={"Origin": origin})
        assert response.status_code == expected
