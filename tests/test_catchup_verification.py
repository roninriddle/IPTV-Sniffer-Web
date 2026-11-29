import json
import shutil
import subprocess
import time
from datetime import datetime, timezone

import pytest

import app as application
from services.catchup_verification import CatchupVerificationStore
from services.epg_service import EpgService
from services.media_task_service import MediaTaskManager
from services.rtsp_catchup_service import CombinedRtspUdpSession
from services.uios_catchup_service import LOCAL_TIME, UiosCatchupError, resolve_playback_url


def channel(name="频道 HD", channel_id="1", port=5000):
    row = {"key": f"239.1.1.1:{port}", "host": "239.1.1.1", "port": port, "name": name, "tvg_id": channel_id}
    operator = {"channel_id": channel_id, "backtv_url": "rtsp://192.0.2.1/live?token=fixture-secret"}
    return {"row": row, "operator": operator}


def test_recent_xmltv_can_select_a_completed_and_current_programme(tmp_path, monkeypatch):
    service = EpgService(None, tmp_path / "epg.json")
    xml = b'''<tv><programme channel="one" start="20261129180000 +0800" stop="20261129190000 +0800"><title>Completed</title></programme>
    <programme channel="one" start="20261129110000" stop="20261129120000"><title>Current</title></programme>
    <programme channel="one" start="invalid" stop="20261129120000"><title>Ignored</title></programme>
    <programme channel="other" start="20261129110000" stop="20261129120000"><title>Other</title></programme></tv>'''
    monkeypatch.setattr(service, "_fetch", lambda url: xml)
    now = int(datetime(2026, 11, 29, 11, 30, tzinfo=timezone.utc).timestamp())
    result = service.recent_programmes("https://example.invalid/epg.xml", {"one"}, now)
    assert [entry["title"] for entry in result["one"]] == ["Current", "Completed"]
    assert result["one"][1]["end"] < now < result["one"][0]["end"]
    assert "other" not in result


def test_uios_replay_probe_cannot_pass_through_a_timeshift_fallback():
    session = {"endpoint": "http://192.0.2.10/play", "schedule_base": "http://192.0.2.10", "authorization": "fixture"}
    requests = []

    def fetch(url, body=None, **kwargs):
        if "/schedules/" in url:
            return {"schedules": [{"starttime": "2026-11-29 17:00:00", "endtime": "2026-11-29 18:00:00", "code": "fixture-id"}]}
        requests.append(body["ContentType"])
        if body["ContentType"] == "lookback":
            return {"ResultCode": 404}
        return {"URLs": [{"timeshifturl": "rtsp://192.0.2.11/PLTV/programme"}]}

    now = datetime(2026, 11, 29, 19, tzinfo=LOCAL_TIME)
    with pytest.raises(UiosCatchupError):
        resolve_playback_url(session, {"channel_id": "one"}, "20261129091000-20261129092000",
                             request_json=fetch, now=now, mode="replay")
    assert requests == ["lookback"]
    assert "/PLTV/" in resolve_playback_url(session, {"channel_id": "one"}, "20261129091000-20261129092000",
                                           request_json=fetch, now=now, mode="timeshift")
    assert requests == ["lookback", "live"]


def test_rtsp_trace_records_last_redirect_and_media_stage(monkeypatch):
    class Connection:
        def getpeername(self):
            return ("192.0.2.2", 554)

        def getsockname(self):
            return ("192.0.2.3", 30000)

        def settimeout(self, timeout):
            pass

        def close(self):
            pass

    trace = {}
    session = CombinedRtspUdpSession("rtsp://192.0.2.1/source", trace=trace)
    replies = iter([
        (302, {"location": "rtsp://192.0.2.2/final?token=fixture-secret"}, b""),
        (200, {}, b""),
        (200, {"transport": "client_port=20000-20001", "session": "fixture"}, b""),
        (200, {}, b""),
    ])
    monkeypatch.setattr(session, "_connect", lambda url: Connection())
    monkeypatch.setattr(session, "_read_response", lambda: next(replies))
    monkeypatch.setattr(session, "_send", lambda *args: None)
    monkeypatch.setattr(session, "_bind_udp_pair", lambda address: (Connection(), Connection(), 20000))
    monkeypatch.setattr(session, "read_payload", lambda: b"sample")
    assert session.open() == b"sample"
    assert trace["media_host"] == "192.0.2.2" and trace["redirects"] == 1
    assert trace["stage"] == "receive" and trace["control_ok"]
    assert "fixture-secret" not in json.dumps(trace)


@pytest.mark.skipif(not shutil.which("ffmpeg"), reason="this test decodes synthetic media with FFmpeg")
def test_verification_checks_decoding_and_persists_modes_separately(tmp_path, monkeypatch):
    ts = subprocess.check_output([
        "ffmpeg", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc2=size=160x90:rate=10",
        "-f", "lavfi", "-i", "sine=frequency=440", "-t", "1", "-c:v", "mpeg2video", "-f", "mpegts", "pipe:1",
    ])
    entry = channel()
    manager = MediaTaskManager()
    store = CatchupVerificationStore(tmp_path / "verification.json")
    monkeypatch.setattr(application, "catchup_verifications", store)
    monkeypatch.setattr(application, "media_tasks", manager)
    monkeypatch.setattr(application, "_stable_channel_catalog", lambda: {"c-1": entry})
    monkeypatch.setattr(application, "_subscription_candidate_ids", lambda catalog: ["c-1"])
    monkeypatch.setattr(application, "display_channel_rows", lambda rows: [dict(entry["row"])])
    monkeypatch.setattr(application.channel_store, "list", lambda: [])
    monkeypatch.setattr(application.token_store, "load_uios_session", lambda: {"fixture": True})
    monkeypatch.setattr(application, "route_interface", lambda *args: "iptv0")

    def response(key, lease, *, trace, mode, **kwargs):
        trace.update(stage="receive", control_ok=True, session="validated", redirects=2, media_host="192.0.2.10")
        return application.Response(iter([ts if mode == "replay" else b"invalid media"]), mimetype="video/mp2t")

    monkeypatch.setattr(application, "_hls_catchup_response", response)
    client = application.app.test_client()
    now = int(time.time())
    for mode in ("replay", "timeshift"):
        checked = client.post("/api/catchup/c-1/verify", json={"start": now - 600, "end": now - 60, "mode": mode})
        assert checked.status_code == 200
    modes = client.get("/api/channels").json["data"]["channels"][0]["catchup_verification"]
    assert modes["replay"]["video_decoded"] and modes["replay"]["audio_decoded"]
    assert modes["replay"]["redirects"] == 2 and modes["replay"]["route_interface"] == "iptv0"
    assert modes["timeshift"]["media_received"] and not modes["timeshift"]["video_decoded"]
    assert modes["timeshift"]["stage"] == "decode"
    assert not manager.status()["active"]
    assert "fixture-secret" not in store.path.read_text()


def test_scheduled_verification_samples_at_most_one_per_tier(monkeypatch):
    catalog = {f"c-{i}": channel(name, str(i), 5000 + i)
               for i, name in enumerate(("HD 1", "HD 2", "4K 1", "4K 2"))}
    monkeypatch.setattr(application, "_stable_channel_catalog", lambda: catalog)
    monkeypatch.setattr(application, "_subscription_candidate_ids", lambda catalog: list(catalog))
    monkeypatch.setattr(application, "_catchup_programmes", lambda settings, ids, now: {
        id_: [{"start": now - 120, "end": now - 60}] for id_ in ids
    })
    monkeypatch.setattr(application.shutil, "which", lambda binary: binary)
    monkeypatch.setattr(application.token_store, "load_uios_session", lambda: {})
    monkeypatch.setattr(application, "_run_catchup_verification", lambda stable_id, *args: stable_id)
    assert application._sample_catchup_after_refresh({}) == {"results": ["c-0", "c-2"]}
