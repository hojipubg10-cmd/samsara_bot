import asyncio
import base64
import hashlib
import hmac
import json
import pathlib

import pytest
from fastapi.testclient import TestClient

import bot

HERE = pathlib.Path(__file__).parent
SECRET = base64.b64encode(b"super-secret-key").decode()
TZ = bot.ZoneInfo("America/Chicago")


def sign(body: bytes, ts: str = "1700000000") -> dict:
    sig = "v1=" + hmac.new(b"super-secret-key", b"v1:" + ts.encode() + b":" + body, hashlib.sha256).hexdigest()
    return {"X-Samsara-Timestamp": ts, "X-Samsara-Signature": sig}


@pytest.fixture
def client(monkeypatch):
    for k, v in {
        "TELEGRAM_BOT_TOKEN": "123:abc", "TELEGRAM_CHAT_ID": "-100123", "SAMSARA_API_TOKEN": "tok",
        "SAMSARA_WEBHOOK_SECRET": SECRET, "VIDEO_POLL_SECONDS": "0",
    }.items():
        monkeypatch.setenv(k, v)
    sent = []

    async def fake_send(self, text):
        sent.append(text)
        return True

    monkeypatch.setattr(bot.Telegram, "send", fake_send)
    with TestClient(bot.app) as c:
        c.sent = sent
        yield c


def test_alert_goes_to_channel(client):
    body = (HERE / "webhook_alert_incident.json").read_bytes()
    r = client.post("/webhooks/samsara", content=body, headers=sign(body))
    assert r.status_code == 200
    msg = client.sent[-1]
    assert "Dash Cam Disconnected" in msg and "#880" in msg and "Shakhrukhbek Kamalov" in msg
    assert "11/08/2026" in msg


def test_duplicate_not_sent_twice(client):
    body = (HERE / "webhook_alert_incident.json").read_bytes()
    client.post("/webhooks/samsara", content=body, headers=sign(body))
    n = len(client.sent)
    r = client.post("/webhooks/samsara", content=body, headers=sign(body))
    assert r.json()["status"] == "duplicate" and len(client.sent) == n


def test_bad_signature_rejected(client):
    body = b'{"eventId":"1","eventType":"AlertIncident"}'
    assert client.post("/webhooks/samsara", content=body, headers={**sign(body), "X-Samsara-Signature": "v1=00"}).status_code == 401
    assert client.post("/webhooks/samsara", content=body).status_code == 401


def test_ping_ok_and_not_sent(client):
    body = b'{"eventId":"p1","eventType":"Ping"}'
    n = len(client.sent)
    assert client.post("/webhooks/samsara", content=body, headers=sign(body)).status_code == 200
    assert len(client.sent) == n


def test_video_message():
    items = json.loads((HERE / "media_list.json").read_text())["data"]["media"]
    groups = bot.group_media(items)
    assert len(groups) == 2  # rasm (image) tashlab ketiladi, ikki mashina
    msg = bot.build_video_message(groups[1], "880", "Ali Valiyev", TZ)
    assert "#880" in msg and "Ali Valiyev" in msg and "road.mp4" in msg and "cab.mp4" in msg
    assert "still.jpg" not in msg
    assert "havola berilmadi" in bot.build_video_message(groups[0], "881", None, TZ)


def test_long_message_is_split():
    sent = []

    class T(bot.Telegram):
        async def _send_one(self, text):
            sent.append(text)
            return True

    t = T("1:a", "-1", None)
    asyncio.run(t.send("\n".join(["x" * 500] * 20)))
    assert len(sent) > 1 and all(len(s) <= 4096 for s in sent)
