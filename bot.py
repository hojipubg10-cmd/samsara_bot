"""Samsara -> Telegram kanal. Hamma narsa shu bitta faylda.

Bot faqat ikki ishni qiladi:
  1. Samsara webhook xabarlarini (alert va boshqalar) kanalga yuboradi.
  2. Kameradan yangi video tayyor bo'lsa, video havolasini kanalga yuboradi.

Ishga tushirish:  uvicorn bot:app --host 0.0.0.0 --port $PORT
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import hmac
import json
import logging
import os
import re
import time
from collections import OrderedDict
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from html import escape
from typing import Any
from zoneinfo import ZoneInfo

import httpx
from fastapi import BackgroundTasks, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import HTMLResponse

try:  # lokal ishlatganda .env faylni o'qiydi; Render'da kerak emas
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

log = logging.getLogger("bot")

# Xabardagi yozuvlarni shu yerdan o'zgartirsangiz bo'ladi
L = {
    "vehicle": "Mashina",
    "driver": "Haydovchi",
    "time": "Vaqt",
    "date": "Sana",
    "place": "Joy",
    "map": "Xaritada ochish",
    "video": "Video",
    "source": "Sabab",
    "expires": "Havola amal qiladi",
    "no_link": "Video yuklandi, lekin havola berilmadi",
}

REGIONS = {
    "us": "https://api.samsara.com",
    "eu": "https://api.eu.samsara.com",
    "ca": "https://api.ca.samsara.com",
}
VIDEO_TYPES = {"videoHighRes", "videoLowRes", "hyperlapse"}
CAMERA_NAMES = {
    "dashcamForwardFacing": "Yo'l kamerasi",
    "dashcamRoadFacing": "Yo'l kamerasi",
    "dashcamInwardFacing": "Haydovchi kamerasi",
    "dashcamDriverFacing": "Haydovchi kamerasi",
}


# ----------------------------------------------------------------- yordamchilar
def parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        v = value.strip().replace("Z", "+00:00")
        v = re.sub(r"(\.\d{6})\d+", r"\1", v)  # nanosekundni kesish
        dt = datetime.fromisoformat(v)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def to_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def fmt_time(dt: datetime, tz: ZoneInfo) -> str:
    return dt.astimezone(tz).strftime("%I:%M:%S %p %Z").lstrip("0")


def fmt_date(dt: datetime, tz: ZoneInfo) -> str:
    return dt.astimezone(tz).strftime("%m/%d/%Y")


def vehicle_label(name: str | None) -> str | None:
    if not name:
        return None
    name = str(name).strip()
    return f"#{name}" if name.isdigit() else name


def humanize(key: str) -> str:
    s = re.sub(r"(?<!^)(?=[A-Z])", " ", key).lower()
    return s[:1].upper() + s[1:]


class Seen:
    """Takror yubormaslik uchun oxirgi N ta ID ni xotirada saqlaydi."""

    def __init__(self, limit: int = 5000):
        self.limit = limit
        self._d: OrderedDict[str, None] = OrderedDict()

    def __contains__(self, k: str) -> bool:
        return k in self._d

    def add(self, k: str) -> None:
        self._d[k] = None
        while len(self._d) > self.limit:
            self._d.popitem(last=False)

    def discard(self, k: str) -> None:
        self._d.pop(k, None)


# ----------------------------------------------------------------- imzo tekshirish
class SignatureError(Exception):
    pass


def verify_signature(secret_b64: str, timestamp: str | None, signature: str | None, body: bytes) -> None:
    """Samsara: v1= + hex(HMAC_SHA256(base64decode(secret), 'v1:' + timestamp + ':' + body))"""
    if not timestamp or not signature:
        raise SignatureError("X-Samsara-Timestamp yoki X-Samsara-Signature yo'q")
    if not signature.startswith("v1="):
        raise SignatureError("imzo versiyasi noto'g'ri")
    try:
        key = base64.b64decode(secret_b64.strip(), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise SignatureError("SAMSARA_WEBHOOK_SECRET base64 emas") from exc
    expected = "v1=" + hmac.new(key, b"v1:" + timestamp.encode() + b":" + body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected.encode(), signature.strip().encode()):
        raise SignatureError("imzo mos kelmadi")


# ----------------------------------------------------------------- Telegram
class Telegram:
    def __init__(self, token: str, chat_id: str, http: httpx.AsyncClient):
        self.api = f"https://api.telegram.org/bot{token}"
        self.url = self.api + "/sendMessage"
        self.chat_id = chat_id
        self.http = http

    async def send(self, text: str, chat_id: str | int | None = None) -> bool:
        # Telegram limiti 4096 belgi: uzun xabar qatorlar bo'yicha bo'linadi
        chunks, cur = [], ""
        for line in text.split("\n"):
            if cur and len(cur) + len(line) + 1 > 3900:
                chunks.append(cur)
                cur = line
            else:
                cur = f"{cur}\n{line}" if cur else line
        chunks.append(cur)
        return all([await self._send_one(c, chat_id) for c in chunks])

    async def _send_one(self, text: str, chat_id: str | int | None = None) -> bool:
        payload = {
            "chat_id": chat_id if chat_id is not None else self.chat_id,
            "text": text,
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
        for attempt in range(1, 5):
            try:
                r = await self.http.post(self.url, json=payload)
            except httpx.HTTPError as exc:
                log.warning("Telegram tarmoq xatosi: %s", type(exc).__name__)
                await asyncio.sleep(2 * attempt)
                continue
            if r.status_code == 200:
                return True
            if r.status_code == 429:
                wait = (r.json().get("parameters") or {}).get("retry_after", 5) if r.content else 5
                await asyncio.sleep(wait + 0.5)
                continue
            log.error("Telegram xato %s: %s", r.status_code, r.text[:300])
            if r.status_code < 500:
                return False  # masalan: kanal ID noto'g'ri yoki bot kanalda admin emas
            await asyncio.sleep(2 * attempt)
        return False


# ----------------------------------------------------------------- Samsara API
class SamsaraError(Exception):
    def __init__(self, status: int | None, message: str):
        self.status = status
        super().__init__(f"Samsara {status}: {message}")


class Samsara:
    def __init__(self, token: str, base_url: str, http: httpx.AsyncClient):
        self.base = base_url.rstrip("/")
        self.http = http
        self.headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        self._vehicles: dict[str, dict] = {}
        self._vehicles_at = 0.0

    async def get(self, path: str, params: list[tuple[str, str]] | None = None) -> dict:
        for attempt in range(1, 6):
            try:
                r = await self.http.get(self.base + path, params=params, headers=self.headers)
            except httpx.HTTPError as exc:
                if attempt == 5:
                    raise SamsaraError(None, f"tarmoq xatosi {type(exc).__name__}")
                await asyncio.sleep(2 * attempt)
                continue
            if r.status_code == 429 and attempt < 5:
                try:
                    wait = float(r.headers.get("Retry-After", "1"))
                except ValueError:
                    wait = 1.0
                await asyncio.sleep(min(max(wait, 0.2), 60))
                continue
            if r.status_code >= 500 and attempt < 5:
                await asyncio.sleep(2 * attempt)
                continue
            if r.status_code >= 400:
                try:
                    msg = str(r.json().get("message"))[:200]
                except ValueError:
                    msg = r.reason_phrase
                raise SamsaraError(r.status_code, msg)
            return r.json()
        raise SamsaraError(None, "noma'lum xato")

    async def pages(self, path: str, params: list[tuple[str, str]]) -> list[dict]:
        out, cursor = [], None
        for _ in range(200):
            body = await self.get(path, params + ([("after", cursor)] if cursor else []))
            out.append(body)
            pag = body.get("pagination") or {}
            cursor = pag.get("endCursor") or None
            if not pag.get("hasNextPage") or not cursor:
                break
        return out

    async def vehicles(self) -> dict[str, dict]:
        if self._vehicles and time.monotonic() - self._vehicles_at < 600:
            return self._vehicles
        pages = await self.pages("/fleet/vehicles", [("limit", "512")])
        self._vehicles = {str(v["id"]): v for p in pages for v in (p.get("data") or [])}
        self._vehicles_at = time.monotonic()
        return self._vehicles

    async def driver_name(self, vehicle_id: str, start: datetime, end: datetime) -> str | None:
        params = [
            ("filterBy", "vehicles"),
            ("vehicleIds", vehicle_id),
            ("startTime", to_iso(start)),
            ("endTime", to_iso(end)),
        ]
        items = [a for p in await self.pages("/fleet/driver-vehicle-assignments", params) for a in (p.get("data") or [])]
        drivers = [a for a in items if not a.get("isPassenger") and (a.get("driver") or {}).get("name")]
        if not drivers:
            return None
        drivers.sort(key=lambda a: parse_time(a.get("startTime")) or datetime.min.replace(tzinfo=timezone.utc))
        open_ended = [a for a in drivers if not a.get("endTime")]
        return (open_ended[-1] if open_ended else drivers[-1])["driver"]["name"]

    async def media(
        self, vehicle_ids: list[str], start: datetime, end: datetime, reasons: list[str], after: datetime
    ) -> list[dict]:
        params = [
            ("vehicleIds", ",".join(vehicle_ids)),
            ("startTime", to_iso(start)),
            ("endTime", to_iso(end)),
            ("availableAfterTime", to_iso(after)),
        ] + [("triggerReasons", r) for r in reasons]
        pages = await self.pages("/cameras/media", params)
        return [m for p in pages for m in ((p.get("data") or {}).get("media") or [])]


# ----------------------------------------------------------------- xabar yasash
SKIP_KEYS = {"vehicle", "driver", "latitude", "longitude", "description", "externalIds"}


def scan(obj: Any, found: dict) -> None:
    """Ichma-ich ma'lumotdan birinchi vehicle va driver ni topadi."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("vehicle", "driver") and isinstance(v, dict):
                found.setdefault(k, v)
            else:
                scan(v, found)
    elif isinstance(obj, list):
        for x in obj:
            scan(x, found)


def find_latlon(obj: Any) -> tuple[float, float] | None:
    if isinstance(obj, dict):
        if isinstance(obj.get("latitude"), (int, float)) and isinstance(obj.get("longitude"), (int, float)):
            return obj["latitude"], obj["longitude"]
        for v in obj.values():
            r = find_latlon(v)
            if r:
                return r
    elif isinstance(obj, list):
        for x in obj:
            r = find_latlon(x)
            if r:
                return r
    return None


def leaves(obj: Any, out: list[tuple[str, Any]]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in SKIP_KEYS:
                continue
            if isinstance(v, (dict, list)):
                leaves(v, out)
            elif v not in (None, ""):
                out.append((k, v))
    elif isinstance(obj, list):
        for x in obj:
            leaves(x, out)


async def build_event_message(payload: dict, sam: Samsara, tz: ZoneInfo) -> str:
    event_type = payload.get("eventType") or "Event"
    data = payload.get("data") or {}
    when = parse_time(payload.get("eventTime"))

    descriptions = [str(c["description"]) for c in (data.get("conditions") or []) if c.get("description")]
    if event_type == "AlertIncident":
        title = descriptions[0] if descriptions else "Alert"
    else:
        title = event_type

    found: dict = {}
    scan(data, found)
    v, d = found.get("vehicle") or {}, found.get("driver") or {}
    vehicle_id = str(v["id"]) if v.get("id") else None
    vehicle_name = v.get("name")
    driver_name = d.get("name")

    if vehicle_id and not vehicle_name:
        try:
            vehicle_name = ((await sam.vehicles()).get(vehicle_id) or {}).get("name")
        except SamsaraError:
            pass
    if vehicle_id and not driver_name:
        center = when or datetime.now(timezone.utc)
        try:
            driver_name = await sam.driver_name(vehicle_id, center - timedelta(minutes=10), center + timedelta(minutes=1))
        except SamsaraError as exc:
            log.info("Haydovchini topib bo'lmadi: %s", exc)
    driver_name = driver_name or (v.get("staticAssignedDriver") or {}).get("name")

    lines = [f"🚨 <b>{escape(title)}</b>", ""]
    if vehicle_label(vehicle_name):
        lines.append(f"🚚 <b>{L['vehicle']}:</b> {escape(vehicle_label(vehicle_name))}")
    if driver_name:
        lines.append(f"👤 <b>{L['driver']}:</b> {escape(driver_name)}")
    if when:
        lines.append(f"🕒 <b>{L['time']}:</b> {fmt_time(when, tz)}")
        lines.append(f"📅 <b>{L['date']}:</b> {fmt_date(when, tz)}")
    pos = find_latlon(data)
    if pos:
        lines.append(f'📍 <b>{L["place"]}:</b> <a href="https://www.google.com/maps?q={pos[0]},{pos[1]}">{L["map"]}</a>')
    for extra in descriptions[1:]:
        lines.append(f"📝 {escape(extra)}")
    extras: list[tuple[str, Any]] = []
    leaves(data, extras)
    for k, val in extras[:12]:
        lines.append(f"• {escape(humanize(k))}: {escape(str(val)[:150])}")
    return "\n".join(lines)


def group_media(items: list[dict]) -> list[list[dict]]:
    """Bir xil mashina va vaqtdagi klip(lar)ni bitta xabarga birlashtiradi."""
    buckets: dict[tuple, list[dict]] = {}
    for m in items:
        if m.get("mediaType") in VIDEO_TYPES:
            buckets.setdefault((m.get("vehicleId"), m.get("startTime"), m.get("endTime")), []).append(m)
    return [v for _, v in sorted(buckets.items(), key=lambda kv: str(kv[0][1]))]


def media_key(m: dict) -> str:
    keys = ("vehicleId", "startTime", "endTime", "input", "mediaType", "cameraRole", "auxCamSerial")
    return "|".join(str(m.get(k) or "") for k in keys)


def build_video_message(group: list[dict], vehicle_name: str | None, driver_name: str | None, tz: ZoneInfo) -> str:
    start = parse_time(group[0].get("startTime"))
    end = parse_time(group[0].get("endTime"))
    lines = ["🎥 <b>Video tayyor</b>", ""]
    if vehicle_label(vehicle_name):
        lines.append(f"🚚 <b>{L['vehicle']}:</b> {escape(vehicle_label(vehicle_name))}")
    if driver_name:
        lines.append(f"👤 <b>{L['driver']}:</b> {escape(driver_name)}")
    if start:
        lines.append(f"🕒 <b>{L['time']}:</b> {fmt_time(start, tz)}" + (f" ({int((end - start).total_seconds())} s)" if end else ""))
        lines.append(f"📅 <b>{L['date']}:</b> {fmt_date(start, tz)}")
    reasons = sorted({m["triggerReason"] for m in group if m.get("triggerReason")})
    if reasons:
        lines.append(f"🏷 <b>{L['source']}:</b> {escape(', '.join(reasons))}")
    lines.append("")
    expiry = None
    linked = 0
    for m in group:
        info = m.get("urlInfo") or {}
        if info.get("url"):
            linked += 1
            name = CAMERA_NAMES.get(m.get("input") or "", m.get("input") or L["video"])
            lines.append(f'▶️ <a href="{escape(info["url"], quote=True)}">{escape(name)}</a>')
            expiry = expiry or parse_time(info.get("urlExpiryTime"))
    if not linked:
        lines.append(f"⚠️ {L['no_link']}")
    if expiry:
        lines.append(f"⌛ {L['expires']}: {fmt_time(expiry, tz)} ({expiry.astimezone(tz).strftime('%m/%d')})")
    return "\n".join(lines)


# ----------------------------------------------------------------- video kuzatuvchi
def windows(now: datetime, hours: int) -> list[tuple[datetime, datetime]]:
    """Samsara bir so'rovda 24 soatdan ortiq oraliq bermaydi."""
    out, end, earliest = [], now, now - timedelta(hours=hours)
    while end > earliest:
        start = max(earliest, end - timedelta(hours=24))
        out.append((start, end))
        end = start
    return out


async def send_media(items: list[dict], sam: Samsara, tg: Telegram, tz: ZoneInfo, seen: Seen) -> bool:
    """Yangi videolarni yuboradi. Hammasi muvaffaqiyatli bo'lsa True."""
    ok = True
    vehicles: dict[str, dict] = {}
    try:
        vehicles = await sam.vehicles()
    except SamsaraError as exc:
        log.warning("Mashinalar ro'yxati olinmadi: %s", exc)
    for group in group_media(items):
        new = [m for m in group if media_key(m) not in seen]
        if not new:
            continue
        vid = str(new[0].get("vehicleId"))
        veh = vehicles.get(vid) or {}
        start, end = parse_time(new[0].get("startTime")), parse_time(new[0].get("endTime"))
        driver = None
        if start and end:
            try:
                driver = await sam.driver_name(vid, start, end)
            except SamsaraError as exc:
                log.info("Haydovchini topib bo'lmadi: %s", exc)
        driver = driver or (veh.get("staticAssignedDriver") or {}).get("name")
        if await tg.send(build_video_message(new, veh.get("name"), driver, tz)):
            for m in new:
                seen.add(media_key(m))
        else:
            ok = False
    return ok


async def watch_videos(app: FastAPI) -> None:
    s = app.state
    cursor = datetime.now(timezone.utc) - timedelta(minutes=5)
    overlap = timedelta(minutes=2)
    while True:
        try:
            now = datetime.now(timezone.utc)
            vehicles = await s.sam.vehicles()
            ids = [i for i, v in vehicles.items() if v.get("cameraSerial")] or list(vehicles)
            items: list[dict] = []
            for i in range(0, len(ids), 20):  # Samsara: bir so'rovda 20 tagacha mashina
                for w_start, w_end in windows(now, s.lookback_hours):
                    items += await s.sam.media(ids[i : i + 20], w_start, w_end, s.reasons, cursor - overlap)
            await mark_ok(s)
            if await send_media(items, s.sam, s.tg, s.tz, s.seen_media):
                cursor = now
            log.info("Video tekshiruvi: %d mashina, %d klip", len(ids), len(items))
        except asyncio.CancelledError:
            raise
        except SamsaraError as exc:
            log.error("Video tekshiruvi xatosi: %s", exc)
            if exc.status in (401, 403):
                log.error("Token ruxsati yetmaydi: 'Read Media Retrieval' va 'Read Vehicles' kerak")
            await mark_fail(s, exc)
        except Exception:
            log.exception("Video tekshiruvi kutilmagan xato")
        await asyncio.sleep(s.poll_seconds)


class Health:
    """Samsara bilan aloqa holati."""

    def __init__(self) -> None:
        self.checked = False  # kamida bir marta muvaffaqiyatli so'rov bo'lganmi
        self.fail = 0  # ketma-ket xatolar soni
        self.error: str | None = None
        self.alerted = False  # kanalga ogohlantirish yuborilganmi


async def mark_ok(s: Any) -> None:
    h = s.health
    h.checked, h.fail, h.error = True, 0, None
    if h.alerted and await s.tg.send("✅ <b>Samsara bilan aloqa tiklandi.</b> Bot yana ma'lumot olyapti."):
        h.alerted = False


async def mark_fail(s: Any, exc: SamsaraError) -> None:
    h = s.health
    h.fail += 1
    h.error = str(exc)[:200]
    bad_token = exc.status in (401, 403)
    # Token xato bo'lsa darrov, boshqa xatolarda 3 marta ketma-ket (~3 daqiqa) bo'lsa xabar beramiz
    if h.alerted or not (bad_token or h.fail >= 3):
        return
    reason = "Samsara tokeni noto'g'ri yoki ruxsati yetmaydi." if bad_token else "Samsara javob bermayapti yoki aloqa uzilgan."
    text = (
        "⚠️ <b>Samsara'dan ma'lumot ola olmayapman!</b>\n\n"
        f"{reason}\nBotni va Samsara tokenini tekshiring.\n\n"
        f"Xato: {escape(h.error)}"
    )
    if await s.tg.send(text):
        h.alerted = True


def status_text(s: Any) -> str:
    h = s.health
    if h.fail:
        sam = f"⚠️ Samsara'dan ma'lumot ola olmayapman ({escape(h.error or '')})"
    elif h.checked:
        sam = "✅ Samsara bilan aloqa yaxshi"
    else:
        sam = "⏳ Samsara tekshirilmoqda"
    return f"✅ <b>Ishlayapman</b>\n{sam}"


async def handle_update(s: Any, update: dict, bot_username: str | None) -> None:
    msg = update.get("message") or update.get("channel_post") or {}
    text = (msg.get("text") or "").strip()
    chat_id = (msg.get("chat") or {}).get("id")
    if chat_id is None or not text.startswith("/"):
        return
    cmd, _, mention = text.split()[0].partition("@")
    if mention and bot_username and mention.lower() != bot_username.lower():
        return  # boshqa botga yozilgan buyruq
    if cmd.lower() in ("/start", "/status"):
        await s.tg.send(status_text(s), chat_id=chat_id)


async def listen_commands(app: FastAPI) -> None:
    """Telegramdan /start buyrug'ini kutadi (long polling)."""
    s = app.state
    api, http = s.tg.api, s.tg.http
    username, offset = None, None
    try:
        await http.post(api + "/deleteWebhook")  # getUpdates ishlashi uchun webhook bo'lmasligi kerak
        me = (await http.post(api + "/getMe")).json()
        username = (me.get("result") or {}).get("username")
        old = (await http.post(api + "/getUpdates", json={"offset": -1, "timeout": 0})).json().get("result") or []
        if old:
            offset = old[-1]["update_id"] + 1  # eski, javobsiz qolgan buyruqlarni o'tkazib yuboramiz
    except httpx.HTTPError as exc:
        log.warning("Telegram buyruqlarini boshlashda xato: %s", type(exc).__name__)
    while True:
        try:
            params: dict[str, Any] = {"timeout": 30, "allowed_updates": ["message", "channel_post"]}
            if offset is not None:
                params["offset"] = offset
            r = await http.post(api + "/getUpdates", json=params, timeout=45)
            if r.status_code != 200:
                # 409: deploy paytida eski nusxa hali ishlayapti, biroz kutamiz
                log.info("getUpdates javobi %s, qayta uriniladi", r.status_code)
                await asyncio.sleep(10)
                continue
            for upd in r.json().get("result") or []:
                offset = upd["update_id"] + 1
                try:
                    await handle_update(s, upd, username)
                except Exception:
                    log.exception("Buyruqni qayta ishlashda xato")
        except asyncio.CancelledError:
            raise
        except httpx.HTTPError as exc:
            log.warning("getUpdates tarmoq xatosi: %s", type(exc).__name__)
            await asyncio.sleep(5)
        except Exception:
            log.exception("Buyruqlarni tinglashda kutilmagan xato")
            await asyncio.sleep(5)


async def keep_alive(url: str, http: httpx.AsyncClient) -> None:
    """Render tekin rejasi 15 daqiqa so'rovsiz qolsa uxlaydi. O'z manzilimizga har 10 daqiqada so'rov yuboramiz."""
    while True:
        await asyncio.sleep(600)
        try:
            await http.get(url.rstrip("/") + "/health")
        except httpx.HTTPError as exc:
            log.warning("keep-alive so'rovi o'tmadi: %s", type(exc).__name__)


# ----------------------------------------------------------------- ilova
def need(name: str) -> str:
    v = os.environ.get(name, "").strip()
    if not v:
        raise RuntimeError(f"{name} kiritilmagan (.env faylga yoki Render > Environment ga yozing)")
    return v


@asynccontextmanager
async def lifespan(app: FastAPI):
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # aks holda log'ga bot tokeni tushadi

    region = os.environ.get("SAMSARA_REGION", "us").strip().lower()
    if region not in REGIONS:
        raise RuntimeError("SAMSARA_REGION: us, eu yoki ca bo'lishi kerak")

    http = httpx.AsyncClient(timeout=20)
    s = app.state
    s.secret = need("SAMSARA_WEBHOOK_SECRET")
    s.tz = ZoneInfo(os.environ.get("DISPLAY_TIMEZONE", "America/Chicago"))
    s.tg = Telegram(need("TELEGRAM_BOT_TOKEN"), need("TELEGRAM_CHAT_ID"), http)
    s.sam = Samsara(need("SAMSARA_API_TOKEN"), REGIONS[region], http)
    s.health = Health()
    s.seen_events = Seen()
    s.seen_media = Seen()
    s.poll_seconds = int(os.environ.get("VIDEO_POLL_SECONDS", "60"))
    s.lookback_hours = int(os.environ.get("VIDEO_LOOKBACK_HOURS", "72"))
    s.reasons = [r.strip() for r in os.environ.get("VIDEO_TRIGGER_REASONS", "videoRetrieval,api,safetyEvent").split(",") if r.strip()]

    task = None
    if s.poll_seconds > 0:
        task = asyncio.create_task(watch_videos(app), name="video-watcher")
    cmd_task = None
    if os.environ.get("TELEGRAM_COMMANDS", "1") != "0":  # /start ga javob berish
        cmd_task = asyncio.create_task(listen_commands(app), name="telegram-commands")
    # Render o'zi RENDER_EXTERNAL_URL beradi. O'chirish uchun KEEP_ALIVE=0
    ping_url = os.environ.get("KEEP_ALIVE_URL") or os.environ.get("RENDER_EXTERNAL_URL")
    ping_task = None
    if ping_url and os.environ.get("KEEP_ALIVE", "1") != "0":
        ping_task = asyncio.create_task(keep_alive(ping_url, http), name="keep-alive")
    if not await s.tg.send("✅ Samsara bot ishga tushdi"):
        log.error("Kanalga yozib bo'lmadi: TELEGRAM_CHAT_ID to'g'rimi va bot kanalda admin (xabar yozish huquqi bilan)mi?")
    try:
        yield
    finally:
        for t in (task, ping_task, cmd_task):
            if t:
                t.cancel()
        await http.aclose()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


async def process_event(app: FastAPI, payload: dict, event_id: str) -> None:
    s = app.state
    try:
        text = await build_event_message(payload, s.sam, s.tz)
        if not await s.tg.send(text):
            s.seen_events.discard(event_id)
            log.error("Xabar %s kanalga yetib bormadi", event_id)
    except Exception:
        s.seen_events.discard(event_id)
        log.exception("Webhook %s ni qayta ishlashda xato", event_id)


@app.post("/webhooks/samsara")
async def samsara_webhook(
    request: Request,
    background: BackgroundTasks,
    x_samsara_timestamp: str | None = Header(default=None),
    x_samsara_signature: str | None = Header(default=None),
) -> Response:
    body = await request.body()
    if len(body) > 1_000_000:
        raise HTTPException(413, "juda katta")
    try:
        verify_signature(request.app.state.secret, x_samsara_timestamp, x_samsara_signature, body)
    except SignatureError as exc:
        log.warning("Webhook rad etildi: %s", exc)
        raise HTTPException(401, "imzo noto'g'ri")
    try:
        payload = json.loads(body)
        event_id, event_type = str(payload["eventId"]), str(payload["eventType"])
    except (ValueError, KeyError, TypeError):
        raise HTTPException(400, "payload noto'g'ri")

    if event_type == "Ping":
        return Response('{"status":"pong"}', media_type="application/json")
    if event_id in request.app.state.seen_events:
        return Response('{"status":"duplicate"}', media_type="application/json")
    request.app.state.seen_events.add(event_id)
    background.add_task(process_event, request.app, payload, event_id)
    return Response('{"status":"accepted"}', media_type="application/json")


HOME = (
    "<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
    "<title>Samsara bot</title></head>"
    "<body style='font-family:sans-serif;text-align:center;margin-top:20vh'>"
    "<h1>Samsara bot ishlayapti ✅</h1><p>Xabarlar Telegram kanalga yuboriladi.</p></body></html>"
)


@app.api_route("/", methods=["GET", "HEAD"], response_class=HTMLResponse)
async def home() -> str:
    return HOME


@app.api_route("/health", methods=["GET", "HEAD"])
async def health() -> dict:
    return {"status": "ok"}
