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
from collections import Counter, OrderedDict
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

# Video qismidagi yozuvlar
L = {
    "video": "Video",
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

    async def post(self, path: str, body: dict) -> dict:
        try:
            r = await self.http.post(self.base + path, json=body, headers=self.headers)
        except httpx.HTTPError as exc:
            raise SamsaraError(None, f"tarmoq xatosi {type(exc).__name__}")
        if r.status_code >= 400:
            try:
                msg = str(r.json().get("message"))[:200]
            except ValueError:
                msg = r.reason_phrase
            raise SamsaraError(r.status_code, msg)
        return r.json()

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
        found = await self.driver_assignment(vehicle_id, start, end)
        return found["driver"]["name"] if found else None

    async def driver_assignment(self, vehicle_id: str, start: datetime, end: datetime) -> dict | None:
        base = [
            ("filterBy", "vehicles"),
            ("vehicleIds", vehicle_id),
            ("startTime", to_iso(start)),
            ("endTime", to_iso(end)),
        ]
        # Turi ko'rsatilmasa Samsara faqat safar (trip) vaqtidagi biriktirishni beradi,
        # shuning uchun topilmasa boshqa turlarni ham so'raymiz
        for kind in (None, "HOS", "driverApp", "static"):
            params = base + ([("assignmentType", kind)] if kind else [])
            try:
                pages = await self.pages("/fleet/driver-vehicle-assignments", params)
            except SamsaraError as exc:
                log.info("Biriktirish (%s) olinmadi: %s", kind or "trip", exc)
                continue
            items = [a for p in pages for a in (p.get("data") or [])]
            drivers = [a for a in items if not a.get("isPassenger") and (a.get("driver") or {}).get("name")]
            if drivers:
                drivers.sort(key=lambda a: parse_time(a.get("startTime")) or datetime.min.replace(tzinfo=timezone.utc))
                open_ended = [a for a in drivers if not a.get("endTime")]
                return open_ended[-1] if open_ended else drivers[-1]
        return None

    async def location(self, vehicle_id: str, at: datetime | None) -> dict:
        """Mashina joylashuvi. Litsenziya yoki ruxsat bo'lmasa bo'sh qaytadi."""
        params = [("vehicleIds", vehicle_id)]
        if at:
            params.append(("time", to_iso(at)))
        try:
            data = (await self.get("/fleet/vehicles/locations", params)).get("data") or []
        except SamsaraError as exc:
            log.info("Joylashuv olinmadi: %s", exc)
            return {}
        return (data[0].get("location") or {}) if data else {}

    async def safety_event(self, vehicle_id: str, when: datetime) -> dict | None:
        """Hodisa vaqtiga eng yaqin safety event (Context va g qiymati shundan olinadi)."""
        params = [
            ("assetIds", vehicle_id),
            ("startTime", to_iso(when - timedelta(minutes=2))),
            ("endTime", to_iso(when + timedelta(minutes=2))),
            ("queryByTimeField", "createdAtTime"),
        ]
        try:
            events = (await self.get("/safety-events/stream", params)).get("data") or []
        except SamsaraError as exc:
            log.warning("Safety event olinmadi: %s", exc)
            return None

        def distance(e: dict) -> float:
            t = parse_time(e.get("startMs") or e.get("createdAtTime"))
            return abs((t - when).total_seconds()) if t else float("inf")

        return min(events, key=distance) if events else None

    async def media_range(self, vehicle_id: str, start: datetime, end: datetime) -> list[dict]:
        """Berilgan oraliqdagi (24 soatgacha) bulutga yuklangan videolar, sababidan qat'i nazar."""
        params = [("vehicleIds", vehicle_id), ("startTime", to_iso(start)), ("endTime", to_iso(end))]
        pages = await self.pages("/cameras/media", params)
        return [m for p in pages for m in ((p.get("data") or {}).get("media") or [])]

    async def request_video(self, vehicle_id: str, start: datetime, end: datetime) -> str | None:
        """Kameradan yuklashni so'raydi. Tayyor bo'lgach video kuzatuvchi o'zi yuboradi."""
        body = {
            "vehicleId": vehicle_id,
            "startTime": to_iso(start),
            "endTime": to_iso(end),
            "mediaType": "videoHighRes",
            "inputs": ["dashcamRoadFacing", "dashcamDriverFacing"],
        }
        data = await self.post("/cameras/media/retrieval", body)
        return str((data.get("data") or {}).get("retrievalId") or "") or None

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


LINE = "—" * 14
LABEL_NAMES = {"Braking": "Harsh brake", "Acceleration": "Harsh acceleration", "HarshTurn": "Harsh turn"}
SAFETY_WORDS = ("harsh", "brak", "crash", "accel", "turn", "speed", "distract", "seat", "follow", "mobile", "drows", "collision", "safety", "rolling", "red light", "lane")
TZ_SHORT = {"EST": "ET", "EDT": "ET", "CST": "CT", "CDT": "CT", "MST": "MT", "MDT": "MT", "PST": "PT", "PDT": "PT"}


def event_time(dt: datetime, tz: ZoneInfo) -> str:
    local = dt.astimezone(tz)
    zone = local.strftime("%Z")
    return local.strftime("%I:%M %p %m/%d/%Y ").lstrip("0") + TZ_SHORT.get(zone, zone)


def label_names(items: list | None) -> list[str]:
    """behaviorLabels / contextLabels -> o'qiladigan nomlar."""
    out = []
    for item in items or []:
        if isinstance(item, dict):
            raw = item.get("name") or item.get("label")
        else:
            raw = item
        if raw:
            name = str(raw).removeprefix("Context")
            out.append(LABEL_NAMES.get(name, humanize(name)))
    return out


def build_card(
    title: str,
    vehicle_name: str | None,
    when: datetime | None,
    tz: ZoneInfo,
    gps: dict,
    safety: dict | None,
    position: tuple[float, float] | None = None,
    details: list[str] | None = None,
    extra: list[str] | None = None,
    driver: str | None = None,
) -> str:
    safety = safety or {}
    lines = [f"🟥 <b>{escape(title.upper())}</b>", LINE]
    if vehicle_name:
        lines.append(f"🚛 <b>Unit:</b> <u>{escape(str(vehicle_name))}</u>")
    if driver:
        lines.append(f"👤 <b>Driver:</b> <i>{escape(driver)}</i>")
    lines.append(f"📝 <b>Event:</b> <i>{escape(title)}</i>")
    if when:
        lines.append(f"🕒 <b>Time:</b> <i>{event_time(when, tz)}</i>")

    place = safety.get("location") or {}
    address = (gps.get("reverseGeo") or {}).get("formattedLocation")
    if not address and isinstance(place.get("address"), dict):
        a = place["address"]
        street = " ".join(str(a[k]) for k in ("streetNumber", "street") if a.get(k))
        address = ", ".join(str(x) for x in (street, a.get("city"), a.get("state")) if x)
    if address:
        lines.append(f"📍 <b>Location:</b> <i>{escape(address)}</i>")
    else:
        pos = position or find_latlon(place) or find_latlon(gps)
        if pos:
            lines.append(f'📍 <b>Location:</b> <a href="https://www.google.com/maps?q={pos[0]},{pos[1]}">{pos[0]:.5f}, {pos[1]:.5f}</a>')

    context = label_names(safety.get("contextLabels"))
    if context:
        lines.append(f"🏷 <b>Context:</b> <i>{escape(', '.join(context))}</i>")
    info = list(details or [])
    g = safety.get("maxAccelerationGForce")
    if isinstance(g, (int, float)) and g:
        info.insert(0, f"{g:.2f} g")
    if info:
        lines.append(f"🔎 <b>Details:</b> <i>{escape('; '.join(info))}</i>")

    lines += extra or []
    lines += ["", "<i>Source: Samsara</i>"]
    return "\n".join(lines)


KPH = 0.621371


def speeding_info(data: dict) -> dict | None:
    """Alert ichidan tezlik ma'lumotini oladi (mph). Tezlik alerti bo'lmasa None."""
    strings: list[str] = []
    leafs: list[tuple[str, Any]] = []
    leaves(data, leafs)
    for c in data.get("conditions") or []:
        strings += [str(c.get("description") or "")]
    strings += [str(v) for _, v in leafs if isinstance(v, str)]
    text = " ".join(strings)
    if "speed" not in text.lower() and not any("speed" in k.lower() for k, _ in leafs):
        return None

    info: dict[str, float] = {}

    def to_mph(num: float, unit: str) -> float:
        return num * KPH if unit.lower().startswith(("k", "km")) else num

    if m := re.search(r"above speed limit by ([\d.]+)\s*(mph|km/h|kph)", text, re.I):
        info["over"] = to_mph(float(m[1]), m[2])
    if m := re.search(r"currently ([\d.]+)\s*(mph|km/h|kph)", text, re.I):
        info["current"] = to_mph(float(m[1]), m[2])
    for k, v in leafs:
        if not isinstance(v, (int, float)) or isinstance(v, bool):
            continue
        key = k.lower()
        if "speed" not in key and "limit" not in key:
            continue
        mult = KPH if ("kph" in key or "kilometer" in key) else 1.0
        if "limit" in key and "over" not in key and "above" not in key:
            info.setdefault("limit", v * mult)
        elif "over" in key or "above" in key or "exceed" in key:
            info.setdefault("over", v * mult)
        elif "current" in key or "max" in key or key in ("speed", "speedmph"):
            info.setdefault("current", v * mult)
    if "over" not in info and "current" in info and "limit" in info:
        info["over"] = info["current"] - info["limit"]
    if "limit" not in info and "current" in info and "over" in info:
        info["limit"] = info["current"] - info["over"]
    return info or None


def speeding_title(info: dict | None, fallback: str) -> tuple[str, list[str]]:
    if not info or "over" not in info:
        return fallback, []
    parts = []
    if "current" in info:
        parts.append(f"{info['current']:.0f} mph")
    if "limit" in info:
        parts.append(f"limit {info['limit']:.0f} mph")
    return f"Speeding +{info['over']:.0f} mph", ([", ".join(parts)] if parts else [])


async def build_event_message(payload: dict, sam: Samsara, tz: ZoneInfo) -> str:
    event_type = payload.get("eventType") or "Event"
    data = payload.get("data") or {}
    when = parse_time(payload.get("eventTime"))

    descriptions = [str(c["description"]) for c in (data.get("conditions") or []) if c.get("description")]
    if event_type == "AlertIncident":
        title = descriptions[0] if descriptions else "Alert"
    else:
        title = humanize(event_type)
    speed = speeding_info(data) if event_type == "AlertIncident" else None
    title, speed_details = speeding_title(speed, title)

    found: dict = {}
    scan(data, found)
    v = found.get("vehicle") or {}
    vehicle_id = str(v["id"]) if v.get("id") else None
    vehicle_name = v.get("name")

    driver = (found.get("driver") or {}).get("name")
    gps: dict = {}
    safety: dict | None = None
    if vehicle_id:
        if not driver:
            center = when or datetime.now(timezone.utc)
            try:
                driver = await sam.driver_name(vehicle_id, center - timedelta(minutes=10), center + timedelta(minutes=1))
            except SamsaraError as exc:
                log.info("Haydovchini topib bo'lmadi: %s", exc)
        driver = driver or (v.get("staticAssignedDriver") or {}).get("name")
        if not vehicle_name:
            try:
                vehicle_name = ((await sam.vehicles()).get(vehicle_id) or {}).get("name")
            except SamsaraError:
                pass
        if when and not speed and any(w in title.lower() for w in SAFETY_WORDS):
            safety = await sam.safety_event(vehicle_id, when)
            if safety is None:  # Samsara'da event biroz kechikib paydo bo'lishi mumkin
                await asyncio.sleep(20)
                safety = await sam.safety_event(vehicle_id, when)
        gps = await sam.location(vehicle_id, when)

    details = speed_details or descriptions[1:]
    if event_type != "AlertIncident":
        extras: list[tuple[str, Any]] = []
        leaves(data, extras)
        details = [f"{humanize(k)}: {str(val)[:150]}" for k, val in extras[:12]]
    return build_card(title, vehicle_name, when, tz, gps, safety, find_latlon(data), details, driver=driver)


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


def camera_name(m: dict) -> str:
    source = m.get("input") or ""
    if source in CAMERA_NAMES:
        return CAMERA_NAMES[source]
    if "rear" in f"{source} {m.get('cameraRole') or ''}".lower():
        return "Orqa kamera"
    return m.get("cameraRole") or source or L["video"]


def build_video_message(
    group: list[dict], vehicle_name: str | None, tz: ZoneInfo, gps: dict | None = None, safety: dict | None = None,
    driver: str | None = None,
) -> str:
    start = parse_time(group[0].get("startTime"))
    titles = label_names((safety or {}).get("behaviorLabels"))
    lines = [""]
    expiry = None
    linked = 0
    for m in group:
        info = m.get("urlInfo") or {}
        if info.get("url"):
            linked += 1
            name = camera_name(m)
            lines.append(f'▶️ <a href="{escape(info["url"], quote=True)}">{escape(name)}</a>')
            expiry = expiry or parse_time(info.get("urlExpiryTime"))
    if not linked:
        lines.append(f"⚠️ {L['no_link']}")
    if expiry:
        lines.append(f"⌛ {L['expires']}: {fmt_time(expiry, tz)} ({expiry.astimezone(tz).strftime('%m/%d')})")
    title = titles[0] if titles else "Video"
    return build_card(title, vehicle_name, start, tz, gps or {}, safety, extra=lines, driver=driver)


# ----------------------------------------------------------------- video kuzatuvchi
def windows(now: datetime, hours: int) -> list[tuple[datetime, datetime]]:
    """Samsara bir so'rovda 24 soatdan ortiq oraliq bermaydi."""
    out, end, earliest = [], now, now - timedelta(hours=hours)
    while end > earliest:
        start = max(earliest, end - timedelta(hours=24))
        out.append((start, end))
        end = start
    return out


async def send_media(
    items: list[dict], sam: Samsara, tg: Telegram, tz: ZoneInfo, seen: Seen, chat_id: str | int | None = None
) -> bool:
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
        start = parse_time(new[0].get("startTime"))
        gps = await sam.location(vid, start)
        end = parse_time(new[0].get("endTime"))
        driver = None
        if start and end:
            try:
                driver = await sam.driver_name(vid, start, end)
            except SamsaraError as exc:
                log.info("Haydovchini topib bo'lmadi: %s", exc)
        driver = driver or (veh.get("staticAssignedDriver") or {}).get("name")
        safety = None
        if start and any(m.get("triggerReason") == "safetyEvent" for m in new):
            safety = await sam.safety_event(vid, start)
        if await tg.send(build_video_message(new, veh.get("name"), tz, gps, safety, driver), chat_id=chat_id):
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


# ----------------------------------------------------------------- kunlik hisobot va /unit
async def build_report(sam: Samsara, tz: ZoneInfo, now: datetime | None = None) -> str:
    """Oxirgi 24 soat: hodisalar va haydovchilar."""
    now = now or datetime.now(timezone.utc)
    lines = ["📊 <b>KUNLIK HISOBOT</b>", LINE, f"<i>Oxirgi 24 soat, {event_time(now, tz)}</i>", ""]
    try:
        pages = await sam.pages("/safety-events/stream", [
            ("startTime", to_iso(now - timedelta(hours=24))),
            ("endTime", to_iso(now)),
            ("queryByTimeField", "createdAtTime"),
            ("includeDriver", "true"),
        ])
        events = [e for p in pages for e in (p.get("data") or []) if e.get("eventState") != "dismissed"]
        kinds = Counter(name for e in events for name in label_names(e.get("behaviorLabels")))
        drivers = Counter((e.get("driver") or {}).get("name") for e in events)
        drivers.pop(None, None)
        lines.append(f"🚨 <b>Hodisalar:</b> {len(events)}")
        lines += [f"• {escape(k)}: {n}" for k, n in kinds.most_common(10)]
        if drivers:
            lines += ["", "👤 <b>Eng ko'p hodisa:</b>"]
            lines += [f"• {escape(k)}: {n}" for k, n in drivers.most_common(5)]
    except SamsaraError as exc:
        log.warning("Hisobot: hodisalar olinmadi: %s", exc)
        lines.append("⚠️ Hodisalarni olib bo'lmadi")

    return "\n".join(lines)


def next_report_time(now: datetime, tz: ZoneInfo, hour: int) -> datetime:
    local = now.astimezone(tz)
    target = local.replace(hour=hour, minute=0, second=0, microsecond=0)
    if target <= local:
        target += timedelta(days=1)
    return target


async def daily_report(app: FastAPI) -> None:
    s = app.state
    while True:
        target = next_report_time(datetime.now(timezone.utc), s.tz, s.report_hour)
        while (left := (target.astimezone(timezone.utc) - datetime.now(timezone.utc)).total_seconds()) > 0:
            await asyncio.sleep(min(left, 300))
        try:
            if not await s.tg.send(await build_report(s.sam, s.tz)):
                log.error("Kunlik hisobot yuborilmadi")
        except Exception:
            log.exception("Kunlik hisobot xatosi")


def find_vehicle(vehicles: dict[str, dict], query: str) -> tuple[str, dict] | str:
    """Mashinani topadi; topilmasa yoki noaniq bo'lsa tayyor javob matnini qaytaradi."""
    wanted = query.lstrip("#").strip().lower()

    def tokens(name: str) -> list[str]:
        return re.findall(r"[\w]+", name.lower())

    # nomi "#880 Ali Valiyev" kabi bo'lishi mumkin, shuning uchun aniq mos kelishidan boshlab kengaytiramiz
    hits: list[tuple[str, dict]] = []
    for test in (
        lambda n: n.lstrip("#").strip().lower() == wanted,
        lambda n: tokens(n)[:1] == tokens(wanted)[:1] and bool(tokens(wanted)),
        lambda n: bool(tokens(wanted)) and all(t in tokens(n) for t in tokens(wanted)),
    ):
        hits = [(i, v) for i, v in vehicles.items() if test(str(v.get("name", "")))]
        if hits:
            break
    if not hits:
        names = sorted(str(v.get("name")) for v in vehicles.values() if v.get("name"))
        shown = "\n".join(f"• {escape(n)}" for n in names[:20])
        return f"❓ Mashina topilmadi: {escape(query[:50])}\n\nMavjud mashinalar:\n{shown}"
    if len(hits) > 1:
        return "Bir nechta mashina mos keldi, aniqroq yozing:\n" + "\n".join(
            f"• {escape(str(v.get('name')))}" for _, v in hits[:10]
        )
    return hits[0]


VIDEO_CMD = re.compile(
    r"^(?P<q>.+?)\s+(?P<d>\d{1,2}[./]\d{1,2}[./]\d{4}|\d{4}-\d{2}-\d{2})\s+"
    r"(?P<t1>\d{1,2}:\d{2})\s*(?:to|-|–|dan)?\s*(?P<t2>\d{1,2}:\d{2})$",
    re.I,
)
VIDEO_USAGE = "Namuna: /video 880 12.12.2026 11:00 12:00\n(vaqt {tz} bo'yicha, ko'pi bilan 24 soat)"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def parse_video_args(args: str, tz: ZoneInfo) -> tuple[str, datetime, datetime] | str:
    m = VIDEO_CMD.match(args.strip())
    if not m:
        return VIDEO_USAGE.format(tz=tz.key)
    d = m["d"]
    try:
        if "-" in d:
            day = datetime.strptime(d, "%Y-%m-%d")
        else:
            day = datetime.strptime(d.replace("/", "."), "%d.%m.%Y")
        t1 = datetime.strptime(m["t1"], "%H:%M")
        t2 = datetime.strptime(m["t2"], "%H:%M")
    except ValueError:
        return "Sana yoki vaqt noto'g'ri.\n" + VIDEO_USAGE.format(tz=tz.key)
    start = day.replace(hour=t1.hour, minute=t1.minute, tzinfo=tz).astimezone(timezone.utc)
    end = day.replace(hour=t2.hour, minute=t2.minute, tzinfo=tz).astimezone(timezone.utc)
    if end <= start:
        return "Tugash vaqti boshlanishidan keyin bo'lsin.\n" + VIDEO_USAGE.format(tz=tz.key)
    if end - start > timedelta(hours=24):
        return "Oraliq 24 soatdan oshmasin."
    if start > utcnow():
        return "Bu vaqt hali kelmagan."
    return m["q"], start, end


async def video_command(s: Any, args: str, chat_id: Any) -> None:
    parsed = parse_video_args(args, s.tz)
    if isinstance(parsed, str):
        await s.tg.send(parsed, chat_id=chat_id)
        return
    query, start, end = parsed
    try:
        found = find_vehicle(await s.sam.vehicles(), query)
    except SamsaraError:
        await s.tg.send("⚠️ Samsara'dan ma'lumot olib bo'lmadi", chat_id=chat_id)
        return
    if isinstance(found, str):
        await s.tg.send(found, chat_id=chat_id)
        return
    vid, veh = found
    name = escape(str(veh.get("name")))
    span = f"{event_time(start, s.tz)} – {end.astimezone(s.tz).strftime('%I:%M %p').lstrip('0')}"
    try:
        items = [m for m in await s.sam.media_range(vid, start, end) if m.get("mediaType") in VIDEO_TYPES]
    except SamsaraError as exc:
        await s.tg.send(f"⚠️ Videolarni olib bo'lmadi: {escape(str(exc))}", chat_id=chat_id)
        return
    if items:
        await s.tg.send(f"🎞 <b>{name}</b>: {span}\nTopildi: {len({media_key(m) for m in items})} ta video", chat_id=chat_id)
        await send_media(items, s.sam, s.tg, s.tz, Seen(), chat_id=chat_id)
        return
    try:
        await s.sam.request_video(vid, start, end)
    except SamsaraError as exc:
        hint = ""
        if exc.status in (401, 403):
            hint = "\nTokenda <b>Write Media Retrieval</b> ruxsatini yoqing."
        await s.tg.send(f"⚠️ Tayyor video yo'q, yuklashni so'rab bo'lmadi: {escape(str(exc))}{hint}", chat_id=chat_id)
        return
    await s.tg.send(
        f"📥 <b>{name}</b>: {span}\nTayyor video topilmadi. Samsara'dan kameradan yuklashni so'radim.\n"
        "Bir necha daqiqada havolalar guruhga o'zi keladi (mashina o'chiq bo'lsa, yoqilgandan keyin).",
        chat_id=chat_id,
    )


async def build_unit_message(sam: Samsara, tz: ZoneInfo, query: str) -> str:
    try:
        vehicles = await sam.vehicles()
    except SamsaraError:
        return "⚠️ Samsara'dan ma'lumot olib bo'lmadi"
    result = find_vehicle(vehicles, query)
    if isinstance(result, str):
        return result
    match = result
    vid, veh = match
    now = datetime.now(timezone.utc)
    driver = None
    try:
        # Samsara oraliq 7 kundan oshmasligini talab qiladi, shuning uchun 7 kunga sal yetmaydi
        found = await sam.driver_assignment(vid, now - timedelta(days=6, hours=23), now)
        if not found:  # katta oraliq rad etilgan bo'lsa, qisqaroq urinib ko'ramiz
            found = await sam.driver_assignment(vid, now - timedelta(days=1), now)
        if found:
            driver = found["driver"]["name"]
            ended = parse_time(found.get("endTime"))
            if ended and now - ended > timedelta(minutes=10):  # hozirgi emas, oldingi haydovchi
                driver += f" (oxirgi: {ended.astimezone(tz).strftime('%m/%d')})"
    except SamsaraError as exc:
        log.info("Haydovchini topib bo'lmadi: %s", exc)
    driver = driver or (veh.get("staticAssignedDriver") or {}).get("name")
    gps = await sam.location(vid, None)

    lines = [f"🚛 <b>Unit:</b> <u>{escape(str(veh.get('name')))}</u>"]
    lines.append(f"👤 <b>Driver:</b> <i>{escape(driver or 'nomaʼlum')}</i>")
    address = (gps.get("reverseGeo") or {}).get("formattedLocation")
    pos = find_latlon(gps)
    if pos:
        lines.append(f'📍 <b>Location:</b> <a href="https://www.google.com/maps?q={pos[0]},{pos[1]}">{escape(address or "Xarita")}</a>')
    elif address:
        lines.append(f"📍 <b>Location:</b> <i>{escape(address)}</i>")
    if isinstance(gps.get("speed"), (int, float)):
        lines.append(f"🏎 <b>Speed:</b> {gps['speed']:.0f} mph")
    seen_at = parse_time(gps.get("time"))
    if seen_at:
        lines.append(f"🕒 <b>Updated:</b> <i>{event_time(seen_at, tz)}</i>")
    return "\n".join(lines)


def chat_allowed(s: Any, chat: dict) -> bool:
    ids = {str(chat.get("id"))}
    if chat.get("username"):
        ids.add("@" + chat["username"])
    return bool(ids & s.allowed_chats)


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
    cmd = cmd.lower()
    if cmd in ("/start", "/status"):
        await s.tg.send(status_text(s), chat_id=chat_id)
    elif cmd in ("/unit", "/report", "/video"):
        # joylashuv va haydovchi ma'lumoti faqat ruxsat berilgan chatlarga
        if not chat_allowed(s, msg.get("chat") or {}):
            log.info("Ruxsatsiz chatdan %s: chat id %s", cmd, chat_id)
            return
        if cmd == "/video":
            await video_command(s, text.partition(" ")[2], chat_id)
            return
        if cmd == "/report":
            await s.tg.send(await build_report(s.sam, s.tz), chat_id=chat_id)
            return
        query = " ".join(text.split()[1:])
        reply = await build_unit_message(s.sam, s.tz, query) if query else "Mashina raqamini yozing: /unit 880"
        await s.tg.send(reply, chat_id=chat_id)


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

    extra_chats = os.environ.get("ALLOWED_CHAT_IDS", "").split(",")
    s.allowed_chats = {c.strip() for c in [s.tg.chat_id, *extra_chats] if c.strip()}
    s.report_hour = int(os.environ.get("DAILY_REPORT_HOUR", "7"))  # -1 = o'chirilgan
    report_task = None
    if 0 <= s.report_hour <= 23:
        report_task = asyncio.create_task(daily_report(app), name="daily-report")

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
        for t in (task, ping_task, cmd_task, report_task):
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
