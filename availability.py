"""Расписание мастеров, свободные слоты, холды и бронирования.

Источник расписания — data/schedule.json (администрируется вручную).
Бронирования и холды — data/state.json. Бот НЕ показывает время, которого
нет в этом файле, и НЕ придумывает мастеров.
"""

from __future__ import annotations

import json
import os
import secrets
import threading
from datetime import date, datetime, time, timedelta
from pathlib import Path
from typing import Any

try:
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover
    ZoneInfo = None  # type: ignore[assignment]

_WEEKDAYS = {
    "понедельник": 0, "пн": 0, "monday": 0,
    "вторник": 1, "вт": 1, "tuesday": 1,
    "среда": 2, "ср": 2, "wednesday": 2,
    "четверг": 3, "чт": 3, "thursday": 3,
    "пятница": 4, "пт": 4, "friday": 4,
    "суббота": 5, "сб": 5, "saturday": 5,
    "воскресенье": 6, "вс": 6, "sunday": 6,
}
_RELATIVE = {
    "сегодня": 0, "today": 0,
    "завтра": 1, "tomorrow": 1,
    "послезавтра": 2,
}


def _tz(name: str) -> Any:
    if ZoneInfo is not None:
        try:
            return ZoneInfo(name)
        except Exception:
            pass
    # Fallback для систем без tzdata — только если администратор не задал другое.
    from datetime import timezone
    return timezone(timedelta(hours=3))


def restrict_permissions(path: Path) -> None:
    """Минимальные права на файл с данными (POSIX)."""
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def atomic_json_write(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)
        fh.flush()
        os.fsync(fh.fileno())
    restrict_permissions(tmp)
    os.replace(tmp, path)


class AvailabilityEngine:
    def __init__(
        self,
        schedule_path: Path,
        state_path: Path,
        tz_name: str = "Europe/Moscow",
        hold_ttl_seconds: int = 600,
    ):
        self.schedule_path = schedule_path
        self.state_path = state_path
        self.tz = _tz(tz_name)
        self.hold_ttl = hold_ttl_seconds
        self._lock = threading.RLock()
        self._slot_cache: dict[str, dict[str, Any]] = {}
        self.schedule = self._load_schedule()
        self.state = self._load_state()

    def _load_schedule(self) -> dict[str, Any]:
        if not self.schedule_path.exists():
            raise FileNotFoundError(f"Нет файла расписания: {self.schedule_path}")
        with self.schedule_path.open(encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data.get("masters"), list):
            raise ValueError("schedule.json: отсутствует список masters")
        return data

    def _load_state(self) -> dict[str, Any]:
        if self.state_path.exists():
            try:
                with self.state_path.open(encoding="utf-8") as fh:
                    data = json.load(fh)
                if isinstance(data, dict):
                    data.setdefault("holds", {})
                    data.setdefault("bookings", {})
                    data.setdefault("sessions", {})
                    data.setdefault("seen_events", [])
                    return data
            except (OSError, ValueError):
                pass
        return {"holds": {}, "bookings": {}, "sessions": {}, "seen_events": []}

    def save(self) -> None:
        with self._lock:
            atomic_json_write(self.state_path, self.state)

    # ---------- даты ----------

    def _today(self) -> date:
        return datetime.now(self.tz).date()

    def _parse_date(self, value: Any) -> date | None:
        if value is None or value == "":
            return None
        if isinstance(value, datetime):
            return value.date()
        if isinstance(value, date):
            return value
        text = str(value).strip().lower()
        if text in _RELATIVE:
            return self._today() + timedelta(days=_RELATIVE[text])
        if text in _WEEKDAYS:
            target = _WEEKDAYS[text]
            today = self._today()
            delta = (target - today.weekday()) % 7
            return today + timedelta(days=delta or 7 if text not in ("сегодня",) else 0)
        try:
            return date.fromisoformat(text[:10])
        except ValueError:
            return None

    def parse_range(self, date_from: Any = None, date_to: Any = None) -> tuple[date, date]:
        start = self._parse_date(date_from) or self._today()
        end = self._parse_date(date_to) or (start + timedelta(days=6))
        if end < start:
            end = start
        if (end - start).days > 31:
            end = start + timedelta(days=31)
        return start, end

    # ---------- слоты ----------

    def _allowed_roles(self, category: str) -> list[str]:
        mapping = self.schedule.get("service_role_map", {})
        roles = mapping.get(category) or mapping.get("default") or []
        if not roles:
            roles = [m["role"] for m in self.schedule["masters"]]
        return roles

    def _masters_for(self, category: str, master_role: str | None) -> list[dict[str, Any]]:
        roles = set(self._allowed_roles(category))
        if master_role:
            roles &= {master_role}
        return [
            m for m in self.schedule["masters"]
            if m.get("active", True) and m.get("role") in roles
        ]

    def _overlaps(
        self,
        master_id: str,
        start: datetime,
        end: datetime,
        ignore_hold_id: str | None = None,
        ignore_booking_id: str | None = None,
    ) -> bool:
        now = datetime.now(self.tz)
        for booking_id, booking in self.state["bookings"].items():
            if booking_id == ignore_booking_id:
                continue
            if booking.get("status") != "confirmed" or booking.get("master_id") != master_id:
                continue
            if self._parse_iso(booking["start"]) < end and self._parse_iso(booking["end"]) > start:
                return True
        for hold_id, hold in self.state["holds"].items():
            if hold_id == ignore_hold_id:
                continue
            if hold.get("master_id") != master_id:
                continue
            expires = self._parse_iso(hold["expires_at"])
            if expires < now:
                continue
            if self._parse_iso(hold["start"]) < end and self._parse_iso(hold["end"]) > start:
                return True
        return False

    def _parse_iso(self, value: str) -> datetime:
        dt = datetime.fromisoformat(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=self.tz)
        return dt

    def check(
        self,
        service: str,
        duration_min: int,
        price: int,
        date_from: Any = None,
        date_to: Any = None,
        master_role: str | None = None,
        preferred_time: str | None = None,
        category: str = "",
        limit: int = 3,
    ) -> list[dict[str, Any]]:
        start_date, end_date = self.parse_range(date_from, date_to)
        if duration_min <= 0:
            return []
        duration = timedelta(minutes=duration_min)
        slots: list[dict[str, Any]] = []

        with self._lock:
            for master in self._masters_for(category or "", master_role):
                workdays = set(master.get("workdays", [0, 1, 2, 3, 4, 5, 6]))
                step = timedelta(minutes=int(master.get("slot_step", 30)))
                break_start = master.get("break_start")
                break_end = master.get("break_end")
                day = start_date
                while day <= end_date:
                    if day.weekday() in workdays:
                        begin = datetime.combine(day, time.fromisoformat(master["start"]), self.tz)
                        finish = datetime.combine(day, time.fromisoformat(master["end"]), self.tz)
                        b_begin = (
                            datetime.combine(day, time.fromisoformat(break_start), self.tz)
                            if break_start else None
                        )
                        b_end = (
                            datetime.combine(day, time.fromisoformat(break_end), self.tz)
                            if break_end else None
                        )
                        cursor = begin
                        while cursor + duration <= finish:
                            nxt = cursor + duration
                            skip = False
                            if b_begin and b_end and cursor < b_end and nxt > b_begin:
                                skip = True
                            if not skip and self._overlaps(master["id"], cursor, nxt):
                                skip = True
                            if not skip:
                                slot = {
                                    "slot_id": f"{day.isoformat()}_{cursor:%H%M}_{master['id']}",
                                    "start": cursor.isoformat(),
                                    "end": nxt.isoformat(),
                                    "master_id": master["id"],
                                    "master_label": master["label"],
                                    "master_name": master.get("name"),
                                    "master_role": master["role"],
                                    "service": service,
                                    "price": price,
                                    "duration_min": duration_min,
                                    "is_free": True,
                                }
                                slots.append(slot)
                                self._slot_cache[slot["slot_id"]] = slot
                            cursor += step
                    day += timedelta(days=1)

            slots.sort(key=lambda s: (s["start"], s["master_id"]))
            if preferred_time:
                pref = str(preferred_time).lower()
                def rank(slot: dict[str, Any]) -> int:
                    hour = self._parse_iso(slot["start"]).hour
                    if "утро" in pref or "morning" in pref:
                        return 0 if hour < 12 else 1
                    if "день" in pref or "afternoon" in pref:
                        return 0 if 12 <= hour < 17 else 1
                    if "вечер" in pref or "evening" in pref:
                        return 0 if hour >= 17 else 1
                    return 0
                slots.sort(key=lambda s: (rank(s), s["start"]))
            return slots[: max(1, min(limit, 6))]

    # ---------- холды и бронь ----------

    def hold(self, slot_id: str, ttl_minutes: int = 10) -> dict[str, Any]:
        with self._lock:
            slot = self._slot_cache.get(slot_id)
            if not slot:
                return {"ok": False, "error": "слот не найден — запросите расписание заново"}
            start = self._parse_iso(slot["start"])
            end = self._parse_iso(slot["end"])
            if self._overlaps(slot["master_id"], start, end):
                return {"ok": False, "error": "слот уже занят — запросите другое время"}
            ttl = max(1, min(int(ttl_minutes or 10), 30)) * 60
            expires = datetime.now(self.tz) + timedelta(seconds=ttl)
            hold_id = "h_" + secrets.token_hex(4)
            self.state["holds"][hold_id] = {
                **slot,
                "hold_id": hold_id,
                "expires_at": expires.isoformat(),
            }
            self.save()
            return {
                "ok": True,
                "hold_id": hold_id,
                "expires_at": expires.isoformat(),
                "slot_id": slot_id,
            }

    def create_booking(
        self,
        slot_id: str,
        hold_id: str,
        client_name: str,
        client_phone: str,
        phone_consent: bool,
        comment: str = "",
        client_hash: str = "",
    ) -> dict[str, Any]:
        with self._lock:
            if phone_consent is not True:
                return {"ok": False, "error": "не получено согласие на сохранение номера"}
            if not client_name or not client_phone:
                return {"ok": False, "error": "не хватает имени или телефона"}
            hold = self.state["holds"].get(hold_id)
            if not hold:
                return {"ok": False, "error": "холд не найден или истёк — запросите время заново"}
            if hold.get("slot_id") != slot_id:
                return {"ok": False, "error": "холд относится к другому слоту"}
            if self._parse_iso(hold["expires_at"]) < datetime.now(self.tz):
                self.state["holds"].pop(hold_id, None)
                self.save()
                return {"ok": False, "error": "холд истёк — запросите время заново"}
            start = self._parse_iso(hold["start"])
            end = self._parse_iso(hold["end"])
            if self._overlaps(hold["master_id"], start, end, ignore_hold_id=hold_id):
                return {"ok": False, "error": "слот уже занят — выберите другое время"}

            booking_id = "b_" + secrets.token_hex(4)
            booking = {
                **{k: v for k, v in hold.items() if k != "hold_id"},
                "booking_id": booking_id,
                "client_name": client_name,
                "client_phone": client_phone,
                "phone_consent": True,
                "client_hash": client_hash,
                "comment": comment or "",
                "status": "confirmed",
                "created_at": datetime.now(self.tz).isoformat(),
            }
            self.state["bookings"][booking_id] = booking
            self.state["holds"].pop(hold_id, None)
            self.save()
            return {**booking, "ok": True}

    def reschedule_booking(self, booking_id: str, new_slot_id: str) -> dict[str, Any]:
        with self._lock:
            booking = self.state["bookings"].get(booking_id)
            if not booking or booking.get("status") != "confirmed":
                return {"ok": False, "error": "запись не найдена"}
            slot = self._slot_cache.get(new_slot_id)
            if not slot:
                return {"ok": False, "error": "новый слот не найден — запросите расписание заново"}
            start = self._parse_iso(slot["start"])
            end = self._parse_iso(slot["end"])
            if self._overlaps(slot["master_id"], start, end, ignore_booking_id=booking_id):
                return {"ok": False, "error": "новый слот уже занят"}
            booking.update(
                {
                    "slot_id": new_slot_id,
                    "start": slot["start"],
                    "end": slot["end"],
                    "master_id": slot["master_id"],
                    "master_label": slot["master_label"],
                    "master_role": slot["master_role"],
                    "status": "confirmed",
                    "updated_at": datetime.now(self.tz).isoformat(),
                }
            )
            self.save()
            return {**booking, "ok": True}

    def cancel_booking(self, booking_id: str, reason: str = "") -> dict[str, Any]:
        with self._lock:
            booking = self.state["bookings"].get(booking_id)
            if not booking:
                return {"ok": False, "error": "запись не найдена"}
            booking["status"] = "cancelled"
            booking["cancel_reason"] = reason[:200]
            booking["updated_at"] = datetime.now(self.tz).isoformat()
            self.save()
            return {**booking, "ok": True}

    def get_booking(self, booking_id: str) -> dict[str, Any] | None:
        with self._lock:
            return self.state["bookings"].get(booking_id)
