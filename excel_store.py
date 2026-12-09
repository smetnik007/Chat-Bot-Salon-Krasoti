"""Безопасная запись лидов/броней в Excel с атомарной заменой файла."""

from __future__ import annotations

import io
import re
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

from openpyxl import Workbook, load_workbook

from availability import restrict_permissions

BOOKING_HEADERS = [
    "row_id", "created_at", "updated_at", "status", "booking_id", "hold_id",
    "client_name", "client_phone", "phone_consent", "user_hash", "channel",
    "service_id", "category", "duration_min", "price", "master_id",
    "master_label", "master_name", "master_role", "start", "end",
    "date_user_said", "preferences", "contraindications", "comment", "reason",
    "reminder_at", "manager_action",
]
WAITLIST_HEADERS = [
    "row_id", "created_at", "status", "client_name", "client_phone", "user_hash",
    "channel", "service_id", "category", "wanted_date", "wanted_time",
    "master_role", "notify_when_free", "comment", "manager_action",
]
QUESTION_HEADERS = [
    "row_id", "created_at", "question", "answer_if_known", "client_contact",
    "user_hash", "type", "manager_action",
]

SHEET_HEADERS: dict[str, list[str]] = {
    "Записи": BOOKING_HEADERS,
    "Лист ожидания": WAITLIST_HEADERS,
    "Вопросы": QUESTION_HEADERS,
}

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_FORMULA_PREFIX = ("=", "+", "-", "@", "\t", "\r")


def safe_cell(value: Any, max_len: int = 500) -> Any:
    """Защита от Excel-формул и мусорных символов."""
    if value is None or isinstance(value, (int, float, bool)):
        return value
    text = _CONTROL.sub("", str(value)).strip()[:max_len]
    if text.startswith(_FORMULA_PREFIX):
        text = "'" + text
    return text


class ExcelStore:
    def __init__(self, path: Path, password: str | None = None, tz: Any = None):
        self.path = path
        self.password = password or None
        self.tz = tz
        self._lock = threading.RLock()
        self._ensure_workbook()

    def _now(self) -> str:
        if self.tz is not None:
            return datetime.now(self.tz).isoformat(timespec="seconds")
        return datetime.now().astimezone().isoformat(timespec="seconds")

    def _read_bytes(self) -> bytes:
        if not self.path.exists():
            return b""
        with self.path.open("rb") as fh:
            if self.password:
                import msoffcrypto

                office = msoffcrypto.OfficeFile(fh)
                if office.is_encrypted():
                    office.load_key(password=self.password)
                    bio = io.BytesIO()
                    office.decrypt(bio)
                    return bio.getvalue()
            return fh.read()

    def _write_bytes(self, data: bytes) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.password:
            import msoffcrypto

            plain = io.BytesIO(data)
            office = msoffcrypto.OfficeFile(plain)
            enc = io.BytesIO()
            office.encrypt(self.password, enc)
            data = enc.getvalue()
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_bytes(data)
        restrict_permissions(tmp)
        import os
        os.replace(tmp, self.path)
        restrict_permissions(self.path)

    def _load_wb(self) -> Workbook:
        raw = self._read_bytes()
        if not raw:
            wb = Workbook()
            first = wb.active
            first.title = "Записи"
            for name in ("Лист ожидания", "Вопросы"):
                wb.create_sheet(name)
            return wb
        return load_workbook(io.BytesIO(raw))

    def _ensure_workbook(self) -> None:
        with self._lock:
            wb = self._load_wb()
            changed = False
            for name, headers in SHEET_HEADERS.items():
                if name not in wb.sheetnames:
                    wb.create_sheet(name)
                    changed = True
                ws = wb[name]
                if ws.max_row == 1 and all(c.value is None for c in ws[1]):
                    for idx, header in enumerate(headers, 1):
                        ws.cell(row=1, column=idx, value=header)
                    changed = True
            if changed:
                bio = io.BytesIO()
                wb.save(bio)
                self._write_bytes(bio.getvalue())

    def append(self, sheet: str, row: dict[str, Any]) -> dict[str, Any]:
        if sheet not in SHEET_HEADERS:
            raise ValueError("разрешены только листы: " + ", ".join(SHEET_HEADERS))
        if not isinstance(row, dict):
            raise ValueError("row должно быть объектом")

        with self._lock:
            wb = self._load_wb()
            ws = wb[sheet]
            headers = SHEET_HEADERS[sheet]
            last = 1
            for r in range(2, ws.max_row + 1):
                if ws.cell(row=r, column=1).value is not None:
                    last = r
            row_id = last + 1 if last > 1 else 2

            now = self._now()
            prepared: dict[str, Any] = {
                "row_id": row_id,
                "created_at": row.get("created_at") or now,
                "updated_at": row.get("updated_at") or now,
            }
            for key in headers:
                if key in prepared or key == "row_id":
                    continue
                if key in row:
                    prepared[key] = safe_cell(row[key])

            for idx, header in enumerate(headers, 1):
                ws.cell(row=row_id, column=idx, value=prepared.get(header))
            bio = io.BytesIO()
            wb.save(bio)
            self._write_bytes(bio.getvalue())
            return {"ok": True, "sheet": sheet, "row_id": row_id}
