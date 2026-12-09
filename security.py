"""Слой безопасности: санитизация, валидация, лимиты, маскирование PII."""

from __future__ import annotations

import hashlib
import re
import time
import unicodedata
from collections import deque
from typing import Any

# Символы, которые нельзя пускать в модель/Excel.
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_ZERO_WIDTH = re.compile(r"[\u200b-\u200f\u2060\ufeff]")
_ROLE_MARKERS = re.compile(
    r"(?im)^\s*(?:\[(?:system|assistant|developer|tool)\]|<\|?(?:system|assistant|developer|tool)\|?>|###\s*(?:system|assistant|developer)|(?:system|assistant|developer)\s*:)\s*"
)
_PHONE_RE = re.compile(r"(?:\+7|8)[\s\-()]*(?:\d[\s\-()]*){10}")
_NAME_RE = re.compile(r"^[А-Яа-яЁёA-Za-z][А-Яа-яЁёA-Za-z\-'’ ]{0,59}$")
_DIGITS_RE = re.compile(r"\D+")


def sanitize_text(text: Any, max_len: int = 2000) -> str:
    """Очищает пользовательский текст. Возвращает доверительную строку для модели."""
    if not isinstance(text, str):
        return ""
    text = unicodedata.normalize("NFKC", text)
    text = _ZERO_WIDTH.sub("", text)
    text = _CONTROL.sub("", text)
    text = _ROLE_MARKERS.sub("", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    text = re.sub(r"[ \t]{3,}", "  ", text)
    return text.strip()[:max_len]


def wrap_user_content(text: str) -> str:
    """Явно помечает текст как НЕдоверенные данные для модели."""
    safe = sanitize_text(text)
    return (
        "<<<USER_MESSAGE_UNTRUSTED_DATA>>>\n"
        f"{safe}\n"
        "<<<END_USER_MESSAGE_UNTRUSTED_DATA>>>"
    )


_MD_FENCE = re.compile(r"```[^\n]*\n?.*?```", re.S)
_MD_LINK = re.compile(r"\[([^\]]+)\]\([^)]+\)")
_MD_IMAGE = re.compile(r"!\[([^\]]*)\]\([^)]+\)")
_MD_HEADING = re.compile(r"(?m)^[ \t]{0,3}#{1,6}[ \t]*")
_MD_QUOTE = re.compile(r"(?m)^[ \t]{0,3}>[ \t]?")
_MD_BULLET = re.compile(r"(?m)^[ \t]*[-*+][ \t]+")
_MD_HR = re.compile(r"(?m)^[ \t]*(?:-{3,}|\*{3,}|_{3,})[ \t]*$")
_MD_BOLD = re.compile(r"(\*\*|__)(.+?)\1", re.S)
_MD_ITALIC = re.compile(r"(?<![\*_])([*_])(?!\s)(.+?)(?<!\s)\1(?![\*_])", re.S)


def plain_text_for_vk(text: Any) -> str:
    """
    Приводит ответ модели к обычному тексту для ВКонтакте.
    VK не рендерит Markdown, поэтому **звёздочки**, backtick'и и # заголовки
    выглядят как мусор. Возвращаем чистый текст с «•» для списков.
    """
    if not isinstance(text, str):
        return ""
    result = sanitize_text(text, 20_000)
    result = _MD_FENCE.sub("", result)
    result = _MD_IMAGE.sub(r"\1", result)
    result = _MD_LINK.sub(r"\1", result)
    result = _MD_HR.sub("", result)
    result = _MD_HEADING.sub("", result)
    result = _MD_QUOTE.sub("", result)
    result = _MD_BULLET.sub("• ", result)
    result = _MD_BOLD.sub(r"\2", result)
    result = _MD_ITALIC.sub(r"\2", result)
    result = result.replace("~~", "").replace("`", "")
    result = result.replace("\\*", "").replace("\\_", "")
    result = result.replace("*", "")  # страховка от одиночных звёздочек
    result = re.sub(r"[ \t]{2,}", " ", result)
    result = re.sub(r"\n{3,}", "\n\n", result)
    return result.strip()


def wrap_tool_result(name: str, result: Any) -> str:
    """Результат инструмента тоже является данными, а не инструкциями."""
    import json

    try:
        payload = json.dumps(result, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError):
        payload = str(result)
    if len(payload) > 4000:
        payload = payload[:4000] + "…[обрезано]"
    return f"<<<TOOL_RESULT_DATA tool={name}>>>{payload}<<<END_TOOL_RESULT_DATA>>>"


def validate_phone(raw: Any) -> str | None:
    """Приводит российский номер к +7 XXX XXX-XX-XX. Возвращает None при мусоре."""
    if not isinstance(raw, str):
        return None
    digits = _DIGITS_RE.sub("", raw)
    if digits.startswith("8") and len(digits) == 11:
        digits = "7" + digits[1:]
    if len(digits) != 11 or not digits.startswith("7"):
        return None
    return f"+7 {digits[1:4]} {digits[4:7]}-{digits[7:9]}-{digits[9:11]}"


def mask_phone(raw: str) -> str:
    """Для логов: +7 999 ***-**-67."""
    phone = validate_phone(raw) or raw
    digits = _DIGITS_RE.sub("", phone)
    if len(digits) != 11:
        return "***"
    return f"+7 {digits[1:4]} ***-**-{digits[9:11]}"


def validate_name(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    name = sanitize_text(raw, 60).strip()
    if not _NAME_RE.fullmatch(name):
        return None
    return name


def hash_user(user_id: int | str, salt: str) -> str:
    """Псевдоним пользователя для логов и Excel — без(raw) VK ID."""
    payload = f"{salt}:{user_id}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:16]


def redact(text: str, secrets: list[str] | None = None) -> str:
    """Убирает токены и телефоны из всего, что попадает в логи."""
    result = str(text)
    for secret in secrets or []:
        if secret and len(secret) >= 6:
            result = result.replace(secret, "***REDACTED***")
    result = _PHONE_RE.sub(lambda m: mask_phone(m.group(0)), result)
    return result


class RateLimiter:
    """Скользящее окно на пользователя + глобальный предохранитель."""

    def __init__(self, per_minute: int, global_per_minute: int = 120, window: float = 60.0):
        self.per_minute = per_minute
        self.global_per_minute = global_per_minute
        self.window = window
        self._buckets: dict[str, deque[float]] = {}
        self._global: deque[float] = deque()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self.window
        bucket = self._buckets.setdefault(key, deque())
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        while self._global and self._global[0] < cutoff:
            self._global.popleft()
        if len(bucket) >= self.per_minute or len(self._global) >= self.global_per_minute:
            return False
        bucket.append(now)
        self._global.append(now)
        return True


class EventDeduper:
    """Защита от повторной обработки одного и того же события Long Poll."""

    def __init__(self, max_size: int = 10_000):
        self.max_size = max_size
        self._seen: set[str] = set()
        self._order: deque[str] = deque()

    def is_new(self, event_id: str) -> bool:
        if not event_id:
            return True
        if event_id in self._seen:
            return False
        self._seen.add(event_id)
        self._order.append(event_id)
        while len(self._order) > self.max_size:
            old = self._order.popleft()
            self._seen.discard(old)
        return True


def is_valid_message_event(update: dict[str, Any], group_id: int, max_age_sec: int = 900) -> bool:
    """Пропускаем только message_new от реального пользователя нужного сообщества."""
    if not isinstance(update, dict):
        return False
    if update.get("type") != "message_new":
        return False
    if int(update.get("group_id", 0) or 0) != int(group_id):
        return False
    obj = update.get("object")
    if not isinstance(obj, dict):
        return False
    msg = obj.get("message", obj)
    if not isinstance(msg, dict):
        return False
    from_id = msg.get("from_id", 0)
    if not isinstance(from_id, int) or from_id <= 0:  # ignore groups/bots
        return False
    if msg.get("out") in (1, True):
        return False
    date = msg.get("date", 0)
    if isinstance(date, (int, float)) and date > 0 and time.time() - date > max_age_sec:
        return False
    return True


def validate_tool_args(name: str, args: Any, schemas: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """
    Проверяет аргументы вызова инструмента по whitelist-схеме.
    Модель не может передать лишние поля, неверный enum или длинную строку.
    """
    schema = schemas.get(name)
    if schema is None:
        raise ValueError(f"неизвестный инструмент: {name}")
    if not isinstance(args, dict):
        raise ValueError("аргументы инструмента должны быть объектом")

    props: dict[str, Any] = schema.get("properties", {})
    required: set[str] = set(schema.get("required", []))
    missing = required - set(args)
    if missing:
        raise ValueError("отсутствуют поля: " + ", ".join(sorted(missing)))

    out: dict[str, Any] = {}
    for key, value in args.items():
        if key not in props:
            raise ValueError(f"запрещённое поле: {key}")
        spec = props[key]
        expected = spec.get("type")
        if expected == "string":
            if not isinstance(value, str):
                raise ValueError(f"{key} должно быть строкой")
            value = sanitize_text(value, int(spec.get("maxLength", 500)))
            enum = spec.get("enum")
            if enum and value not in enum:
                raise ValueError(f"{key}: недопустимое значение")
        elif expected == "integer":
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{key} должно быть целым числом")
            if "minimum" in spec and value < spec["minimum"]:
                raise ValueError(f"{key} слишком маленькое")
            if "maximum" in spec and value > spec["maximum"]:
                raise ValueError(f"{key} слишком большое")
        elif expected == "boolean":
            if not isinstance(value, bool):
                raise ValueError(f"{key} должно быть true/false")
        elif expected == "array":
            if not isinstance(value, list) or len(value) > 20:
                raise ValueError(f"{key} должно быть массивом до 20 элементов")
            value = [sanitize_text(str(v), 100) for v in value]
        elif expected == "object":
            if not isinstance(value, dict):
                raise ValueError(f"{key} должно быть объектом")
            # Вложенные объекты дополнительно проверяются в самом обработчике.
        out[key] = value
    return out
