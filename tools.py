"""Разрешённые инструменты модели. Модель не имеет прямого доступа к файлам/API."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Callable

from availability import AvailabilityEngine
from excel_store import SHEET_HEADERS, ExcelStore
from knowledge import KnowledgeBase
from security import validate_name, validate_phone


@dataclass
class ToolContext:
    knowledge: KnowledgeBase
    availability: AvailabilityEngine
    excel: ExcelStore
    channel: str = "ВКонтакте"
    user_hash: str = ""
    session: dict[str, Any] = field(default_factory=dict)
    # Опциональный канал уведомлений администратора (настраивается в bot.py).
    notify: Callable[[str], None] | None = None


def _obj(properties: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "required": required or [],
        "additionalProperties": False,
    }


_S = lambda max_len=200: {"type": "string", "maxLength": max_len}
_I = lambda lo=0, hi=100000: {"type": "integer", "minimum": lo, "maximum": hi}
_B = {"type": "boolean"}
_L = {"type": "array", "items": _S(60)}

_SCHEMAS: dict[str, dict[str, Any]] = {
    "search_knowledge_base": _obj({"query": _S(200)}, ["query"]),
    "get_services": _obj(
        {
            "category": _S(60),
            "budget_max": _I(0, 1_000_000),
            "query": _S(200),
            "limit": _I(1, 10),
        }
    ),
    "check_availability": _obj(
        {
            "service": _S(120),
            "date_from": _S(60),
            "date_to": _S(60),
            "master_role": _S(60),
            "preferred_time": _S(60),
            "limit": _I(1, 6),
        },
        ["service"],
    ),
    "hold_slot": _obj({"slot_id": _S(120), "ttl_minutes": _I(1, 30)}, ["slot_id"]),
    "create_booking": _obj(
        {
            "slot_id": _S(120),
            "hold_id": _S(80),
            "client_name": _S(60),
            "client_phone": _S(40),
            "phone_consent": _B,
            "comment": _S(300),
        },
        ["slot_id", "hold_id", "client_name", "client_phone", "phone_consent"],
    ),
    "reschedule_booking": _obj(
        {"booking_id": _S(80), "new_slot_id": _S(120)},
        ["booking_id", "new_slot_id"],
    ),
    "cancel_booking": _obj(
        {"booking_id": _S(80), "reason": _S(200)},
        ["booking_id"],
    ),
    "schedule_reminder": _obj(
        {"booking_id": _S(80), "offsets": _L},
        [],
    ),
    "append_excel": _obj(
        {"sheet": {"type": "string", "enum": list(SHEET_HEADERS)}, "row": {"type": "object"}},
        ["sheet", "row"],
    ),
    "log_unanswered": _obj(
        {
            "question": _S(400),
            "answer_if_known": _S(300),
            "client_contact": _S(40),
            "q_type": {"type": "string", "enum": ["вопрос", "жалоба", "опоздание"]},
        },
        ["question"],
    ),
}

TOOL_SCHEMAS: list[dict[str, Any]] = []
for _name, _schema in _SCHEMAS.items():
    _desc = {
        "search_knowledge_base": "Поиск по базе знаний салона (FAQ, уход, стандарты).",
        "get_services": "Получить услуги с ценой и длительностью из каталога салона.",
        "check_availability": "Только свободные слоты у свободных мастеров. Обязателен перед любым предложением времени.",
        "hold_slot": "Задержать свободный слот на 10 минут, когда клиент думает.",
        "create_booking": "Оформить бронь. Только после явного согласия клиента и положительного ответа hold_slot.",
        "reschedule_booking": "Перенести существующую запись на другой свободный слот.",
        "cancel_booking": "Отменить запись с причиной.",
        "schedule_reminder": "Запланировать напоминание (24h/2h).",
        "append_excel": "Добавить строку в Excel для менеджера. Только whitelist-поля.",
        "log_unanswered": "Зафиксировать вопрос/жалобу, на которые бот не знает ответа.",
    }[_name]
    TOOL_SCHEMAS.append(
        {"type": "function", "function": {"name": _name, "description": _desc, "parameters": _schema}}
    )


def _service_info(ctx: ToolContext, name: str) -> dict[str, Any] | None:
    return ctx.knowledge.find_service(name)


def _dt_parts(value: Any) -> tuple[str, str]:
    if not value:
        return "—", ""
    try:
        dt = datetime.fromisoformat(str(value))
    except ValueError:
        return str(value)[:16], ""
    return dt.strftime("%d.%m.%Y"), dt.strftime("%H:%M")


def _admin_notification(title: str, result: dict[str, Any]) -> str:
    day, start = _dt_parts(result.get("start"))
    _, end = _dt_parts(result.get("end"))
    when = f"{day} {start}-{end}" if day != "—" else "—"
    lines = [
        title,
        f"Клиент: {result.get('client_name') or '—'}",
        f"Телефон: {result.get('client_phone') or '—'}",
        f"Услуга: {result.get('service') or '—'}",
        f"Время: {when}",
        f"Мастер: {result.get('master_label') or result.get('master_name') or '—'}",
    ]
    if result.get("price"):
        lines.append(f"Стоимость: {result['price']} ₽")
    reason = result.get("reason") or result.get("cancel_reason")
    if reason:
        lines.append(f"Причина: {reason}")
    if result.get("comment"):
        lines.append(f"Комментарий: {result['comment']}")
    lines.append(f"ID записи: {result.get('booking_id') or '—'}")
    return "\n".join(lines)


def _notify_admin(ctx: ToolContext, title: str, result: dict[str, Any]) -> None:
    """Отправляет уведомление администратору, не ломая бронирование клиента."""
    callback = ctx.notify
    if callback is None:
        return
    try:
        callback(_admin_notification(title, result))
    except Exception:
        pass


def _excel_for_booking(ctx: ToolContext, booking: dict[str, Any], hold_id: str, comment: str) -> dict[str, Any]:
    svc = _service_info(ctx, str(booking.get("service", "")))
    session = ctx.session
    row: dict[str, Any] = {
        "status": "подтверждена",
        "booking_id": booking.get("booking_id"),
        "hold_id": hold_id,
        "client_name": booking.get("client_name"),
        "client_phone": booking.get("client_phone"),
        "phone_consent": True,
        "user_hash": ctx.user_hash,
        "channel": ctx.channel,
        "service_id": booking.get("service"),
        "category": (svc or {}).get("category", ""),
        "duration_min": booking.get("duration_min"),
        "price": booking.get("price"),
        "master_id": booking.get("master_id"),
        "master_label": booking.get("master_label"),
        "master_name": booking.get("master_name"),
        "master_role": booking.get("master_role"),
        "start": booking.get("start"),
        "end": booking.get("end"),
        "date_user_said": session.get("date_user_said", ""),
        "preferences": session.get("preferences", ""),
        "contraindications": session.get("contraindications", ""),
        "comment": comment,
        "reason": "",
        "reminder_at": session.get("reminder_at", ""),
        "manager_action": "проверить запись в журнале салона",
    }
    return row


def _handlers() -> dict[str, Callable[[dict[str, Any], ToolContext], dict[str, Any]]]:
    def search(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        hits = ctx.knowledge.search(args["query"], limit=4)
        return {"ok": True, "results": hits}

    def get_services(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        items = ctx.knowledge.get_services(
            category=args.get("category"),
            budget_max=args.get("budget_max"),
            query=args.get("query"),
            limit=int(args.get("limit", 5)),
        )
        return {"ok": bool(items), "services": items, "categories": ctx.knowledge.categories()}

    def check_availability(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        svc = _service_info(ctx, args["service"])
        if not svc:
            return {
                "ok": False,
                "error": "такой услуги в каталоге нет",
                "examples": [s["name"] for s in ctx.knowledge.services[:5]],
            }
        slots = ctx.availability.check(
            service=svc["name"],
            duration_min=svc["duration_min"],
            price=svc["price"],
            date_from=args.get("date_from"),
            date_to=args.get("date_to"),
            master_role=args.get("master_role"),
            preferred_time=args.get("preferred_time"),
            category=svc["category"],
            limit=int(args.get("limit", 3)),
        )
        if args.get("date_from"):
            ctx.session["date_user_said"] = args["date_from"]
        if args.get("preferred_time"):
            ctx.session["preferences"] = args["preferred_time"]
        return {"ok": bool(slots), "slots": slots, "error": "" if slots else "свободных слотов нет"}

    def hold(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        res = ctx.availability.hold(args["slot_id"], int(args.get("ttl_minutes", 10)))
        if res.get("ok"):
            ctx.session["selected_slot_id"] = args["slot_id"]
            ctx.session["hold_id"] = res["hold_id"]
        return res

    def create(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        name = validate_name(args["client_name"])
        phone = validate_phone(args["client_phone"])
        if not name:
            return {"ok": False, "error": "имя указано некорректно"}
        if not phone:
            return {"ok": False, "error": "телефон указан некорректно"}
        result = ctx.availability.create_booking(
            slot_id=args["slot_id"],
            hold_id=args["hold_id"],
            client_name=name,
            client_phone=phone,
            phone_consent=bool(args["phone_consent"]),
            comment=args.get("comment", ""),
            client_hash=ctx.user_hash,
        )
        if not result.get("ok"):
            return result
        ctx.session["booking_id"] = result["booking_id"]
        excel_res = ctx.excel.append(
            "Записи", _excel_for_booking(ctx, result, args["hold_id"], args.get("comment", ""))
        )
        _notify_admin(ctx, "Новая запись", result)
        return {
            "ok": True,
            "booking_id": result["booking_id"],
            "start": result["start"],
            "end": result["end"],
            "master_label": result.get("master_label"),
            "service": result.get("service"),
            "price": result.get("price"),
            "excel": excel_res,
        }

    def reschedule(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        result = ctx.availability.reschedule_booking(args["booking_id"], args["new_slot_id"])
        if result.get("ok"):
            ctx.excel.append(
                "Записи",
                {
                    "status": "перенесена",
                    "booking_id": result["booking_id"],
                    "client_name": result.get("client_name"),
                    "client_phone": result.get("client_phone"),
                    "user_hash": ctx.user_hash,
                    "channel": ctx.channel,
                    "service_id": result.get("service"),
                    "master_label": result.get("master_label"),
                    "start": result.get("start"),
                    "end": result.get("end"),
                    "comment": "перенос записи",
                    "manager_action": "проверить новую дату",
                },
            )
            _notify_admin(ctx, "Перенос записи", result)
        return result

    def cancel(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        result = ctx.availability.cancel_booking(args["booking_id"], args.get("reason", ""))
        if result.get("ok"):
            ctx.excel.append(
                "Записи",
                {
                    "status": "отменена",
                    "booking_id": result["booking_id"],
                    "client_name": result.get("client_name"),
                    "client_phone": result.get("client_phone"),
                    "user_hash": ctx.user_hash,
                    "channel": ctx.channel,
                    "service_id": result.get("service"),
                    "reason": args.get("reason", ""),
                    "manager_action": "причина отмены — в поле reason",
                },
            )
            _notify_admin(ctx, "Отмена записи", result)
        return result

    def reminder(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        booking_id = args.get("booking_id") or ctx.session.get("booking_id")
        offsets = args.get("offsets") or ["24h", "2h"]
        ctx.session["reminder_offsets"] = offsets
        booking = ctx.availability.get_booking(booking_id) if booking_id else None
        if booking:
            from datetime import datetime

            start = datetime.fromisoformat(booking["start"])
            ctx.session["reminder_at"] = (start - timedelta(hours=24)).isoformat()
        return {"ok": True, "booking_id": booking_id, "offsets": offsets, "reminder_at": ctx.session.get("reminder_at")}

    def append_excel(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        sheet = args["sheet"]
        row = args["row"]
        if not isinstance(row, dict):
            return {"ok": False, "error": "row должно быть объектом"}
        allowed = set(SHEET_HEADERS[sheet]) - {"row_id", "created_at", "updated_at"}
        unknown = set(row) - allowed
        if unknown:
            return {"ok": False, "error": "запрещённые поля: " + ", ".join(sorted(unknown)[:5])}
        row.setdefault("user_hash", ctx.user_hash)
        row.setdefault("channel", ctx.channel)
        return ctx.excel.append(sheet, row)

    def log_unanswered(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        return ctx.excel.append(
            "Вопросы",
            {
                "question": args["question"],
                "answer_if_known": args.get("answer_if_known", ""),
                "client_contact": args.get("client_contact", ""),
                "user_hash": ctx.user_hash,
                "type": args.get("q_type", "вопрос"),
                "manager_action": "ответить клиенту / уточнить данные салона",
            },
        )

    return {
        "search_knowledge_base": search,
        "get_services": get_services,
        "check_availability": check_availability,
        "hold_slot": hold,
        "create_booking": create,
        "reschedule_booking": reschedule,
        "cancel_booking": cancel,
        "schedule_reminder": reminder,
        "append_excel": append_excel,
        "log_unanswered": log_unanswered,
    }


HANDLERS = _handlers()
ALLOWED_TOOLS = set(HANDLERS)
TOOL_SCHEMAS_MAP = {name: {"properties": s["properties"], "required": s.get("required", [])} for name, s in _SCHEMAS.items()}


def execute_tool(name: str, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    handler = HANDLERS.get(name)
    if handler is None:
        return {"ok": False, "error": "неизвестный инструмент"}
    try:
        return handler(args, ctx)
    except Exception as exc:  # ошибки инструмента не должны ронять бота
        return {"ok": False, "error": f"ошибка инструмента: {type(exc).__name__}"}


def dump_tools() -> str:
    return json.dumps(sorted(ALLOWED_TOOLS), ensure_ascii=False)
