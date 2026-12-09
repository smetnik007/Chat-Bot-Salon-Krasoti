"""Chat-бот Ирина для Lumi Beauty Studio: VK Bots Long Poll + Proxy API."""

from __future__ import annotations

import argparse
import logging
import secrets
import threading
import time
from typing import Any

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from availability import AvailabilityEngine
from config import Config, ConfigError
from excel_store import ExcelStore
from knowledge import KnowledgeBase
from llm import LLMClient
from security import (
    EventDeduper,
    RateLimiter,
    hash_user,
    is_valid_message_event,
    plain_text_for_vk,
    redact,
    sanitize_text,
)
from tools import ToolContext

VK_API_BASE = "https://api.vk.com/method/"


class RedactingFilter(logging.Filter):
    def __init__(self, secrets_list: list[str]):
        super().__init__()
        self.secrets = [s for s in secrets_list if s]

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact(record.msg, self.secrets)
        if record.args:
            if isinstance(record.args, dict):
                record.args = {k: redact(str(v), self.secrets) for k, v in record.args.items()}
            else:
                record.args = tuple(redact(str(a), self.secrets) for a in record.args)
        return True


def setup_logging(cfg: Config) -> logging.Logger:
    cfg.log_dir.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("lumibot")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()
    fmt = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")

    stream = logging.StreamHandler()
    stream.setFormatter(fmt)
    file = logging.FileHandler(cfg.log_dir / "bot.log", encoding="utf-8")
    file.setFormatter(fmt)

    secrets_list = [cfg.proxy_api_key, cfg.vk_access_token]
    if cfg.excel_password:
        secrets_list.append(cfg.excel_password)
    for handler in (stream, file):
        handler.addFilter(RedactingFilter(secrets_list))
        logger.addHandler(handler)
    return logger


class VKClient:
    def __init__(self, cfg: Config, log: logging.Logger):
        self.cfg = cfg
        self.log = log
        self.session = requests.Session()
        retry = Retry(
            total=3,
            connect=3,
            read=3,
            backoff_factor=0.5,
            status_forcelist=(429, 500, 502, 503, 504),
            allowed_methods=frozenset({"GET", "POST"}),
            raise_on_status=False,
        )
        self.session.mount("https://", HTTPAdapter(max_retries=retry))
        self._lock = threading.Lock()

    def call(self, method: str, params: dict[str, Any]) -> Any:
        payload = {
            **params,
            "access_token": self.cfg.vk_access_token,
            "v": self.cfg.vk_api_version,
        }
        with self._lock:
            response = self.session.post(VK_API_BASE + method, data=payload, timeout=30)
        response.raise_for_status()
        data = response.json()
        if "error" in data:
            err = data["error"]
            raise RuntimeError(f"VK API {method}: {err.get('error_msg', err.get('error_code'))}")
        return data.get("response")

    def get_long_poll_server(self) -> tuple[str, str, str]:
        data = self.call("groups.getLongPollServer", {"group_id": self.cfg.vk_group_id})
        return str(data["server"]), str(data["key"]), str(data["ts"])

    def set_activity(self, peer_id: int, activity_type: str = "typing") -> None:
        """Показывает в VK статус «печатает…» в диалоге."""
        self.call(
            "messages.setActivity",
            {"peer_id": peer_id, "type": activity_type},
        )

    def send_message(self, peer_id: int, text: str) -> None:
        clean = plain_text_for_vk(sanitize_text(text, 4000))[:4000]
        if not clean:
            return
        self.call(
            "messages.send",
            {
                "peer_id": peer_id,
                "message": clean,
                "random_id": secrets.randbelow(2**31 - 1),
            },
        )


class TypingIndicator:
    """Держит статус «печатает…», пока модель формирует ответ."""

    def __init__(self, vk: VKClient, peer_id: int, interval: float = 4.0):
        self.vk = vk
        self.peer_id = peer_id
        self.interval = interval
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def _ping(self) -> None:
        try:
            self.vk.set_activity(self.peer_id, "typing")
        except Exception:
            # Статус — косметика: ошибка не должна ломать ответ.
            pass

    def start(self) -> None:
        self._ping()
        self._thread = threading.Thread(target=self._run, daemon=True, name=f"typing-{self.peer_id}")
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            self._ping()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
            self._thread = None


class BotApp:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.log = setup_logging(cfg)
        self.kb = KnowledgeBase(cfg.kb_path)
        self.availability = AvailabilityEngine(
            cfg.schedule_path,
            cfg.state_path,
            tz_name=cfg.salon_tz,
            hold_ttl_seconds=cfg.hold_ttl_seconds,
        )
        self.excel = ExcelStore(cfg.excel_path, password=cfg.excel_password, tz=self.availability.tz)
        self.llm = LLMClient(cfg, self.kb, self.log)
        self.vk = VKClient(cfg, self.log)
        self.rate = RateLimiter(cfg.rate_limit_per_min)
        self.dedupe = EventDeduper()
        self.log.info("bot_initialized config=%s", cfg.public_summary())

    def _notify_admin(self, text: str) -> None:
        """Уведомление администратору о записи/переносе/отмене."""
        if self.cfg.admin_vk_id is None:
            return
        try:
            self.vk.send_message(self.cfg.admin_vk_id, text)
            self.log.info("admin_notified")
        except Exception as exc:
            # Уведомление не должно ломать ответ клиенту.
            self.log.warning("admin_notify_failed err=%s", type(exc).__name__)

    def handle_update(self, update: dict[str, Any]) -> None:
        if not is_valid_message_event(update, self.cfg.vk_group_id):
            return
        if not self.dedupe.is_new(str(update.get("event_id", ""))):
            self.log.debug("duplicate_event_skipped")
            return

        obj = update["object"]
        msg = obj.get("message", obj)
        user_id = int(msg["from_id"])
        user_hash = hash_user(user_id, self.cfg.log_salt)

        if msg.get("action") or msg.get("service_message"):
            return

        if not self.rate.allow(str(user_id)):
            self.log.warning("rate_limited user=%s", user_hash)
            try:
                self.vk.send_message(
                    user_id,
                    "Секундочку, сообщения идут слишком часто 🙂 Дайте мне пару секунд — я всё равно на связи.",
                )
            except Exception as exc:
                self.log.error("vk_send_failed user=%s err=%s", user_hash, type(exc).__name__)
            return

        text = sanitize_text(msg.get("text", ""), self.cfg.max_message_chars)
        if not text:
            if msg.get("attachments"):
                try:
                    self.vk.send_message(
                        user_id,
                        "Пока я понимаю только текстовые сообщения 🙂 Напишите, что вас интересует — подберу услугу и время.",
                    )
                except Exception as exc:
                    self.log.error("vk_send_failed user=%s err=%s", user_hash, type(exc).__name__)
            return

        sessions = self.availability.state["sessions"]
        session = sessions.setdefault(
            str(user_id), {"history": [], "date_user_said": "", "preferences": ""}
        )
        session.setdefault("history", [])
        ctx = ToolContext(
            knowledge=self.kb,
            availability=self.availability,
            excel=self.excel,
            user_hash=user_hash,
            session=session,
            notify=self._notify_admin,
        )

        typing = TypingIndicator(self.vk, user_id)
        typing.start()
        try:
            reply = self.llm.respond(text, session["history"], ctx)
        finally:
            typing.stop()

        try:
            self.vk.send_message(user_id, reply)
        except Exception as exc:
            self.log.error("vk_send_failed user=%s err=%s", user_hash, type(exc).__name__)
            return

        session["history"].extend([{"role": "user", "content": text}, {"role": "assistant", "content": reply}])
        session["history"] = session["history"][-self.cfg.max_history_messages :]
        self.availability.save()
        self.log.info("message_processed user=%s len=%s", user_hash, len(reply))

    def _reconnect_longpoll(self, attempts: int = 5) -> tuple[str, str, str] | None:
        """Переполучает сессию Long Poll с backoff, не роняя бота на таймауте."""
        for attempt in range(1, attempts + 1):
            try:
                server, key, ts = self.vk.get_long_poll_server()
                self.log.info("longpoll_reconnected attempt=%s", attempt)
                return server, key, ts
            except Exception as exc:
                self.log.warning(
                    "longpoll_reconnect_failed attempt=%s err=%s",
                    attempt,
                    redact(type(exc).__name__, []),
                )
                time.sleep(min(30, 2 * attempt))
        return None

    def run(self) -> None:
        session_info = self._reconnect_longpoll()
        if session_info is None:
            raise RuntimeError("не удалось получить Long Poll сервер ВКонтакте")
        server, key, ts = session_info
        self.log.info("longpoll_connected")
        failures = 0
        while True:
            try:
                response = self.vk.session.get(
                    server,
                    params={"act": "a_check", "key": key, "ts": ts, "wait": 25},
                    timeout=35,
                )
                response.raise_for_status()
                data = response.json()
            except Exception as exc:
                failures += 1
                self.log.error("longpoll_request_failed err=%s", redact(type(exc).__name__, []))
                time.sleep(min(30, 2**failures))
                if failures >= 3:
                    new_session = self._reconnect_longpoll()
                    if new_session:
                        server, key, ts = new_session
                    failures = 0
                continue

            failed = data.get("failed")
            if failed == 1:
                ts = str(data.get("ts", ts))
                continue
            if failed:
                new_session = self._reconnect_longpoll()
                if new_session:
                    server, key, ts = new_session
                continue

            ts = str(data.get("ts", ts))
            for update in data.get("updates", []):
                try:
                    self.handle_update(update)
                except Exception as exc:
                    self.log.error("update_failed err=%s", redact(type(exc).__name__, []))
            failures = 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Ирина — бот Lumi Beauty Studio")
    parser.add_argument("--check", action="store_true", help="запустить проверку безопасности и выйти")
    args = parser.parse_args()

    if args.check:
        from security_check import main as check_main

        raise SystemExit(check_main())

    try:
        cfg = Config.load(require_secrets=True)
    except ConfigError as exc:
        raise SystemExit(f"Ошибка конфигурации: {exc}")

    BotApp(cfg).run()


if __name__ == "__main__":
    main()
