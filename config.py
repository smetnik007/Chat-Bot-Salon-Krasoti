"""Конфигурация бота. Все секреты читаются только из переменных окружения."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent

# Не перезаписываем уже выставленные переменные окружения.
load_dotenv(ROOT / ".env", override=False)


class ConfigError(RuntimeError):
    """Поднявается, если обязательные настройки отсутствуют или некорректны."""


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    raw = _env(name)
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} должно быть целым числом") from exc
    if value < minimum:
        raise ConfigError(f"{name} должно быть >= {minimum}")
    return value


def find_kb_path(root: Path = ROOT) -> Path:
    """Находит базу знаний, игнорируя временные файлы Excel вида ~$file.xlsx."""
    matches = [p for p in sorted(root.glob("*.xlsx")) if not p.name.startswith("~$")]
    if not matches:
        raise ConfigError("В корне не найден .xlsx с базой знаний")
    return matches[0]


@dataclass(frozen=True)
class Config:
    root: Path
    proxy_api_key: str
    proxy_api_base: str
    model: str
    vk_access_token: str
    vk_group_id: int
    admin_vk_id: int | None
    vk_api_version: str
    kb_path: Path
    prompt_path: Path
    excel_path: Path
    schedule_path: Path
    state_path: Path
    log_dir: Path
    salon_tz: str
    rate_limit_per_min: int
    max_message_chars: int
    max_history_messages: int
    hold_ttl_seconds: int
    max_tool_rounds: int
    log_salt: str
    excel_password: str | None

    @classmethod
    def load(cls, require_secrets: bool = True) -> "Config":
        root = ROOT

        proxy_key = _env("PROXY_API_KEY")
        vk_token = _env("VK_ACCESS_TOKEN")
        vk_group_raw = _env("VK_GROUP_ID")

        missing: list[str] = []
        if require_secrets and not proxy_key:
            missing.append("PROXY_API_KEY")
        if require_secrets and not vk_token:
            missing.append("VK_ACCESS_TOKEN")
        if require_secrets and not vk_group_raw:
            missing.append("VK_GROUP_ID")
        if missing:
            raise ConfigError(
                "Не заданы обязательные переменные окружения: " + ", ".join(missing)
                + ". Скопируйте .env.example в .env и заполните его."
            )

        try:
            vk_group_id = int(vk_group_raw) if vk_group_raw else 0
        except ValueError as exc:
            raise ConfigError("VK_GROUP_ID должно быть числом") from exc
        if require_secrets and vk_group_id <= 0:
            raise ConfigError("VK_GROUP_ID должно быть положительным ID сообщества")

        # 0/пусто = уведомления администратору отключены.
        admin_vk_id = _env_int("ADMIN_VK_ID", 0, minimum=1) or None

        def path_var(name: str, default: str) -> Path:
            raw = _env(name) or default
            p = Path(raw)
            return p if p.is_absolute() else root / p

        kb_raw = _env("KB_PATH")
        if kb_raw:
            kb_path = Path(kb_raw)
            if not kb_path.is_absolute():
                kb_path = root / kb_path
        else:
            kb_path = find_kb_path(root)

        excel_password = _env("EXCEL_PASSWORD")
        log_salt = _env("LOG_SALT") or "change-me"

        cfg = cls(
            root=root,
            proxy_api_key=proxy_key,
            proxy_api_base=_env("PROXY_API_BASE") or "https://api.proxyapi.ru/v1",
            model=_env("MODEL") or "openai/gpt-5.4-nano",
            vk_access_token=vk_token,
            vk_group_id=vk_group_id,
            admin_vk_id=admin_vk_id,
            vk_api_version=_env("VK_API_VERSION") or "5.199",
            kb_path=kb_path,
            prompt_path=path_var("PROMPT_PATH", "SYSTEM_PROMPT.md"),
            excel_path=path_var("EXCEL_PATH", "data/Записи.xlsx"),
            schedule_path=path_var("SCHEDULE_PATH", "data/schedule.json"),
            state_path=path_var("STATE_PATH", "data/state.json"),
            log_dir=path_var("LOG_DIR", "logs"),
            salon_tz=_env("SALON_TZ") or "Europe/Moscow",
            rate_limit_per_min=_env_int("RATE_LIMIT_PER_MIN", 12),
            max_message_chars=_env_int("MAX_MESSAGE_CHARS", 2000),
            max_history_messages=_env_int("MAX_HISTORY_MESSAGES", 20),
            hold_ttl_seconds=_env_int("HOLD_TTL_SECONDS", 600),
            max_tool_rounds=_env_int("MAX_TOOL_ROUNDS", 6),
            log_salt=log_salt,
            excel_password=excel_password or None,
        )

        if require_secrets and not cfg.proxy_api_key.startswith("sk-"):
            raise ConfigError("PROXY_API_KEY должен начинаться с 'sk-'")
        return cfg

    def public_summary(self) -> dict[str, object]:
        """Безопасная сводка для логов — без токенов и паролей."""
        return {
            "model": self.model,
            "vk_group_id": self.vk_group_id,
            "admin_notify": bool(self.admin_vk_id),
            "kb": self.kb_path.name,
            "excel_encrypted": bool(self.excel_password),
            "tz": self.salon_tz,
        }
