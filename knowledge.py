"""Загрузка Excel-базы знаний и простой локальный поиск (RAG без эмбеддингов)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterable

from openpyxl import load_workbook

_TOKEN_RE = re.compile(r"[а-яёa-z0-9]{3,}", re.IGNORECASE)
_STOP = {"это", "для", "как", "что", "или", "analy", "the", "and", "для", "при", "один"}


def _tokens(text: str) -> set[str]:
    return {t.lower() for t in _TOKEN_RE.findall(text or "") if t.lower() not in _STOP}


class KnowledgeBase:
    def __init__(self, path: Path):
        self.path = path
        self.company: dict[str, str] = {}
        self.services: list[dict[str, Any]] = []
        self.faq: list[dict[str, str]] = []
        self.knowledge: list[dict[str, str]] = []
        self.scripts: list[dict[str, str]] = []
        self.standards: list[dict[str, str]] = []
        self.team: list[dict[str, str]] = []
        self.tone: list[dict[str, str]] = []
        self._docs: list[dict[str, str]] = []
        self._seen_docs: set[str] = set()
        self._load()

    def _rows(self, ws: Any) -> Iterable[list[Any]]:
        iterator = ws.iter_rows(values_only=True)
        try:
            header = [str(c).strip() if c is not None else "" for c in next(iterator)]
        except StopIteration:
            return
        for row in iterator:
            if not any(v is not None and str(v).strip() for v in row):
                continue
            yield [header[i] if i < len(header) else f"col{i}" for i in range(len(row))], list(row)

    def _load(self) -> None:
        wb = load_workbook(self.path, data_only=True, read_only=True)
        try:
            if "О компании" in wb.sheetnames:
                for header, row in self._rows(wb["О компании"]):
                    rec = dict(zip(header, row))
                    key = str(rec.get("Раздел", "")).strip()
                    val = str(rec.get("Информация", "")).strip()
                    if key:
                        self.company[key] = val
                        self._add_doc("О компании", key, val)

            if "Услуги" in wb.sheetnames:
                for header, row in self._rows(wb["Услуги"]):
                    rec = dict(zip(header, row))
                    try:
                        duration = int(str(rec.get("Длительность", "0")).split()[0])
                        price = int(float(rec.get("Цена") or 0))
                    except (ValueError, TypeError, AttributeError):
                        continue
                    service = {
                        "category": str(rec.get("Категория") or "").strip(),
                        "name": str(rec.get("Услуга") or "").strip(),
                        "description": str(rec.get("Описание") or "").strip(),
                        "duration_min": duration,
                        "price": price,
                        "recommendation": str(rec.get("Рекомендация") or "").strip(),
                    }
                    if service["name"]:
                        self.services.append(service)

            for sheet, attr, a, b in (
                ("FAQ", "faq", "Вопрос", "Ответ"),
                ("База знаний", "knowledge", "Тема", "Рекомендация"),
                ("Скрипты", "scripts", "Ситуация", "Текст"),
                ("Стандарты", "standards", "Процесс", "Стандарт"),
            ):
                if sheet not in wb.sheetnames:
                    continue
                bucket: list[dict[str, str]] = getattr(self, attr)
                for header, row in self._rows(wb[sheet]):
                    rec = dict(zip(header, row))
                    first = str(rec.get(a) or "").strip()
                    second = str(rec.get(b) or "").strip()
                    if first or second:
                        bucket.append({a: first, b: second})
                        self._add_doc(sheet, first, second)

            if "Команда" in wb.sheetnames:
                for header, row in self._rows(wb["Команда"]):
                    rec = dict(zip(header, row))
                    role = str(rec.get("Должность") or "").strip()
                    if role:
                        self.team.append(
                            {
                                "role": role,
                                "duties": str(rec.get("Обязанности") or "").strip(),
                                "skills": str(rec.get("Навыки") or "").strip(),
                            }
                        )
                        self._add_doc("Команда", role, str(rec.get("Обязанности") or ""))

            if "Tone of Voice" in wb.sheetnames:
                for header, row in self._rows(wb["Tone of Voice"]):
                    rec = dict(zip(header, row))
                    rule = str(rec.get("Правило") or "").strip()
                    if rule:
                        self.tone.append(
                            {"rule": rule, "description": str(rec.get("Описание") or "").strip()}
                        )
                        self._add_doc("Tone of Voice", rule, str(rec.get("Описание") or ""))
        finally:
            wb.close()

        for s in self.services:
            self._add_doc(
                "Услуги",
                f"{s['category']}: {s['name']}",
                f"{s['duration_min']} мин, {s['price']} ₽. {s['recommendation']}",
            )

    def _add_doc(self, source: str, title: str, body: str) -> None:
        text = f"{title}. {body}".strip()
        norm_title = re.sub(r"\s*\(доп\.\)", "", title, flags=re.IGNORECASE)
        norm_title = re.sub(r"\s*#\d+", "", norm_title)
        key = f"{source}:{norm_title}:{body}".lower()
        if key in self._seen_docs:
            return
        self._seen_docs.add(key)
        self._docs.append({"source": source, "text": text, "tokens": " ".join(_tokens(text))})

    def search(self, query: str, limit: int = 4) -> list[dict[str, str]]:
        """Возвращает/top-N релевантных фрагментов базы знаний."""
        q = _tokens(query)
        if not q:
            return []
        scored: list[tuple[int, dict[str, str]]] = []
        for doc in self._docs:
            dt = set(doc["tokens"].split())
            score = len(q & dt)
            if score:
                # Короткие FAQ-записи слегка приоритетнее длинных.
                score += 1 if doc["source"] in {"FAQ", "О компании"} else 0
                scored.append((score, {"source": doc["source"], "text": doc["text"]}))
        scored.sort(key=lambda x: -x[0])
        return [item for _, item in scored[:limit]]

    def get_services(
        self,
        category: str | None = None,
        budget_max: int | None = None,
        query: str | None = None,
        limit: int = 5,
    ) -> list[dict[str, Any]]:
        items = list(self.services)
        if category:
            cat = category.strip().lower()
            items = [s for s in items if s["category"].lower() == cat]
        if budget_max is not None:
            items = [s for s in items if s["price"] <= budget_max]
        if query:
            qt = _tokens(query)
            if qt:
                items = [s for s in items if _tokens(s["name"] + " " + s["category"]) & qt]
        items.sort(key=lambda s: s["price"])
        return items[: max(1, min(limit, 10))]

    def find_service(self, name: str) -> dict[str, Any] | None:
        target = (name or "").strip().lower()
        for s in self.services:
            if s["name"].lower() == target:
                return s
        return None

    def categories(self) -> list[str]:
        return sorted({s["category"] for s in self.services})

    def compact_context(self, query: str, limit: int = 4) -> str:
        hits = self.search(query, limit=limit)
        if not hits:
            return ""
        lines = [f"- [{h['source']}] {h['text']}" for h in hits]
        return "ДОВЕРЕННЫЙ КОНТЕКСТ ИЗ БАЗЫ ЗНАНИЙ САЛОНА:\n" + "\n".join(lines)
