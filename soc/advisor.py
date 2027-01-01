"""Read-only portal interface to the isolated SOC advisor."""

import asyncio
import hmac
import json
import os
import re
import secrets
import threading
import time
from collections import deque
from contextlib import contextmanager
from ipaddress import IPv4Address, IPv4Network
from typing import Annotated, Literal
from uuid import UUID

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import Field, model_validator

from .auth import Identity, Input, session, transaction
from .db import canonical
from .query import bound_incident
from .rules import IDS
from .settings import site

router = APIRouter(prefix="/api/advisor")
SOCKET = "/run/advisor/advisor.sock"
ORIGIN = "http://127.0.0.1:8846"
UNAVAILABLE = "Локальный помощник недоступен. Остальные разделы SOC работают независимо."
BUSY = "Помощник занят. Повторите вопрос чуть позже."
INVALID = "Проверьте выбранные данные и вопрос. Не указывайте имена, адреса и секреты."
SENSITIVE = re.compile(r"\d{6}|(?:\d+[. ]){3}\d+|\w+\.\w+|(?:[0-9a-f]{4}-){2}|[a-z]{20}")
Port = Annotated[int, Field(strict=True, ge=1, le=65535)]
Text = Annotated[str, Field(min_length=1, max_length=1024, pattern=r"^[^\x00-\x1f\x7f<>]+$")]
Viewer = Annotated[Identity, Depends(session)]


class Connection(Input):
    sender: str
    destination: str
    target: Port
    enroll: Port | None = None
    adapter: Literal["cisco", "syslog", "windows", "linux"]
    channel: Literal["udp", "tcp", "tls", "windows", "linux"]
    expected: Literal["IT", "OT", "DMZ"]

    @model_validator(mode="after")
    def validate_path(self):
        IPv4Address(self.sender)
        IPv4Address(self.destination)
        if self.channel in ("windows", "linux"):
            if self.adapter != self.channel or self.enroll is None:
                raise ValueError
        elif self.adapter not in ("cisco", "syslog") or self.enroll is not None:
            raise ValueError
        return self


class Question(Input):
    question: str = Field(pattern=r"^[А-Яа-яЁёA-Za-z0-9 .,!?\-]{3,220}$")
    previous: str = Field(default="none", max_length=100)
    incident_id: UUID | None = None
    connection: Connection | None = None
    rule: str | None = None

    @model_validator(mode="after")
    def validate_question(self):
        if sum(x is not None for x in (self.incident_id, self.connection, self.rule)) != 1:
            raise ValueError
        if self.rule is not None and self.rule not in IDS:
            raise ValueError
        self.question = " ".join(self.question.split())
        if len(self.question) < 3 or SENSITIVE.search(self.question.lower()):
            raise ValueError
        return self


class Card(Input):
    title: Text
    match: Text


class Catalog(Input):
    version: str = Field(pattern=r"^\d{1,3}\.\d{1,3}\.\d{1,3}$")
    release: str = Field(pattern=r"^\d{1,3}\.\d{1,3}\.\d{1,3}$")
    rules: dict[str, Card]


class Section(Input):
    heading: Text
    items: list[Text] = Field(min_length=1, max_length=20)


class Comparison(Input):
    field: Text
    old: Text
    new: Text
    warning: Text


class Answer(Input):
    intent: Literal["explain", "check", "limits", "suggest", "refuse"]
    via: Literal["guard", "model", "reference", "policy"]
    focus: Text
    title: Text
    source: Text | None = None
    reference: Text | None = None
    sections: list[Section] = Field(min_length=1, max_length=5)
    diffs: list[Comparison] = Field(max_length=4)


def _unique(fields):
    obj = dict(fields)
    if len(obj) != len(fields):
        raise ValueError
    return obj


async def _question(request: Request):
    media = request.headers.get("content-type", "").partition(";")[0].strip().lower()
    if media != "application/json" or "content-encoding" in request.headers:
        raise HTTPException(415, "Требуется JSON")
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > 4096:
            raise HTTPException(413, "Размер вопроса превышен")
        raw.extend(chunk)
    try:
        return Question.model_validate(json.loads(raw.decode("utf-8"), object_pairs_hook=_unique))
    except (ValueError, RecursionError):
        raise HTTPException(422, INVALID) from None


def _enabled():
    if os.getenv("SOC_ADVISOR_ENABLED") != "1":
        raise HTTPException(503, "Локальный помощник не подключён.")


async def _read_response(res):
    # The service uses 503 both for overload and for model failures. Only
    # contention on our own semaphore is known to be a busy worker.
    if (
        res.status_code != 200
        or res.headers.get("content-type", "").partition(";")[0] != "application/json"
        or "content-encoding" in res.headers
        or "transfer-encoding" in res.headers
    ):
        raise ValueError
    size = int(res.headers["content-length"])
    if not 0 < size <= 32768:
        raise ValueError
    data = bytearray()
    async for chunk in res.aiter_raw():
        if len(data) + len(chunk) > size:
            raise ValueError
        data.extend(chunk)
    if len(data) != size:
        raise ValueError
    return json.loads(data.decode("utf-8"), object_pairs_hook=_unique)


def _answer(obj, case):
    result = Answer.model_validate(obj, strict=True)
    if result.intent == "refuse":
        if result.reference or result.source or result.diffs:
            raise ValueError
    elif not result.reference or not result.source or result.via == "policy":
        raise ValueError
    if result.diffs:
        if result.intent != "suggest" or case["kind"] != "connection":
            raise ValueError
        # Only display comparisons for this path, with both values checked locally.
        agent = case["channel"] in ("windows", "linux")
        comparisons = {"Отправитель · порт назначения": (case["target_port"], case["server_port"])}
        if agent:
            comparisons["АРМ · порт регистрации"] = (case["enroll_target"], case["enroll"])
        if case["host_profile"]:
            comparisons[f"/onboarding/profiles/{case['profile_index']}/zone"] = (
                case["profile"],
                case["expected"],
            )
        if not case["auto"]:
            comparisons["/onboarding/" + ("agents" if agent else "syslog")] = ("false", "true")
        for diff in result.diffs:
            old, new = comparisons.pop(diff.field)
            if (diff.old, diff.new) != (str(old), str(new)) or old == new:
                raise ValueError
    return result.model_dump(exclude_none=True)


async def _exchange(payload=None):
    """Two fixed HTTP messages on one Unix socket, with a whole-operation deadline."""
    _enabled()
    ask = payload is not None
    method, path = ("POST", "/api/ask") if ask else ("GET", "/catalog")
    headers = {"Origin": ORIGIN, "Content-Type": "application/json"} if ask else {}
    body = canonical(payload).encode() if ask else None
    try:
        async with asyncio.timeout(50 if ask else 3):
            transport = httpx.AsyncHTTPTransport(uds=SOCKET, trust_env=False)
            async with httpx.AsyncClient(transport=transport, trust_env=False, timeout=50) as client:
                client.headers.clear()
                async with client.stream(method, ORIGIN + path, headers=headers, content=body) as res:
                    obj = await _read_response(res)
        if ask:
            return _answer(obj, payload["case"])
        catalog = Catalog.model_validate(obj, strict=True)
        if set(catalog.rules) != IDS:
            raise ValueError
        return catalog.model_dump()
    except (httpx.HTTPError, OSError, KeyError, ValueError, RecursionError):
        raise HTTPException(503, UNAVAILABLE) from None


async def fetch_catalog():
    return await _exchange()


def _connection(form):
    """Derive the advisor's categories here. Addresses, names and files stay in SOC."""
    config = site()
    policy, ports = config["onboarding"], config["ports"]
    addr = IPv4Address(form.sender)
    agent = form.channel in ("windows", "linux")
    if (
        addr.is_multicast
        or addr.is_unspecified
        or addr.is_loopback
        or form.sender in (config["admin_ip"], config["source_ip"])
    ):
        peer = "excluded"
    else:
        peer = "allowed" if any(addr in IPv4Network(n) for n in config["source_networks"]) else "outside"

    profile, index, bits = "missing", -1, -1
    route, adapter = "none", form.adapter
    if peer == "allowed":
        if not policy["profiles"] and len(config["sites"]) == 1:
            profile = "auto_it"
        for i, p in enumerate(policy["profiles"]):
            net = IPv4Network(p["network"])
            if addr in net and net.prefixlen > bits:
                profile = "training" if p.get("synthetic") else p["zone"]
                index, bits = i, net.prefixlen
        if not agent:
            for r in config["syslog_routes"]:
                if addr not in IPv4Network(r["network"]):
                    continue
                if r["transport"] == form.channel:
                    route = "relay" if "relay" in r else "training" if r.get("synthetic") else "direct"
                    adapter = r["source"]
                    break
                route = "conflict"
    return {
        "kind": "connection",
        "origin": "site",
        "channel": form.channel,
        "adapter": form.adapter,
        "peer": peer,
        "profile": profile,
        "expected": form.expected,
        "route": route,
        "enabled": adapter in config["sources"],
        "auto": policy["agents" if agent else "syslog"],
        "alias": form.channel in ("udp", "tcp") and policy["port_514"],
        "server_port": ports["agent" if agent else "syslog_" + form.channel],
        "target_port": form.target,
        "enroll": ports["enroll"] if agent else 1,
        "enroll_target": form.enroll if agent else 1,
        "mutual": form.channel == "tls" and config["tls_clients"],
        "destination": form.destination == config["source_ip"],
        "limit": policy["limit"],
        "host_profile": bits == 32,
        "profile_index": index,
    }


def _project(form, user, db):
    if form.connection:
        if not user.global_admin:
            raise HTTPException(403, "Настройки подключения доступны администратору SOC")
        return _connection(form.connection), "Настройки подключения SOC", None
    if form.rule:
        case = {"kind": "incident", "origin": "reference", "rule": form.rule, "occurrences": 0, "priority": 0}
        return case, "Справка по правилу SOC", None
    row = bound_incident(db, user, form.incident_id)
    if row["rule"] not in IDS or not 1 <= row["priority"] <= 4 or not 1 <= row["occurrences"] <= 2147483647:
        raise HTTPException(409, "Для этого инцидента нет описания правила в помощнике")
    # Advisor 0.1.0 uses the same wire schema for imported and portal records.
    case = {
        "kind": "incident",
        "origin": "training" if row["synthetic"] else "csv",
        "rule": row["rule"],
        "priority": row["priority"],
        "occurrences": row["occurrences"],
    }
    title = "Учебный инцидент SOC" if row["synthetic"] else "Карточка инцидента SOC"
    summary = {
        "heading": "В карточке SOC",
        "items": [
            (
                f"Приоритет P{row['priority']}. Повторы — {row['occurrences']}. "
                f"Свидетельства — {len(row['evidence'])}. Записи в истории — {len(row['timeline'])}."
            )
        ],
    }
    return case, title, summary


# The single portal worker holds neither chat history nor questions. A restart
# invalidates follow-ups. Bind every short-lived label to its session and selection.
_KEY = secrets.token_bytes(32)


def _sign(context, label, expires):
    prefix = f"{label}.{expires}"
    return prefix + "." + hmac.digest(_KEY, (prefix + context).encode(), "sha256").hex()


def _previous(context, token):
    if token == "none":
        return token
    match = re.fullmatch(r"(explain|check|limits|suggest)\.([0-9]{1,12})\.[a-f0-9]{64}", token)
    if match:
        label, expires = match.groups()
        if int(expires) > time.monotonic() and hmac.compare_digest(token, _sign(context, label, expires)):
            return label
    raise HTTPException(422, "Начните разбор заново для выбранных данных")


_slots = {"ask": threading.BoundedSemaphore(1), "catalog": threading.BoundedSemaphore(2)}
_recent = {}
_lock = threading.Lock()


@contextmanager
def _admit(request, user, action):
    _enabled()
    if request.url.query:
        raise HTTPException(422, INVALID)
    with _lock:
        now = time.monotonic()
        for key in list(_recent):
            if _recent[key][-1] <= now - 60:
                del _recent[key]
        key = user.login, action
        history = _recent.get(key, deque())
        while history and history[0] <= now - 60:
            history.popleft()
        if (not history and len(_recent) >= 2048) or len(history) >= (12 if action == "ask" else 60):
            raise HTTPException(429, "Лимит запросов помощника. Повторите через минуту.")
        history.append(now)
        _recent[key] = history
    slot = _slots[action]
    if not slot.acquire(blocking=False):
        raise HTTPException(503, BUSY)
    try:
        yield
    finally:
        slot.release()


@router.get("/catalog")
async def catalog(request: Request, user: Viewer, db=transaction):
    with _admit(request, user, "catalog"):
        await run_in_threadpool(db.commit)
        return dict(await fetch_catalog(), connection=user.global_admin)


@router.post("/ask")
async def ask(request: Request, user: Viewer, form: Annotated[Question, Depends(_question)], db=transaction):
    with _admit(request, user, "ask"):
        case, source, summary = await run_in_threadpool(_project, form, user, db)
        selected = form.model_dump(exclude={"question", "previous"})
        context = canonical((user.token, user.role, user.sites, selected, case))
        payload = {"case": case, "question": form.question, "previous": _previous(context, form.previous)}
        # Do not retain a transaction or session update lock during CPU inference.
        await run_in_threadpool(db.commit)
        result = await _exchange(payload)
        if await run_in_threadpool(session, request, db) != user:
            raise HTTPException(403, "Права доступа изменились")
        if result["intent"] == "refuse":
            result["previous"] = "none"
        else:
            result["source"] = source
            if summary:
                result["sections"].insert(0, summary)
            result["previous"] = _sign(context, result["intent"], int(time.monotonic()) + 600)
        return result
