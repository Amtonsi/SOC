"""Authenticated portal. Feeds and human sessions are separate security principals."""

import asyncio
import json
import secrets
from datetime import timedelta
from typing import Annotated, Literal
from uuid import UUID, uuid4

import psycopg
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import Field

from . import advisor, device_api
from .auth import Input, administrator, failure, responder, router, session, transaction
from .db import Asset, Jsonb, audit, canonical, put_asset, sha
from .indexer import coverage
from .ingest import ingest
from .query import SECTIONS, Filters, Scope, bound_asset, bound_event, bound_incident
from .query import STATUS as CASE_STATUS
from .settings import BASE, STATUS, json_file, site, stamp, utc

STATIC = BASE / "static"
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)
app.include_router(router)
app.include_router(device_api.router)
app.include_router(advisor.router)
app.mount("/static", StaticFiles(directory=STATIC), name="static")
F = Annotated[Filters, Query()]


@app.middleware("http")
async def guard(request: Request, call_next):
    try:
        if int(request.headers.get("content-length", 0)) > 2 * 1024 * 1024:
            return JSONResponse({"detail": "Размер запроса превышен"}, 413)
        if request.url.path.startswith("/api/advisor/"):
            try:
                async with asyncio.timeout(52):
                    response = await call_next(request)
            except TimeoutError:
                response = JSONResponse({"detail": advisor.UNAVAILABLE}, 503)
        else:
            response = await call_next(request)
    except Exception as e:
        # The request or exception can contain private evidence.
        print("HTTP request failed", type(e).__name__)
        response = JSONResponse({"detail": "Ошибка обработки запроса"}, 500)
    response.headers["Cache-Control"] = (
        "no-store" if not request.url.path.startswith("/static/fonts/") else "private, max-age=86400"
    )
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    )
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return response


@app.exception_handler(RequestValidationError)
async def invalid(request, exc):
    return JSONResponse({"detail": "Проверьте поля и формат данных"}, 422)


@app.exception_handler(ValueError)
async def value_invalid(request, exc):
    return JSONResponse({"detail": "Проверьте поля, ограничения и принадлежность к площадке"}, 422)


@app.exception_handler(psycopg.IntegrityError)
async def conflict(request, exc):
    return JSONResponse({"detail": "Значение уже используется или нарушена связь записей"}, 409)


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


@app.get("/ready")
def ready(db=transaction):
    db.execute("SELECT 1 FROM app_user LIMIT 1")
    return {"ok": True}


@app.get("/api/options")
def options(user=Depends(session), db=transaction):
    scope = Scope(user, Filters())
    assets = db.execute(
        "SELECT id,site,zone,segment,name,(SELECT netbios FROM asset_netbios n WHERE n.asset=asset.id) AS netbios,coalesce(extra->>'object','') AS object FROM asset WHERE "
        + scope.where("asset")
        + " ORDER BY name,id LIMIT 5000",
        scope.args,
    ).fetchall()
    return {
        "assets": assets,
        "views": db.execute(
            "SELECT name,settings FROM saved_view WHERE login=%s ORDER BY name",
            (user.login,),
        ).fetchall(),
        "sections": {k: v[0] for k, v in SECTIONS.items()},
    }


@app.get("/api/dashboard")
def dashboard(f: F, user=Depends(session), db=transaction):
    scope = Scope(user, f)
    data = scope.metrics(db)
    data.update(
        events=scope.fetch(db, "event"),
        incidents=scope.fetch(db, "incident"),
        assets=scope.fetch(db, "asset"),
        states=scope.states(db),
        filters=f.model_dump(),
        device_changes=device_api.summary(db, user),
    )
    if f.section == "usb":
        data["sessions"] = scope.sessions(db)
    if f.section == "health" and user.global_admin:
        data["health"] = platform_status(db)
    return data


@app.get("/api/events/{eid}")
def event(eid: UUID, user=Depends(session), db=transaction):
    row = bound_event(db, user, eid)
    if row.get("original"):
        audit(db, user.login, "evidence.open", eid, site_id=row["site"])
    return row


@app.get("/api/assets/{aid}")
def asset(aid: str, user=Depends(session), db=transaction):
    row = bound_asset(db, user, aid)
    row["binding"] = device_api.binding(db, aid)
    synthetic = bool(row["binding"] and row["binding"]["synthetic"])
    coverage(db, [row], synthetic)
    row["state"] = db.execute(
        """SELECT source,subject,ts,quality,event_id,data FROM state
        WHERE asset=%s AND synthetic=%s AND subject NOT IN ('last','snapshot') ORDER BY ts DESC LIMIT 100""",
        (aid, synthetic),
    ).fetchall()
    row["sources"] = db.execute(
        """SELECT source,ts,received,quality,event_id FROM state WHERE asset=%s
                    AND subject='last' AND synthetic=%s ORDER BY ts DESC""",
        (aid, synthetic),
    ).fetchall()
    return row


@app.post("/api/assets")
def save_asset(a: Asset, user=Depends(administrator), db=transaction):
    put_asset(db, a, user.login)
    return {"id": a.id}


@app.get("/api/incidents/{iid}")
def incident(iid: UUID, user=Depends(session), db=transaction):
    return bound_incident(db, user, iid)


class OpenCase(Input):
    event_id: UUID
    title: str = Field(min_length=4, max_length=220)
    reason: str = Field(min_length=5, max_length=1500)
    priority: int = Field(ge=1, le=4)


@app.post("/api/incidents", status_code=201)
def open_case(body: OpenCase, user=Depends(responder), db=transaction):
    """An analyst's decision is explicit and remains distinguishable from a rule hit."""
    eid = body.event_id
    event = bound_event(db, user, eid)
    locked = db.execute("SELECT digest FROM raw_event WHERE event_id=%s FOR UPDATE", (eid,)).fetchone()
    if not locked or not event.get("original"):
        raise HTTPException(409, "Истёк срок хранения исходной записи")
    if locked["digest"] != sha(canonical(event["original"]["payload"])):
        raise HTTPException(409, "Проверка исходной записи не пройдена")
    group = sha("manual/" + str(eid))
    if db.execute(
        "SELECT id FROM incident WHERE group_key=%s AND status NOT IN ('closed','false_positive')",
        (group,),
    ).fetchone():
        raise HTTPException(409, "По событию уже открыта ручная проверка")
    iid = uuid4()
    db.execute(
        """INSERT INTO incident(id,rule,group_key,title,priority,status,owner,asset,site,zone,segment,
                     first_seen,last_seen,synthetic)
        VALUES(%s,'manual',%s,%s,%s,'new',%s,%s,%s,%s,%s,%s,%s,%s)""",
        (
            iid,
            group,
            body.title,
            body.priority,
            user.login,
            event["asset"],
            event["site"],
            event["zone"],
            event["segment"],
            event["ts"],
            event["ts"],
            event["synthetic"],
        ),
    )
    db.execute("INSERT INTO evidence(incident_id,event_id) VALUES(%s,%s)", (iid, eid))
    db.execute(
        "INSERT INTO timeline(incident_id,actor,action,info) VALUES(%s,%s,'manual',%s)",
        (
            iid,
            user.login,
            Jsonb(dict(event=str(eid), comment=body.reason, digest=locked["digest"])),
        ),
    )
    if not event["synthetic"]:
        for channel in site()["notifications"]:
            if body.priority <= channel["priority"]:
                db.execute(
                    "INSERT INTO notice(incident_id,channel) VALUES(%s,%s)",
                    (iid, channel["url"]),
                )
    audit(
        db,
        user.login,
        "case.open",
        iid,
        {"event_id": str(eid), "synthetic": event["synthetic"]},
        event["site"],
    )
    return {"id": iid}


class Edit(Input):
    status: str | None = Field(default=None, max_length=32)
    priority: int | None = Field(default=None, ge=1, le=4)
    owner: str | None = Field(default=None, max_length=96)
    comment: str = Field(default="", max_length=3000)
    version: int = Field(ge=1)


@app.patch("/api/incidents/{iid}")
def change(iid: UUID, body: Edit, user=Depends(responder), db=transaction):
    row = bound_incident(db, user, iid, True)
    if body.version != row["version"]:
        raise HTTPException(409, "Инцидент уже изменён. Откройте его заново.")
    status = body.status or row["status"]
    if status not in CASE_STATUS:
        raise HTTPException(422, "Статус не поддерживается")
    diff = {}
    for k in ("priority", "status", "owner"):
        v = getattr(body, k)
        if v is not None and v != row[k]:
            diff[k] = [row[k], v]
            row[k] = v
    if body.comment.strip():
        diff["comment"] = body.comment.strip()
    if not diff:
        raise HTTPException(422, "Укажите изменение или комментарий")
    if status in ("closed", "false_positive") and "status" in diff and not diff.get("comment"):
        raise HTTPException(422, "Укажите основание закрытия")
    db.execute(
        """UPDATE incident SET priority=%s,status=%s,owner=%s,version=version+1,updated=clock_timestamp(),indexed=NULL
                WHERE id=%s""",
        (row["priority"], status, row["owner"], iid),
    )
    db.execute(
        "INSERT INTO timeline(incident_id,actor,action,info) VALUES(%s,%s,%s,%s)",
        (iid, user.login, "edit", Jsonb(diff)),
    )
    audit(db, user.login, "case.edit", iid, {"changes": list(diff)}, row["site"])
    return bound_incident(db, user, iid)


class View(Input):
    name: str = Field(min_length=1, max_length=80)
    settings: Filters


@app.post("/api/views")
def save_view(v: View, user=Depends(session), db=transaction):
    db.execute(
        """INSERT INTO saved_view VALUES(%s,%s,%s) ON CONFLICT(login,name) DO UPDATE SET settings=excluded.settings""",
        (user.login, v.name, Jsonb(v.settings.model_dump(mode="json"))),
    )
    return {"ok": True}


@app.delete("/api/views")
def delete_view(name: str, user=Depends(session), db=transaction):
    db.execute("DELETE FROM saved_view WHERE login=%s AND name=%s", (user.login, name))
    return {"ok": True}


def platform_status(db):
    result = {}
    for name, seconds in [
        ("worker", 60),
        ("syslog", 60),
        ("backup", 86400 * 2),
        ("host", 600),
    ]:
        try:
            entry = json.loads((STATUS / (name + ".json")).read_bytes())
            age = (utc() - stamp(entry["at"])).total_seconds()
            entry["fresh"] = 0 <= age < seconds
            result[name] = entry
        except (ValueError, KeyError, TypeError, OSError):
            result[name] = None
    result["counters"] = {row["metric"]: row["value"] for row in db.execute("SELECT * FROM counters")}
    result["quarantine"] = db.execute(
        "SELECT received,source,reason,digest,asset FROM quarantine ORDER BY seq DESC LIMIT 40"
    ).fetchall()
    result["audit"] = db.execute(
        "SELECT moment,actor,action,object_id FROM audit ORDER BY seq DESC LIMIT 25"
    ).fetchall()
    result["rules"] = db.execute(
        "SELECT ts,digest,actor FROM policy_change ORDER BY id DESC LIMIT 20"
    ).fetchall()
    result["rules_count"] = len(json_file("rules.json")["rules"])
    return result


@app.get("/api/audit")
def audit_log(user=Depends(session), db=transaction):
    if user.role not in ("admin", "auditor"):
        failure(db, user.login)
    return db.execute(
        """SELECT seq,moment,actor,action,site,object_id,fields FROM audit
           WHERE (%s OR site=ANY(%s::text[])) ORDER BY seq DESC LIMIT 500""",
        ("*" in user.sites, user.sites),
    ).fetchall()


class Feed(Input):
    label: str = Field(pattern=r"^[a-zA-Z0-9_-]{2,64}$")
    asset: str = Field(min_length=1, max_length=80)
    source: str = Field(min_length=1, max_length=32)
    days: int = Field(default=30, ge=1, le=365)
    synthetic: bool = False


@app.get("/api/admin/feeds")
def feeds(admin=Depends(administrator), db=transaction):
    return db.execute(
        "SELECT label,source,asset,disabled,expires,synthetic FROM api_key ORDER BY label"
    ).fetchall()


@app.post("/api/admin/feeds")
def grant(feed: Feed, admin=Depends(administrator), db=transaction):
    a = bound_asset(db, admin, feed.asset)
    if not a["enabled"] or feed.source not in site()["sources"]:
        raise HTTPException(422, "Поток отключён")
    value = secrets.token_urlsafe(48)
    db.execute(
        "INSERT INTO api_key(digest,label,asset,source,expires,synthetic) VALUES(%s,%s,%s,%s,now()+%s,%s)",
        (
            sha(value),
            feed.label,
            feed.asset,
            feed.source,
            timedelta(days=feed.days),
            feed.synthetic,
        ),
    )
    audit(db, admin.login, "feed.create", feed.label, feed.model_dump(), a["site"])
    return {"token": value}


@app.delete("/api/admin/feeds/{label}")
def revoke(label: str, admin=Depends(administrator), db=transaction):
    db.execute("UPDATE api_key SET disabled=true WHERE label=%s", (label,))
    audit(db, admin.login, "feed.revoke", label)
    return {"ok": True}


class Batch(Input):
    records: list[dict | str] = Field(min_length=1, max_length=200)


def binding_for(request, db):
    token = request.headers.get("authorization", "")
    if not token.startswith("Bearer "):
        raise HTTPException(401, "Требуется ключ источника")
    binding = db.execute(
        "SELECT * FROM api_key WHERE digest=%s AND NOT disabled AND expires>now() FOR SHARE",
        (sha(token[7:]),),
    ).fetchone()
    if not binding:
        raise HTTPException(403, "Ключ недействителен")
    return binding


@app.get("/api/v1/feed")
def own_feed(request: Request, db=transaction):
    binding = binding_for(request, db)
    return {k: binding[k] for k in ("label", "asset", "source", "synthetic", "expires")}


@app.post("/api/v1/events")
def batch(request: Request, b: Batch, db=transaction):
    binding = binding_for(request, db)
    result = []
    for obj in b.records:
        result.append(
            ingest(
                db,
                binding["source"],
                binding["asset"],
                obj,
                sender=binding["label"],
                synthetic=binding["synthetic"],
            )
        )
    return {"results": result}


@app.get("/api/export/{table}/{fmt}")
def export(
    table: Literal["event", "incident", "asset", "state", "session"],
    fmt: Literal["csv", "html", "pdf"],
    f: F,
    user=Depends(session),
    db=transaction,
):
    from .reports import bundle

    scope = Scope(user, f)
    if table == "state":
        rows = scope.states(db, 5001)
    elif table == "session":
        if f.section != "usb":
            raise HTTPException(422, "Выберите раздел СНИ и USB")
        rows = scope.sessions(db, 5001)
    else:
        rows = scope.fetch(db, table, 5001)
    if len(rows) > 5000:
        raise HTTPException(413, "Уточните фильтры. В одном отчёте до 5000 записей.")
    audit(
        db,
        user.login,
        "report." + fmt,
        table,
        {"rows": len(rows), "section": f.section, "synthetic": f.synthetic},
        f.site or None,
    )
    return bundle(fmt, table, rows, scope)


@app.get("/api/incidents/{iid}/report/{fmt}")
def report(iid: UUID, fmt: Literal["csv", "html", "pdf"], user=Depends(session), db=transaction):
    from .reports import case_report

    item = bound_incident(db, user, iid)
    audit(db, user.login, "case.report", iid, {"format": fmt}, item["site"])
    return case_report(fmt, item, user)
