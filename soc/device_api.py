"""Site-scoped device history and administration of effective configuration."""

from hashlib import sha256
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import StrictBool

from . import packages
from .auth import administrator, session, transaction
from .db import Asset, Strict, audit, put_asset
from .devices import binding, inventory
from .query import bound_asset
from .settings import site, utc

router = APIRouter(prefix="/api")


def visible(user, asset="", before=None):
    where = ["TRUE"]
    args = {"login": user.login}
    if not user.global_admin:
        where.append("c.action<>'intake.update'")
    if "*" not in user.sites:
        where.append("c.site=ANY(%(sites)s::text[])")
        args["sites"] = user.sites
    if user.role == "ot":
        where.append("c.zone='OT'")
    if asset:
        where.append("c.asset=%(asset)s")
        args["asset"] = asset
    if before:
        args["before"] = before
        where.append("c.seq < %(before)s")
    return " AND ".join(where), args


JOIN = " FROM device_change c LEFT JOIN device_seen s ON c.seq=s.seq AND s.login=%(login)s WHERE "


def summary(db, user, asset=""):
    where, args = visible(user, asset)
    return db.execute(
        """SELECT count(*) FILTER (WHERE s.seq IS NULL) AS unseen,
        count(*) FILTER (WHERE s.seq IS NULL AND c.action IN ('syslog.create','wazuh.create','package.create')) AS added,
        max(c.seq) AS latest"""
        + JOIN
        + where,
        args,
    ).fetchone()


@router.get("/changes")
def history(
    asset: Annotated[str, Query(max_length=80)] = "",
    unseen: bool = False,
    before: Annotated[int | None, Query(ge=1)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 40,
    user=Depends(session),
    db=transaction,
):
    where, args = visible(user, asset, before)
    if unseen:
        where += " AND s.seq IS NULL"
    rows = db.execute(
        "SELECT c.*,s.moment AS seen" + JOIN + where + " ORDER BY c.seq DESC LIMIT %(take)s",
        dict(args, take=limit + 1),
    ).fetchall()
    return dict(**summary(db, user, asset), items=rows[:limit], more=len(rows) > limit)


@router.get("/changes/pulse")
def pulse(
    asset: Annotated[str, Query(max_length=80)] = "",
    user=Depends(session),
    db=transaction,
):
    """Read-only signal while an operator is waiting for the first message or a new agent."""
    where, args = visible(user, asset)
    latest = db.execute(
        """SELECT c.seq,c.asset,c.name,c.action,c.moment,c.site,c.zone,n.netbios
        FROM device_change c LEFT JOIN asset_netbios n ON n.asset=c.asset WHERE c.action IN ('syslog.create','syslog.identify','syslog.conflict',
            'wazuh.create','wazuh.connect','wazuh.netbios','wazuh.address','wazuh.conflict','package.create','package.failed') AND """
        + where
        + " ORDER BY c.seq DESC LIMIT 1",
        args,
    ).fetchone()
    totals = summary(db, user)
    return dict(recent=latest, totals=totals, scope=summary(db, user, asset) if asset else totals)


@router.post("/changes/{seq}/seen")
def seen(seq: int, user=Depends(session), db=transaction):
    where, args = visible(user)
    if not db.execute(
        "SELECT 1 FROM device_change c WHERE c.seq=%(seq)s AND " + where,
        dict(args, seq=seq),
    ).fetchone():
        raise HTTPException(404, "Изменение не найдено")
    db.execute(
        "INSERT INTO device_seen(login,seq) VALUES(%s,%s) ON CONFLICT DO NOTHING",
        (user.login, seq),
    )
    return summary(db, user)


class Switch(Strict):
    enabled: StrictBool


@router.post("/devices/{aid}/enabled")
def enable(aid: str, body: Switch, user=Depends(administrator), db=transaction):
    db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", (aid,))
    row = bound_asset(db, user, aid)
    if not binding(db, aid):
        raise HTTPException(409, "Источник задан вручную")
    put_asset(db, Asset(**dict(inventory(row), enabled=body.enabled)), user.login)
    return {"id": aid, "enabled": body.enabled}


@router.get("/devices/{aid}/configuration")
def configuration(aid: str, user=Depends(session), db=transaction):
    row = bound_asset(db, user, aid)
    return {"asset": observed_asset(row), "binding": binding(db, aid)}


def observed_asset(row):
    current = inventory(row)
    if row.get("netbios"):
        current["netbios"] = row["netbios"]
    return current


@router.get("/onboarding")
def settings(user=Depends(administrator)):
    c = site()
    return dict(
        host=c["source_ip"],
        ports=c["ports"],
        allowed=c["source_networks"],
        policy=c["onboarding"],
        media={key: packages.bundled(key) for key in (*packages.WINDOWS, "linux")},
        manual=len(c["syslog_routes"]),
        reserved=sorted({r["network"] for r in c["syslog_routes"]}),
        sources=c["sources"],
    )


@router.post("/onboarding/network")
def network(body: packages.Network, user=Depends(administrator), db=transaction):
    cfg = packages.network_text(body)
    audit(db, user.login, "network.template", body.model, {"sha256": sha256(cfg.encode()).hexdigest()})
    return Response(
        content=cfg,
        media_type="text/plain",
        headers={"Content-Disposition": f'attachment; filename="SOC-{body.model}.cfg"'},
    )


@router.post("/onboarding/package")
def package(body: packages.Package, user=Depends(administrator), db=transaction):
    data, aid, full = packages.package(db, body, user.login)
    return Response(
        content=data,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="SOC-{body.name}.zip"',
            "X-Accel-Buffering": "no",
            "X-SOC-Asset": aid,
            "X-SOC-Media": "full" if full else "configuration",
            "X-SOC-SHA256": sha256(data).hexdigest(),
        },
    )


@router.get("/onboarding/configuration")
def active_configuration(user=Depends(administrator), db=transaction):
    """Export the active non-secret part of the device registry, not the private site file."""
    c = site()
    rows = db.execute(
        """SELECT a.*,n.netbios,to_jsonb(b)-'asset' AS route,p.confirmed_at FROM asset a
        JOIN device_binding b ON b.asset=a.id LEFT JOIN asset_netbios n ON n.asset=a.id LEFT JOIN package_request p ON p.asset=a.id ORDER BY a.id"""
    ).fetchall()
    audit(db, user.login, "devices.export", fields={"total": len(rows)})
    return dict(
        at=utc(),
        host=c["source_ip"],
        ports=c["ports"],
        allowed=c["source_networks"],
        policy=c["onboarding"],
        manual=c["syslog_routes"],
        dynamic=[
            dict(
                id=r["id"], asset=observed_asset(r), binding=dict(r["route"], confirmed_at=r["confirmed_at"])
            )
            for r in rows
        ],
    )
