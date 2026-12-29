"""Local/LDAPS authentication, site permissions, CSRF and session life cycle."""

import secrets
import ssl
from dataclasses import dataclass
from datetime import timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from .db import audit, connect, matches, password_hash, sha
from .settings import VERSION, site

router = APIRouter()
COOKIE = "__Host-SOC"
LOGIN = r"^[a-zA-Z0-9_.@-]{3,48}$"


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Login(Input):
    login: str = Field(pattern=LOGIN)
    password: str = Field(min_length=1, max_length=160)


class Change(Input):
    current: str = Field(min_length=1, max_length=160)
    new: str = Field(min_length=1, max_length=128)


class Account(Input):
    login: str = Field(pattern=LOGIN)
    role: Literal["admin", "operator", "auditor", "ot", "analyst"]
    sites: list[str] = Field(min_length=1, max_length=1000)
    password: str | None = Field(default=None, max_length=128)
    enabled: bool = True
    external: bool = False
    revision: int | None = None


@dataclass(frozen=True)
class Identity:
    login: str
    role: str
    sites: list
    csrf: str
    external: bool
    token: str

    @property
    def global_admin(self):
        return self.role == "admin" and self.sites == ["*"]

    def permitted(self, s, z=None):
        return ("*" in self.sites or s in self.sites) and (self.role != "ot" or z == "OT")

    def public(self):
        c = site()
        return dict(
            user=self.login,
            role=self.role,
            external=self.external,
            native=self.global_admin,
            csrf=self.csrf,
            version=VERSION,
            timezone=c["timezone"],
            session_minutes=c["session_minutes"],
            sites={k: v for k, v in c["sites"].items() if self.permitted(k, "OT")},
            sources=c["sources"],
        )


def database():
    with connect() as db:
        yield db


# Finish the shared request transaction before FastAPI sends headers or a session cookie.
# No endpoint streams data from this connection after returning.
transaction = Depends(database, scope="function")


def failure(db, login, code=403, action="access.denied"):
    audit(db, login, action)
    db.commit()
    raise HTTPException(code, "Сеанс завершён" if code == 401 else "Доступ запрещён")


def directory(username, pw):
    from ldap3 import NONE, Connection, Server, Tls
    from ldap3.utils.dn import escape_rdn

    if site()["auth"] != "ldap" or not pw or "@" in username:
        return False
    cfg = site()["ldap"]
    user = (
        cfg["user_dn"].replace("{login}", escape_rdn(username))
        if cfg.get("user_dn")
        else username + "@" + cfg["domain"]
    )
    server = Server(
        cfg["host"],
        port=cfg["port"],
        use_ssl=True,
        connect_timeout=5,
        get_info=NONE,
        tls=Tls(validate=ssl.CERT_REQUIRED, ca_certs_file="/ldap-ca.pem", valid_names=[cfg["host"]]),
    )
    try:
        conn = Connection(server, user=user, password=pw, auto_referrals=False, receive_timeout=8)
        try:
            return bool(conn.bind())
        finally:
            conn.unbind()
    except Exception:
        return False


def account(row, pw):
    if row and row["external"]:
        return directory(row["login"], pw)
    return matches(row["password"] if row else None, pw)


def check_rate(db, keys, login):
    rows = db.execute(
        "SELECT errors FROM attempts WHERE bucket=ANY(%s) AND since>now()-interval '10 min'", (keys,)
    ).fetchall()
    if any(x["errors"] >= 8 for x in rows):
        failure(db, login, 429, "auth.limited")


def register_error(db, keys, login):
    for k in keys:
        db.execute(
            """INSERT INTO attempts VALUES(%s,1,now()) ON CONFLICT(bucket) DO UPDATE SET
              errors=CASE WHEN attempts.since<now()-interval '10 min' THEN 1 ELSE attempts.errors+1 END,
              since=CASE WHEN attempts.since<now()-interval '10 min' THEN now() ELSE attempts.since END""",
            (k,),
        )
    audit(db, login, "auth.denied")
    db.commit()
    raise HTTPException(401, "Неверное имя или пароль")


def clear(res):
    res.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="strict")


def session(request: Request, db=transaction):
    token = sha(request.cookies.get(COOKIE, ""))
    u = db.execute(
        """SELECT u.login,u.role,u.sites,u.external,s.csrf FROM web_session s
        JOIN app_user u ON u.login=s.login WHERE s.token=%s AND u.enabled AND s.expires>now()
        AND s.created>now()-interval '12 hours'""",
        (token,),
    ).fetchone()
    if not u:
        raise HTTPException(401, "Требуется вход")
    if request.url.path != "/internal/authorize" and request.method not in ("GET", "HEAD", "OPTIONS"):
        if not secrets.compare_digest(u["csrf"].encode(), request.headers.get("x-csrf-token", "").encode()):
            failure(db, u["login"], action="csrf.denied")
    if request.url.path == "/api/changes/pulse":
        return Identity(**u, token=token)
    db.execute(
        """UPDATE web_session SET expires=now()+%s WHERE token=%s AND expires<now()+%s""",
        (timedelta(minutes=site()["session_minutes"]), token, timedelta(minutes=site()["session_minutes"] - 1)),
    )
    return Identity(**u, token=token)


def administrator(user=Depends(session), db=transaction):
    if not user.global_admin:
        failure(db, user.login)
    return user


def responder(user=Depends(session), db=transaction):
    if user.role not in ("admin", "analyst", "ot"):
        failure(db, user.login)
    return user


@router.post("/api/login")
def login(credentials: Login, request: Request, response: Response, db=transaction):
    login = credentials.login
    peer = request.headers.get("x-real-ip") or (request.client.host if request.client else "local")
    buckets = [sha("user:" + login.casefold()), sha("ip:" + peer)]
    check_rate(db, buckets, login)
    row = db.execute("SELECT * FROM app_user WHERE login=%s", (login,)).fetchone()
    if not account(row, credentials.password) or not row or not row["enabled"]:
        register_error(db, buckets, login)
    if not db.execute(
        "SELECT 1 FROM app_user WHERE login=%s AND enabled AND revision=%s FOR SHARE", (login, row["revision"])
    ).fetchone():
        raise HTTPException(409, "Повторите вход")
    db.execute("DELETE FROM attempts WHERE bucket=ANY(%s)", (buckets,))
    db.execute(
        """DELETE FROM web_session WHERE token IN (SELECT token FROM web_session WHERE login=%s
                ORDER BY created DESC OFFSET 4) OR token=%s""",
        (login, sha(request.cookies.get(COOKIE, ""))),
    )
    ticket = secrets.token_urlsafe(40)
    csrf = secrets.token_urlsafe(32)
    db.execute(
        "INSERT INTO web_session(token,login,csrf,expires) VALUES (%s,%s,%s,now()+%s)",
        (sha(ticket), login, csrf, timedelta(minutes=site()["session_minutes"])),
    )
    audit(db, login, "auth.login", fields={"peer": peer[:64]})
    response.set_cookie(COOKIE, ticket, secure=True, httponly=True, samesite="strict", max_age=43200, path="/")
    return Identity(login, row["role"], row["sites"], csrf, row["external"], sha(ticket)).public()


@router.post("/api/logout")
def logout(response: Response, user=Depends(session), db=transaction):
    db.execute("DELETE FROM web_session WHERE token=%s", (user.token,))
    audit(db, user.login, "auth.logout")
    clear(response)
    return {"ok": True}


@router.get("/api/me")
def me(user=Depends(session)):
    return user.public()


@router.api_route("/internal/authorize", methods=["GET", "HEAD", "POST", "DELETE", "PATCH", "PUT", "OPTIONS"])
def native(request: Request, user=Depends(administrator), db=transaction):
    if request.headers.get("x-audit-native") == "1" and request.headers.get("x-native-context"):
        audit(db, user.login, "native.open", request.headers.get("x-native-context", "")[:32])
    return Response(status_code=204)


@router.post("/api/password")
def change(body: Change, response: Response, user=Depends(session), db=transaction):
    if user.external:
        failure(db, user.login)
    keys = [sha("change:" + user.login)]
    check_rate(db, keys, user.login)
    row = db.execute("SELECT password FROM app_user WHERE login=%s FOR UPDATE", (user.login,)).fetchone()
    if not matches(row["password"], body.current):
        register_error(db, keys, user.login)
    if body.new == body.current:
        raise HTTPException(422, "Выберите другой пароль")
    db.execute(
        "UPDATE app_user SET password=%s,revision=revision+1 WHERE login=%s",
        (password_hash(body.new), user.login),
    )
    db.execute("DELETE FROM web_session WHERE login=%s", (user.login,))
    db.execute("DELETE FROM attempts WHERE bucket=%s", (keys[0],))
    audit(db, user.login, "account.change_password")
    clear(response)
    return {"ok": True}


@router.get("/api/admin/users")
def users(user=Depends(administrator), db=transaction):
    return db.execute(
        "SELECT login,role,sites,external,enabled,created,revision FROM app_user ORDER BY login"
    ).fetchall()


@router.post("/api/admin/users")
def save_user(a: Account, admin=Depends(administrator), db=transaction):
    if a.login in (admin.login, site()["admin"]):
        raise HTTPException(409, "Для собственной записи используйте смену пароля")
    if a.sites != ["*"] and not set(a.sites) <= set(site()["sites"]):
        raise HTTPException(422, "Проверьте площадки")
    if a.external and (site()["auth"] != "ldap" or a.password is not None or "@" in a.login):
        raise HTTPException(422, "Проверьте LDAPS")
    prev = db.execute("SELECT * FROM app_user WHERE login=%s FOR UPDATE", (a.login,)).fetchone()
    if (prev or {}).get("revision") != a.revision:
        raise HTTPException(409, "Версия записи устарела")
    digest = None if a.external else password_hash(a.password) if a.password else (prev or {}).get("password")
    if not a.external and not digest:
        raise HTTPException(422, "Требуется пароль")
    db.execute(
        """INSERT INTO app_user(login,role,sites,external,enabled,password) VALUES(%s,%s,%s,%s,%s,%s)
                  ON CONFLICT(login) DO UPDATE SET role=excluded.role,sites=excluded.sites,external=excluded.external,
                  enabled=excluded.enabled,password=excluded.password,revision=app_user.revision+1""",
        (a.login, a.role, a.sites, a.external, a.enabled, digest),
    )
    db.execute("DELETE FROM web_session WHERE login=%s", (a.login,))
    audit(
        db,
        admin.login,
        "account.update" if prev else "account.create",
        a.login,
        a.model_dump(exclude={"password"}),
    )
    return {"ok": True}
