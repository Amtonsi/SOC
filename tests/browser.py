"""Public client for the isolated browser acceptance scripts under tests/."""

import os
import socket
import ssl
from base64 import b64encode
from getpass import getpass
from hashlib import sha256
from pathlib import Path
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from playwright.sync_api import sync_playwright as sync_playwright

url = os.environ["SOC_TEST_URL"].rstrip("/")
ca = ssl.create_default_context(cafile=os.environ["SOC_TEST_CA"])
p = Path(os.environ["SOC_TEST_OUTPUT"])
p.mkdir(parents=True, exist_ok=True)


def launch(pw):
    # Pin only the leaf public key after a separate complete TLS validation.
    u = urlsplit(url)
    if u.scheme != "https" or u.path or u.username or u.password:
        raise ValueError("Use an HTTPS root")
    with socket.create_connection((u.hostname, u.port or 443), 5) as conn:
        with ca.wrap_socket(conn, server_hostname=u.hostname) as s:
            key = (
                x509.load_der_x509_certificate(s.getpeercert(binary_form=True))
                .public_key()
                .public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            )
    pin = b64encode(sha256(key).digest()).decode()
    return pw.chromium.launch(
        headless=True,
        args=["--ignore-certificate-errors-spki-list=" + pin, "--disable-background-networking"],
    )


def page_for(br, w=1440, h=920):
    # Explicit context allows a second tab to share the same operator session.
    t = br.new_context(viewport={"width": w, "height": h}, locale="ru-RU").new_page()
    t.set_default_timeout(12000)
    return t


def ready(t):
    t.wait_for_selector("#content:not([aria-busy]) > *:not(.skeleton)")
    t.evaluate("() => document.fonts.ready")
    if t.locator("#issue:visible").count():
        raise AssertionError("Console error")


def authed(t):
    user = input("SOC login > ")
    pw = getpass("SOC > ")
    t.goto(url, wait_until="domcontentloaded")
    t.fill("#auth input[name=login]", user)
    t.fill("#auth input[name=password]", pw)
    t.click("#auth button")
    t.wait_for_selector("#shell:visible")
    ready(t)


def goto(t, k):
    if not t.locator(".rail").is_visible():
        t.click(".menu-button")
    sel = '.navlink[data-value="' + k + '"]'
    with t.expect_response(lambda r: "/api/dashboard?" in r.url):
        t.locator(sel).click()
    t.wait_for_selector(sel + "[aria-current]", state="attached")
    ready(t)


def snap(t, name):
    t.emulate_media(reduced_motion="reduce")
    t.screenshot(
        path=p / (name + ".png"),
        mask=[t.locator(".identity span,.identity strong,.avatar:visible")],
        mask_color="#20394c",
    )
