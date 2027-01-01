from portal import url,credentials,ca,client,p
from playwright.sync_api import sync_playwright
from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from hashlib import sha256
from urllib.parse import urlsplit
from base64 import b64encode
import socket,sys,json,datetime,os
def launch(pw):
    u=urlsplit(url)
    with socket.create_connection((u.hostname,u.port or 443),5) as conn:
        with ca.wrap_socket(conn,server_hostname=u.hostname) as s:
            key=x509.load_der_x509_certificate(s.getpeercert(binary_form=True)).public_key().public_bytes(ser.Encoding.DER,ser.PublicFormat.SubjectPublicKeyInfo)
    pin=b64encode(sha256(key).digest()).decode()
    return pw.chromium.launch(channel='chrome',headless=True,args=['--ignore-certificate-errors-spki-list='+pin,'--no-proxy-server','--disable-background-networking'])
def page_for(br,w=1440,h=920):
    t=br.new_page(viewport={'width':w,'height':h},locale='ru-RU',timezone_id='Asia/Irkutsk')
    t.set_default_timeout(10000)
    t.on('pageerror',lambda e:print('js error',str(e)[:140]))
    t.on('console',lambda e:print('console',e.text[:180]) if e.type=='error' and not '401' in e.text else None)
    t.on('response',lambda r:print('http',r.status,urlsplit(r.url).path) if r.status>=400 and not r.status==401 else None)
    return t
def authed(t,screen=None,creds=credentials):
    t.goto(url,wait_until='networkidle')
    assert t.locator('#login').is_visible()
    if screen:t.screenshot(path=p/(screen+'login.png'))
    t.fill('#auth input[name=login]',creds['login'])
    t.fill('#auth input[name=password]',creds['password'])
    t.click('#auth button')
    t.wait_for_selector('#shell:visible,#auth-error:not(:empty)')
    if not t.locator('#shell').is_visible():raise ValueError(t.inner_text('#auth-error')[:90])
    ready(t)
def ready(t):
    t.wait_for_selector('#content:not([aria-busy]) > *:not(.skeleton)')
    t.evaluate('() => document.fonts.ready')
    if t.locator('#issue:visible').count():print('ISSUE',t.inner_text('#issue')[:100])
def goto(t,k):
    if not t.locator('.rail').is_visible():
        t.click('.menu-button')
    sel='.navlink[data-value="'+k+'"]'
    with t.expect_response(lambda r:'/api/dashboard?' in r.url):
        t.locator(sel).click()
    t.wait_for_selector(sel+'[aria-current]',state='attached')
    ready(t)
def snap(t,name):
    t.emulate_media(reduced_motion='reduce')
    t.screenshot(path=p/(name+'.png'),mask=[t.locator('.identity span,.identity strong,.avatar:visible')],mask_color='#20394c')
def check(t,k):
    print(k, t.locator('#content .stat').count(),t.locator('#content .panel').count(),t.locator('#content tbody tr').count(),t.evaluate('()=>document.documentElement.scrollWidth-innerWidth'),flush=True)
if __name__=='__main__':
    with sync_playwright() as pw:
        br=launch(pw)
        t=page_for(br)
        authed(t,'')
        snap(t,'wide')
        check(t,'overview')
        for k in t.locator('.navlink').evaluate_all('(els)=>els.map(e=>e.dataset.value)')[1:]:
            goto(t,k)
            check(t,k)
            if k in ('usb','protection','network','health','ot'):snap(t,'test-'+k)
        goto(t,'overview')
        t.click('[data-action=theme]')
        snap(t,'dark')
        for w in [1366,1151,1024,768,390,320]:
            t.set_viewport_size({'width':w,'height':840})
            check(t,str(w))
            if w in (1366,390):snap(t,'size-'+str(w))
        t.click('#header [data-action=account]:visible')
        if t.locator('[data-action=logout]').count():t.locator('[data-action=logout]').click()
        br.close()
