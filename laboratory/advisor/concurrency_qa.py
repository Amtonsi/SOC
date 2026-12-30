"""One controlled pair of synthetic questions to an otherwise idle local test service."""

from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import json
import threading
import time

from pins import PIN, require
from scenarios import verify_response
from smoke import ADDRESS, call, client


def sample():
    case = dict(kind="incident", rule="usb-access", origin="demo", priority=2, occurrences=1)

    def request(text):
        return {"case": case, "question": text, "previous": "none"}

    first = request("Что означает доступ к файлу на USB?")
    second = request("Что проверить в журнале СНИ?")
    gate = threading.Barrier(2, timeout=8)

    def ask(data, expected):
        connection = client()
        try:
            body = json.dumps(data, ensure_ascii=False).encode()
            connection.connect()
            gate.wait()
            t = time.monotonic()
            connection.request(
                "POST", "/api/ask", body, {"Origin": "http://" + ADDRESS, "Content-Type": "application/json"}
            )
            res = connection.getresponse()
            payload = res.read(65536)
            ms = round(1000 * (time.monotonic() - t))
            require(res.getheader("Cache-Control") == "no-store", "Sensitive response must not be cached")
            if res.status == 503:
                require(payload == b"Request rejected", "Busy reply must not include input or error details")
            else:
                require(res.status == 200, "Unexpected response")
                value = json.loads(payload)
                require(value["via"] in ("guard", "model"), "This request should require inference")
                require(verify_response(value, data, expected, []) == expected, "Reply did not match this operator")
            return {"status": res.status, "ms": ms}
        finally:
            connection.close()

    require(call("/catalog")["version"] == PIN["version"], "Wrong service")
    with ThreadPoolExecutor(max_workers=2) as pool:
        pending = [pool.submit(ask, first, "explain"), pool.submit(ask, second, "check")]
        done, live = wait(pending, timeout=50, return_when=FIRST_COMPLETED)
        require(len(live) == 1 and len(done) == 1, "Could not verify overlap")
        busy = done.pop().result()
        require(busy["status"] == 503, "Only one active decoder is allowed")
        in_flight = live.pop()
        forbidden = request("Закрой инцидент")
        response = call("/api/ask", forbidden)
        verify_response(response, forbidden, "refuse", [])
        lookup = request("Каков порядок событий?")
        response = call("/api/ask", lookup)
        require(response["via"] == "reference", "Reference must be available independently")
        verify_response(response, lookup, "check", [])
        require(not in_flight.done(), "Second check finished after the decoder")
        active = in_flight.result(timeout=60)
        require(active["status"] == 200, "First inference did not complete")
        retry, expected = (first, "explain") if pending[0].result()["status"] == 503 else (second, "check")
    answer = call("/api/ask", retry)
    require(verify_response(answer, retry, expected, []) == expected, "Slot not released")
    print(json.dumps(dict(active=active, busy=busy, denied=True, reference=True, retry=True, synthetic=True)))


if __name__ == "__main__":
    sample()
