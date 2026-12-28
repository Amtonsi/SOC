"""Conservative removable-media attribution. No operation implies completed copying."""

import re

PRESENCE = {"usb.connected", "usb.present_on_start", "usb.present_after_gap"}
RESET = {"usb.collector_gap", "usb.collector_ready"}
TRANSITIONS = sorted(PRESENCE | RESET | {"usb.disconnected"})


def volumes(record):
    d = record["data"]
    values = [d.get("volume"), d.get("drive"), *(d.get("drives") or [])]
    return {
        str(v).strip().rstrip("\\").upper()
        for v in values
        if v and re.fullmatch(r"[a-zA-Z]:\\?", str(v).strip())
    }


def candidate(active, data):
    ident = str(data.get("device_id") or "").strip().upper()
    if ident:
        return active.get(ident)
    path = str(data.get("objectname") or data.get("path") or "").strip().upper()
    drive = path[:2] if re.match(r"^[A-Z]:\\", path) else ""
    if drive:
        matches = [r for r in active.values() if drive in volumes(r)]
        if len(matches) == 1:
            return matches[0]


def links(rows, window, trusted):
    active = {}
    trusted = {v.upper() for v in trusted}
    for row in rows:
        kind = row["kind"]
        ident = row["subject"]
        if kind in RESET:
            active.clear()
        elif kind in PRESENCE:
            active[ident] = row
        elif kind == "usb.disconnected":
            active.pop(ident, None)
        elif kind == "usb.metadata" and ident in active:
            # Metadata can arrive after Plug and Play assigns a drive letter.
            # A missing mount after an update invalidates the earlier path.
            prev = active[ident]
            active[ident] = dict(prev, data=row["data"], mapping=row)
        elif kind == "file.access":
            connected = candidate(active, row["data"])
            if not connected or connected["kind"] != "usb.connected" or connected["subject"] in trusted:
                continue
            if 0 < (row["ts"] - connected["ts"]).total_seconds() <= window:
                if connected.get("mapping") and not row["data"].get("device_id"):
                    yield [connected, connected["mapping"], row]
                else:
                    yield [connected, row]
