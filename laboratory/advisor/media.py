"""Fetch only reviewed public files on a connected staging machine, or verify them offline."""

import argparse
import json
import os
import shutil
import time
import urllib.parse
import urllib.request
from pathlib import Path

from pins import BASE, PIN, require, verify

ALLOWED = {
    "deb.debian.org",
    "github.com",
    "release-assets.githubusercontent.com",
    "huggingface.co",
    "cdn-lfs.huggingface.co",
    "cdn-lfs.hf.co",
    "cas-bridge.xethub.hf.co",
    "us.aws.cdn.hf.co",
    "eu.aws.cdn.hf.co",
    "us.gcp.cdn.hf.co",
}


def address(value):
    u = urllib.parse.urlsplit(value)
    require(
        u.scheme == "https"
        and u.hostname in ALLOWED
        and not u.username
        and not u.password
        and u.port in {None, 443},
        "Unexpected download address",
    )
    return value


class Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return super().redirect_request(req, fp, code, msg, headers, address(newurl))


def download(folder, row):
    target = folder / row["name"]
    require(target.parent == folder and target.resolve() == target, "Destination")
    if target.exists():
        return verify(target, row)
    part = target.with_name(target.name + ".part")
    require(not part.is_symlink() and part.resolve() == part, "Temporary file")
    initial = part.stat().st_size if part.exists() else 0
    require(
        initial <= row["size"] and shutil.disk_usage(folder).free > row["size"] - initial + 1_073_741_824,
        "Insufficient free space or bad partial file",
    )
    before = time.monotonic()
    opener = urllib.request.build_opener(Redirect)
    done = initial
    next_print = done
    errors = 0
    while done < row["size"]:
        try:
            req = urllib.request.Request(
                address(row["source"]),
                headers={
                    "User-Agent": "SOC-Advisor-Offline-Prep/0.1",
                    "Accept-Encoding": "identity",
                    "Range": "bytes=" + str(done) + "-",
                },
            )
            with opener.open(req, timeout=60) as reader:
                if reader.status == 206:
                    cr = reader.headers["Content-Range"] or ""
                    require(
                        cr.startswith("bytes " + str(done) + "-") and cr.endswith("/" + str(row["size"])),
                        "Range mismatch",
                    )
                else:
                    require(reader.status == 200 and not done, "Server refused resume")
                require(not part.is_symlink() and part.resolve() == part, "Temporary path changed")
                with part.open("ab" if done else "xb") as output:
                    require(
                        output.tell() == done and os.fstat(output.fileno()).st_nlink == 1, "Temporary length"
                    )
                    pos = done
                    while block := reader.read(1024 * 512):
                        require(done + len(block) <= row["size"], "Payload is larger than declared")
                        output.write(block)
                        done += len(block)
                        if done >= next_print:
                            speed = (done - initial) / max(0.1, time.monotonic() - before) / 1e6
                            print(target.name, done, "/", row["size"], f"{speed:.2f} MB/s", flush=True)
                            next_print += 64 * 1024 * 1024
                    output.flush()
                    os.fsync(output.fileno())
                    if pos == done:
                        raise OSError("No progress")
        except (OSError, TimeoutError) as error:
            errors += 1
            if errors >= 4:
                raise RuntimeError("Transfer interrupted: " + type(error).__name__) from None
            time.sleep(errors * 2)
            done = part.stat().st_size if part.exists() else 0
    verify(part, row)
    require(not target.exists() and not target.is_symlink(), "Destination changed")
    part.rename(target)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("check", "fetch"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("--platform", choices=("linux", "windows", "both", "needle"), default="linux")
    args = parser.parse_args()
    dest = args.directory.expanduser().absolute()
    require(dest.resolve() == dest and not dest.is_relative_to(BASE), "Use an external directory")
    if args.mode == "fetch":
        dest.mkdir(parents=True, exist_ok=True)
    require(dest.is_dir(), "Media directory missing")
    files = (
        json.loads((BASE / "needle.lock.json").read_bytes()) if args.platform == "needle" else [PIN["model"]]
    )
    if args.platform in ("windows", "both"):
        files += [PIN["cpu_windows"]]
    if args.platform in ("linux", "both"):
        files += [PIN["cpu_linux"], *PIN["linux_deps"]]
    for row in files:
        require(Path(row["name"]).name == row["name"], "Filename")
        if args.mode == "fetch":
            download(dest, row)
        else:
            verify(dest / row["name"], row)


if __name__ == "__main__":
    main()
