#!/usr/bin/env python3
"""Pull and verify image configuration digests independently of mutable local tags."""

import concurrent.futures as cf
import json
import os
import subprocess as sp
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load():
    return json.loads((ROOT / "manifests/images.json").read_bytes())


def ref(i):
    return i["image"] + "@" + i["digest"]


def tag(i):
    return i["image"] + ":" + i["version"]


def image_id(name):
    c = sp.run(["docker", "image", "inspect", "-f", "{{.Id}}", name], capture_output=True, text=True)
    return c.stdout.strip() if not c.returncode else None


def verify(i, pull=False):
    expected = (i["digest"], i["config"])  # containerd manifest ID or classic Docker config ID
    if image_id(ref(i)) not in expected and pull:
        for attempt in range(4):
            proc = sp.run(
                ["docker", "pull", "--platform", "linux/amd64", ref(i)], capture_output=True, text=True
            )
            if not proc.returncode:
                break
            print(tag(i), "retry", attempt + 1, (proc.stderr or proc.stdout)[-230:], flush=True)
        if image_id(ref(i)) not in expected:
            raise ValueError("Не удалось проверить " + tag(i))
    if pull and image_id(ref(i)) in expected and image_id(tag(i)) not in expected:
        sp.run(["docker", "tag", ref(i), tag(i)], check=True)
    if image_id(tag(i)) not in expected:
        raise ValueError("Нет проверенного образа " + tag(i))
    print("VERIFIED", tag(i), image_id(tag(i)), flush=True)


def main(mode):
    images = list(load().values())
    if mode == "list":
        for i in images:
            print(tag(i), i["digest"])
        return
    if mode not in ("pull", "verify"):
        raise ValueError("pull/verify/list")
    with cf.ThreadPoolExecutor(max_workers=int(os.environ.get("SOC_PULL_WORKERS", 2))) as pool:
        list(pool.map(lambda i: verify(i, mode == "pull"), sorted(images, key=lambda x: x["bytes"])))


if __name__ == "__main__":
    main(sys.argv[1])
