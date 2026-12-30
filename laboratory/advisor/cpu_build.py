"""Unpack only CPU decoder binaries in the networkless build step."""

import re
import shutil
import subprocess
import tarfile
from pathlib import Path

from pins import PIN, require, verify

LIBRARY = re.compile(
    r"lib(?:ggml(?:-base|-cpu-[a-z0-9]+)?|llama(?:-common|-completion-impl)?|"
    r"mtmd)\.so(?:\.[0-9]+)*"
)
ROOT = Path("/opt/cpu")
ARCHIVES = Path("/build/media")


def main():
    ROOT.mkdir()
    row = PIN["cpu_linux"]
    archive = ARCHIVES / row["name"]
    verify(archive, row)
    links = {}
    with tarfile.open(archive, "r:gz") as tar:
        for entry in tar:
            parts = Path(entry.name).parts
            if len(parts) != 2 or parts[0] != "llama-b13368":
                continue
            name = parts[1]
            if not LIBRARY.fullmatch(name) and name not in ("llama-completion", "LICENSE"):
                continue
            target = ROOT / name
            if entry.issym():
                require(LIBRARY.fullmatch(name) and LIBRARY.fullmatch(entry.linkname), "Unexpected link")
                links[target] = entry.linkname
                continue
            require(entry.isfile() and 0 < entry.size < 150_000_000, "Unexpected runtime file")
            with tar.extractfile(entry) as src, target.open("xb") as dst:
                shutil.copyfileobj(src, dst)
            target.chmod(0o555 if name == "llama-completion" else 0o444)
    for target, name in links.items():
        target.symlink_to(name)
    require(all(p.is_file() and p.resolve().parent == ROOT for p in links), "Invalid shared library")
    # No maintainer scripts or package sources are executed.
    for dep in PIN["linux_deps"]:
        file = ARCHIVES / dep["name"]
        verify(file, dep)
        subprocess.run(["/usr/bin/dpkg-deb", "-x", str(file), "/build/sysroot"], check=True)
    sysroot = Path("/build/sysroot")
    for name in ("libgomp.so.1", "libstdc++.so.6", "libgcc_s.so.1"):
        choices = list(sysroot.rglob(name))
        require(len(choices) == 1 and choices[0].resolve().is_relative_to(sysroot), "Dependency")
        shutil.copyfile(choices[0], ROOT / name)
        (ROOT / name).chmod(0o444)
    shutil.copytree(sysroot / "usr/share/doc", ROOT / "doc", symlinks=True)
    # Debian runtime packages use relative links to the notice in gcc-12-base.
    # Keep them valid within the copied tree as well as in the base image.
    notice = ROOT / "doc" / "gcc-12-base"
    notice.mkdir()
    shutil.copyfile("/usr/share/doc/gcc-12-base/copyright", notice / "copyright")
    for pkg in ("libgcc-s1", "libstdc++6", "libgomp1"):
        require((ROOT / "doc" / pkg / "copyright").resolve() == notice / "copyright", "Missing GCC notice")
    env = dict(LD_LIBRARY_PATH=str(ROOT), HOME="/tmp", PATH="/usr/bin:/bin", OMP_NUM_THREADS="2")
    subprocess.run([str(ROOT / "llama-completion"), "--version"], check=True, cwd=ROOT, env=env)


if __name__ == "__main__":
    main()
