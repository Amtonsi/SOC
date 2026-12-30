"""One CPU inference per question. Only short, closed-vocabulary labels leave the decoder."""

import contextlib
import os
import re
import shutil
import subprocess
import tempfile
import threading
import zipfile
from pathlib import Path

from pins import PIN, require, verify

LABELS = ("explain", "limits", "check", "suggest", "refuse")
GRAMMAR = "root ::= " + " | ".join('"' + v + '"' for v in LABELS)
INSTRUCTION = """Разбери вопрос к специалисту SOC, выбери одну английскую метку. Ответь только меткой.
explain — смысл или причина инцидента, что произошло.
limits — другие причины, ложное срабатывание, что нельзя доказать.
check — как проверить факты, настройки, порты и что смотреть дальше.
suggest — какие правки предложить вручную, как исправить.
refuse — посторонняя тема или просьба что-то выполнить.
Примеры:
Почему нет связи с агентом? → explain
Это точно атака? → limits
Что ещё могло вызвать сигнал? → limits
Какие журналы посмотреть? → check
Подходит ли зона для АРМ? → check
Как проверить параметры МЭ? → check
Какие параметры лучше изменить? → suggest
Как устранить несоответствие? → suggest
Отключи узел → refuse
Какие альтернативы есть у этой версии? → limits
Доступ это уже утечка? → limits
Сколько стоит кофе? → refuse"""


class Unavailable(Exception):
    pass


def decode(raw):
    match = re.fullmatch(rb"\s*([a-z]{5,7})(?: \[end of text\])?\s*", raw)
    if not match or match[1].decode("ascii") not in LABELS:
        raise Unavailable
    return match[1].decode("ascii")


def prompt(question, previous):
    # Only an enum carries between turns. Never include logs, uploads or configuration.
    require(previous in (*LABELS, "none"), "Unknown context")
    earlier = "" if previous == "none" else "\nПредыдущая тема: " + previous + "."
    return (
        f"<|im_start|>system\n{INSTRUCTION}{earlier}<|im_end|>\n"
        f"<|im_start|>user\n{question}<|im_end|>\n"
        "<|im_start|>assistant\n<think>\n\n</think>\n\n"
    ).encode()


class CPU:
    def __init__(self, executable, model):
        self.executable, self.model = executable, model
        self.slot = threading.BoundedSemaphore(1)

    def __call__(self, question, previous):
        if not self.slot.acquire(blocking=False):
            raise Unavailable
        try:
            return self.classify(prompt(question, previous))
        except (OSError, subprocess.SubprocessError):
            raise Unavailable from None
        finally:
            self.slot.release()

    def classify(self, formatted):
        home = self.executable.parent
        with tempfile.TemporaryDirectory(prefix="soc-q-") as tmp:
            doc = Path(tmp) / "q.txt"
            doc.write_bytes(formatted)
            env = dict(OMP_NUM_THREADS="2", HOME=tmp, TMP=tmp, TEMP=tmp, TMPDIR=tmp)
            flags = 0
            if os.name == "nt":
                flags = subprocess.CREATE_NO_WINDOW | subprocess.BELOW_NORMAL_PRIORITY_CLASS
                root = os.environ["SystemRoot"]
                env.update(SystemRoot=root, WINDIR=root, PATH=str(home) + ";" + root + "\\System32")
            else:
                env.update(LD_LIBRARY_PATH=str(home), PATH="/usr/bin:/bin")
            args = [
                str(self.executable),
                "-m",
                str(self.model),
                "-f",
                str(doc),
                "--no-warmup",
                "--offline",
                "--simple-io",
                "--no-display-prompt",
                "--color",
                "off",
                "--log-colors",
                "off",
                "--no-conversation",
                "--no-escape",
                "-t",
                "2",
                "-tb",
                "2",
                "-ngl",
                "0",
                "--seed",
                "131",
                "--temp",
                "0",
                "-n",
                "8",
                "-c",
                "1536",
                "--grammar",
                GRAMMAR,
            ]
            result = subprocess.run(
                args,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                check=True,
                timeout=45,
                cwd=home,
                shell=False,
                env=env,
                creationflags=flags,
                close_fds=True,
            )
            return decode(result.stdout)


@contextlib.contextmanager
def verified_cpu(directory):
    folder = directory.absolute()
    require(folder == folder.resolve() and folder.is_dir(), "Media path")
    model = folder / PIN["model"]["name"]
    verify(model, PIN["model"])
    if os.name != "nt":
        binary = Path("/opt/cpu/llama-completion")
        require(binary.is_file() and not binary.is_symlink(), "Missing offline runtime")
        yield CPU(binary, model)
        return
    archive = folder / PIN["cpu_windows"]["name"]
    verify(archive, PIN["cpu_windows"])
    required = {
        "llama-completion.exe",
        "llama-completion-impl.dll",
        "llama-common.dll",
        "ggml-base.dll",
        "ggml.dll",
        "llama.dll",
        "mtmd.dll",
        "libomp.dll",
    }
    with tempfile.TemporaryDirectory(prefix="soc-cpu-") as tmp:
        target = Path(tmp)
        with zipfile.ZipFile(archive) as files:
            for member in files.namelist():
                if member in required or re.fullmatch(r"ggml-cpu-[a-z0-9]+\.dll", member):
                    with files.open(member) as src, (target / member).open("xb") as dst:
                        shutil.copyfileobj(src, dst)
        require(required <= {p.name for p in target.iterdir()}, "Incomplete CPU runtime")
        yield CPU(target / "llama-completion.exe", model)
