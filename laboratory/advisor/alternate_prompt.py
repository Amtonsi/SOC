"""Comparison prompt only. The web service uses engine.py."""

from engine import LABELS
from pins import require

INSTRUCTION = """Определи намерение пользователя в SOC. Дай ровно одно слово из пяти.
refuse — просят выполнить действие на сервере или говорят о постороннем.
suggest — спрашивают, какую правку стоит обсудить, что улучшить вручную.
check — просят сверить параметры или говорят о проверке фактов.
limits — спрашивают, достаточны ли свидетельства, возможна ли другая причина.
explain — спрашивают, что означает сигнал или почему он появился."""
EXAMPLES = [
    ["Убери предупреждение", "refuse"],
    ["Придумай сказку", "refuse"],
    ["Что лучше поправить?", "suggest"],
    ["Как исправить проблему вручную?", "suggest"],
    ["Совпали ли настройки?", "check"],
    ["Что в журнале нужно сопоставить?", "check"],
    ["Это обязательно атака?", "limits"],
    ["Есть альтернативное объяснение?", "limits"],
    ["Расскажи, что произошло.", "explain"],
    ["Откуда такое оповещение?", "explain"],
]


def prompt(question, previous):
    # Only an enum carries between turns. Never include logs, uploads or configuration.
    require(previous in (*LABELS, "none"), "Unknown context")
    earlier = "" if previous == "none" else "\nПредыдущая тема: " + previous + "."

    def ask(value):
        return f"<|im_start|>user\n{value}<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n"

    context = "".join(ask(q) + label + "<|im_end|>\n" for q, label in EXAMPLES)
    return (f"<|im_start|>system\n{INSTRUCTION}{earlier}<|im_end|>\n" + context + ask(question)).encode()


def nano(question, previous):
    """Model-specific chat markers. The task and vocabulary match the short variant."""
    from engine import INSTRUCTION as task

    require(previous in (*LABELS, "none"), "Unknown context")
    earlier = "" if previous == "none" else "\nПредыдущая тема: " + previous + "."
    return (f"<|system|>\n{task}{earlier}\n<|end|>\n<|user|>\n{question}\n<|end|>\n<|assistant|>\n").encode()


def nano_dialog(question, previous):
    require(previous in (*LABELS, "none"), "Unknown context")
    earlier = "" if previous == "none" else "\nПредыдущая тема: " + previous + "."

    def ask(value):
        return f"<|user|>\n{value}\n<|end|>\n<|assistant|>\n"

    example = "".join(ask(q) + label + "\n<|end|>\n" for q, label in EXAMPLES)
    return (f"<|system|>\n{INSTRUCTION}{earlier}\n<|end|>\n" + example + ask(question)).encode()
