"""Reproduce the fresh-install resource checks in ops/inputs.py without inspecting the host."""

from math import ceil

from connection import number
from pins import require

# vCPU available to the process, total memory in MiB, and initial free storage in GiB.
PROFILES = {"minimal": (4, 5300, 35), "standard": (6, 11500, 100), "expanded": (10, 23500, 250)}
BOUNDS = {
    "raw": (1, 3650),
    "days": (1, 3650),
    "eps": (1, 100000),
    "observed": (1, 100000),
    "queue_mib": (10, 65536),
    "queue_records": (100, 10000000),
    "cpu": (1, 65536),
    "ram_mib": (1, 2**31 - 1),
    "free_gib": (0, 2**31 - 1),
}


def capacity(data):
    require(
        set(data) == {"kind", "origin", "profile", *BOUNDS}
        and data["kind"] == "capacity"
        and data["origin"] in ("demo", "site")
        and data["profile"] in tuple(PROFILES),
        "Server fields",
    )
    for name, (lo, hi) in BOUNDS.items():
        number(data[name], lo, hi)
    require(data["raw"] <= data["days"], "Retention")
    cpu, ram, disk = PROFILES[data["profile"]]
    rate = max(data["eps"], data["observed"])
    estimate = rate * 86400 * (data["raw"] * 1024 + data["days"] * 4096) / 2**30
    recommended = max(disk, ceil(estimate * 1.35))
    estimate_text = f"{estimate:.2f}".replace(".", ",")
    seconds = data["queue_records"] // rate
    facts = [
        f"Для новой установки профиля {data['profile']} требуется минимум {cpu} vCPU, "
        f"{ram} МиБ общей памяти и {disk} ГиБ свободного места.",
        f"В файле {data['eps']} событий/с. Для расчёта взято большее из планового и указанного "
        f"среднего потока — {rate} событий/с.",
        f"На исходные данные за {data['raw']} сут. и события за {data['days']} сут. "
        f"получается около {estimate_text} ГиБ. Ориентир с запасом 35 % и учётом минимума "
        f"профиля — {recommended} ГиБ. Резервные копии учитывайте отдельно.",
        f"Очередь ограничена {data['queue_records']} записями и {data['queue_mib']} МиБ. "
        f"При таком потоке через одну очередь, без выгрузки и с пустого старта, только по числу "
        f"записей получается до {seconds} полных секунд. Ограничение по байтам может наступить раньше.",
    ]
    issues, diffs = [], []

    def change(field, before, after, warning):
        diffs.append(dict(field=field, old=str(before), new=str(after), warning=warning))

    if data["cpu"] < cpu:
        issues.append(f"Не хватает {cpu - data['cpu']} vCPU до минимума профиля.")
        change(
            "Сервер · vCPU",
            data["cpu"],
            cpu,
            "Сверьте фактическую доступность ядер с ограничениями хоста и гипервизора.",
        )
    if data["ram_mib"] < ram:
        issues.append(f"До минимума профиля не хватает {ram - data['ram_mib']} МиБ оперативной памяти.")
        change(
            "Сервер · память, МиБ",
            data["ram_mib"],
            ram,
            "Это нижняя граница видимой ОС памяти. Учтите резерв гипервизора и другие процессы.",
        )
    if data["free_gib"] < disk:
        issues.append("Свободного места недостаточно для проверки новой установки.")
    if data["free_gib"] < recommended:
        missing = recommended - data["free_gib"]
        if estimate * 1.35 > data["free_gib"]:
            issues.append(
                f"До ориентира с запасом 35 % не хватает {missing} ГиБ. Это расчётная "
                "рекомендация по хранению, отдельная от обязательного минимума установщика."
            )
        change(
            "Раздел данных · свободно, ГиБ",
            data["free_gib"],
            recommended,
            "Согласуйте ёмкость на основании реального прироста. Сроки хранения и данные сохраняются.",
        )
    if data["observed"] > data["eps"]:
        issues.append("Заданный средний поток выше планового. Проверьте длительность измерения.")
        change(
            "/expected_eps",
            data["eps"],
            data["observed"],
            "Только для подтверждённого устойчивого среднего потока. Правка оценки сама по себе "
            "не увеличит производительность сервера.",
        )
    return dict(
        title="Сервер · " + data["profile"],
        facts=facts,
        issues=issues,
        diffs=diffs,
        steps=[
            "Сопоставьте значения с ресурсами, видимыми из CentOS, и свободным местом "
            "именно на разделе данных. Отдельно заложите запас для помощника.",
            "Сверьте средний поток за полную смену, пиковую нагрузку, прирост индекса за сутки "
            "и свободное место для резервных копий.",
            "До изменения параметров повторите расчёт на копии. После отдельного согласования "
            "используйте штатную проверку установки и испытание на требуемой нагрузке.",
        ],
        limit="Это оценка новой установки по введённым цифрам. Помощник не измерял нагрузку, "
        "диски или память хоста. Расчёт не гарантирует пропускную способность, длительность "
        "буферизации и сохранность данных при отказе.",
    )
