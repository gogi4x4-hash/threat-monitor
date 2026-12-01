# -*- coding: utf-8 -*-
"""
threat-monitor: автоматизированный мониторинг и реагирование на угрозы.

Источники данных (минимум 2 из 3 по заданию):
  1. Логи Suricata (logs/suricata_events.json) — события сетевой безопасности.
  2. API NVD (services.nvd.nist.gov) — CVSS-баллы для CVE из логов.
  3. API AlienVault OTX (otx.alienvault.com) — репутация внешних IP (бонус).
  VirusTotal/Vulners подключаются аналогично (пример в коде, нужен API-ключ).

Что делает:
  - загружает логи и дополняет данные ответами API;
  - ищет угрозы: опасные уязвимости (CVSS >= 7.0) и подозрительный трафик
    (DNS-beaconing — частые запросы одного домена с одного хоста);
  - реагирует: имитация блокировки IP + уведомление в консоль
    (Telegram/E-mail подключаются аналогично, см. notify());
  - сохраняет отчёт report.json и график top_5_ip_events.png.

Запуск:  python main.py
"""

from __future__ import annotations  # аннотации вида float | None на Python 3.8

import json
import os
import time
from collections import Counter
import pandas as pd            # табличный анализ данных
import matplotlib
matplotlib.use("Agg")         # рисовать без окна (для запуска на сервере)
import matplotlib.pyplot as plt
import requests                # HTTP-запросы к API

try:                          # seaborn по желанию, для стиля графика
    import seaborn as sns
    sns.set_theme(style="whitegrid")
    HAS_SEABORN = True
except ImportError:
    HAS_SEABORN = False

LOGS_PATH = os.path.join("logs", "suricata_events.json")
REPORT_PATH = "report.json"
PLOT_PATH = "top_5_ip_events.png"

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OTX_API_URL = "https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general"
# Пример VirusTotal (нужен бесплатный ключ, задаётся переменной окружения):
#   VT_URL = "https://www.virustotal.com/vtapi/v2/ip-address/report"
#   requests.get(VT_URL, params={"ip": ip, "apikey": os.environ["VT_KEY"]})

CVSS_HIGH = 7.0            # порог "опасной" уязвимости
BEACON_MIN_QUERIES = 5     # сколько одинаковых DNS-запросов = beaconing
REQUEST_PAUSE = 7.0        # пауза между запросами к NVD без ключа (лимит 5/30 c)


def is_external(ip: str) -> bool:
    """Внешний ли адрес (для внутренней сети 192.168/16 и 10/8 считаем внутренними)."""
    return not (ip.startswith("192.168.") or ip.startswith("10."))


def load_logs() -> pd.DataFrame:
    """Источник 1: логи Suricata (JSON-массив событий)."""
    with open(LOGS_PATH, encoding="utf-8") as f:
        events = json.load(f)
    print(f"[логи] Загружено событий из {LOGS_PATH}: {len(events)}")
    return pd.DataFrame(events)


def nvd_cvss(cve_id: str) -> "float | None":
    """Источник 2: API NVD — базовый CVSS-балл для CVE. None, если не удалось."""
    try:
        r = requests.get(NVD_API_URL, params={"cveId": cve_id}, timeout=15)
        r.raise_for_status()
        results = r.json().get("vulnerabilities", [])
        if not results:
            return None
        metrics = results[0]["cve"].get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(key):
                return float(metrics[key][0]["cvssData"]["baseScore"])
    except Exception as e:
        print(f"[api] {cve_id}: ошибка запроса ({e})")
    return None


def otx_reputation(ip: str) -> "dict | None":
    """Источник 3: AlienVault OTX — репутация внешнего IP. None при ошибке."""
    for attempt in range(2):  # одна повторная попытка на случай таймаута
        try:
            r = requests.get(OTX_API_URL.format(ip=ip), timeout=20)
            r.raise_for_status()
            data = r.json()
            return {"reputation": data.get("reputation", 0),
                    "pulses": data.get("pulse_info", {}).get("count", 0)}
        except Exception as e:
            print(f"[api] {ip}: ошибка запроса ({e})")
            time.sleep(3)
    return None


def notify(message: str) -> None:
    """Реагирование-уведомление. Реальный Telegram/E-mail не требуется — консоль."""
    print(f"[УВЕДОМЛЕНИЕ] {message}")


def block_ip(ip: str) -> None:
    """Имитация блокировки IP (реального firewall не трогаем)."""
    print(f"[БЛОКИРОВКА] Имитация: IP {ip} добавлен в стоп-лист firewall")


def main() -> None:
    threats = []      # найденные угрозы для отчёта
    responses = []    # предпринятые реакции

    # --- Этап 1. Сбор данных --------------------------------------------
    df = load_logs()

    # --- Этап 2. Анализ: уязвимости из логов -> CVSS через API NVD ------
    cve_events = df[df["cve"].notna()].drop_duplicates(subset=["cve"])
    print(f"\n[анализ] Уникальных CVE в логах: {len(cve_events)}")
    cvss_scores = {}
    for i, cve in enumerate(cve_events["cve"]):
        score = nvd_cvss(cve)
        cvss_scores[cve] = score
        print(f"[api] {cve}: CVSS = {score if score is not None else 'не получен'}")
        if i < len(cve_events) - 1:
            time.sleep(REQUEST_PAUSE)  # уважение к rate limit NVD

    # --- Анализ: подозрительный трафик (DNS-beaconing) ------------------
    dns = df[df["event_type"] == "dns_query"]
    beacon = dns.groupby(["src_ip", "query_name"]).size().reset_index(name="cnt")
    beacon = beacon[beacon["cnt"] >= BEACON_MIN_QUERIES]

    # --- Этап 3. Реагирование -------------------------------------------
    print("\n--- Реагирование ---")
    for _, row in df[df["cve"].notna()].iterrows():
        score = cvss_scores.get(row["cve"])
        if score is not None and score >= CVSS_HIGH:
            msg = (f"Опасная уязвимость {row['cve']} (CVSS {score}) — "
                   f"атака {row['src_ip']} -> {row['dest_ip']}, сигнатура: {row['signature']}")
            print(f"[УГРОЗА] {msg}")
            threats.append({"type": "vulnerability", "cve": row["cve"],
                            "cvss": score, "src_ip": row["src_ip"],
                            "dest_ip": row["dest_ip"], "signature": row["signature"],
                            "timestamp": row["timestamp"]})
            notify(msg)

    for _, row in beacon.iterrows():
        msg = (f"Подозрительный трафик: {row['src_ip']} отправил {row['cnt']} "
               f"одинаковых DNS-запросов к {row['query_name']} (beaconing)")
        print(f"[УГРОЗА] {msg}")
        threats.append({"type": "dns_beaconing", "src_ip": row["src_ip"],
                        "query_name": row["query_name"], "queries": int(row["cnt"])})
        notify(msg)

    # Правило: события, уже помеченные в SIEM как suspicious. Группируем по
    # хосту: много разных "странных" доменов с одной машины = DGA-активность.
    susp = df[df["eventtype"].apply(lambda t: isinstance(t, list) and "suspicious" in t)]
    for src, grp in susp.groupby("src_ip"):
        domains = sorted(set(grp["query_name"]))
        msg = f"Метка SIEM 'suspicious': {src} — {len(grp)} событий, домены: {', '.join(domains)}"
        print(f"[УГРОЗА] {msg}")
        threats.append({"type": "siem_suspicious", "src_ip": src,
                        "events": int(len(grp)), "domains": domains})
        notify(msg)

    # enrich: репутация внешних IP из логов (OTX) + блокировка подозрительных
    ext_ips = sorted({ip for ip in df["src_ip"] if is_external(ip)})
    for ip in ext_ips:
        rep = otx_reputation(ip)
        print(f"[api] OTX {ip}: {rep}")
        # реагируем на внешние IP, засветившиеся в CVE-атаках с высоким CVSS
        dangerous = any(t.get("src_ip") == ip and t.get("cvss", 0) >= CVSS_HIGH
                        for t in threats)
        dangerous = dangerous or (rep is not None and rep["pulses"] > 0)
        if dangerous:
            block_ip(ip)
            responses.append({"action": "block", "ip": ip, "via": "otx_pulses" if rep else "cvss"})

    # --- Этап 4. Отчёт и график -----------------------------------------
    top5 = Counter(df["src_ip"]).most_common(5)

    report = {
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "sources": ["logs/suricata_events.json (Suricata)",
                     "API NVD (CVSS)",
                     "API AlienVault OTX (репутация IP)"],
        "thresholds": {"cvss_high": CVSS_HIGH, "beacon_min_queries": BEACON_MIN_QUERIES},
        "cvss_scores": cvss_scores,
        "threats": threats,
        "responses": responses,
        "top_5_ip_events": [{"ip": ip, "events": n} for ip, n in top5],
        "seaborn_style": HAS_SEABORN,
    }
    with open(REPORT_PATH, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print(f"\n[отчёт] Сохранён: {REPORT_PATH}")

    ips, counts = zip(*top5)
    plt.figure(figsize=(9, 5))
    plt.bar(ips, counts, color="#c0392b")
    plt.title("Топ-5 IP по числу событий в логах")
    plt.xlabel("IP-адрес")
    plt.ylabel("Событий")
    plt.tight_layout()
    plt.savefig(PLOT_PATH, dpi=150)
    print(f"[график] Сохранён: {PLOT_PATH}")


if __name__ == "__main__":
    main()
