import json
import re
from collections import Counter
from datetime import datetime
from urllib.parse import urlparse
from typing import Any

import matplotlib.pyplot as plt
import asyncio
asyncio.set_event_loop(asyncio.new_event_loop())
import pyshark


PCAP_FILE = "training.pcap"
REPORT_FILE = "report.json"
GRAPH_FILE = "dns_timeline.png"
SUSPICIOUS_EXTS = (".exe", ".dll", ".scr", ".bat", ".ps1", ".vbs", ".js")


def find_suspicious_domains(domain_counts: Counter[str]) -> list[dict[str, Any]]:
    """Применяет простые эвристики для выявления потенциально подозрительных доменов."""
    suspicious: list[dict[str, Any]] = []
    unusual_tlds = (".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".xyz", ".zip")

    for domain, count in domain_counts.items():
        reasons: list[str] = []
        labels = domain.split(".")
        longest_label = max((len(lbl) for lbl in labels), default=0)

        # Длинные метки часто встречаются при DNS-туннелировании или DGA
        if longest_label >= 20 or len(domain) >= 40:
            reasons.append("аномально длинное доменное имя/метка")

        # Высокая доля цифр в домене
        digits = sum(ch.isdigit() for ch in domain)
        if len(domain) > 0 and digits / len(domain) > 0.30:
            reasons.append("высокая доля цифр")

        # Редкие или часто используемые в спаме/фишинге зоны
        if any(domain.endswith(tld) for tld in unusual_tlds):
            reasons.append("потенциально рискованная TLD-зона")

        if reasons:
            suspicious.append(
                {
                    "domain": domain,
                    "query_count": count,
                    "reasons": reasons,
                }
            )

    return suspicious


def extract_http_downloads(pcap_path: str) -> list[dict]:
    """Извлекает HTTP-запросы на скачивание файлов и подозрительные расширения.

    Возвращает список словарей:
        time      — метка времени пакета;
        src_ip    — IP клиента;
        dst_ip    — IP сервера;
        host      — заголовок Host (если есть);
        uri       — запрошенный URI;
        method    — HTTP-метод;
        ext       — расширение файла (в нижнем регистре);
        suspicious — True, если расширение в SUSPICIOUS_EXTS.
    """
    downloads: list[dict] = []
    cap = pyshark.FileCapture(pcap_path, display_filter="http.request")

    try:
        for pkt in cap:
            if not hasattr(pkt, "http"):
                continue
            http = pkt.http
            uri = getattr(http, "request_uri", "")
            host = getattr(http, "host", "")
            method = getattr(http, "request_method", "")

            # Расширение берём из пути URI (без query-строки)
            path = urlparse(uri).path.lower()
            ext = "." + path.rsplit(".", 1)[-1] if "." in path.rsplit("/", 1)[-1] else ""

            downloads.append({
                "time": float(pkt.sniff_timestamp),
                "src_ip": pkt.ip.src if hasattr(pkt, "ip") else "unknown",
                "dst_ip": pkt.ip.dst if hasattr(pkt, "ip") else "unknown",
                "host": host,
                "uri": uri,
                "method": method,
                "ext": ext,
                "suspicious": ext in SUSPICIOUS_EXTS,
            })
    finally:
        cap.close()

    return downloads


def extract_artifacts(pcap_path: str) -> dict:
    """Извлекает DNS-запросы, IP-адреса и DHCP-события из pcap-файла.

    Возвращает словарь с ключами:
        dns_queries  — список словарей {time, src_ip, query};
        ip_addresses — счётчик IP-адресов (Counter);
        dhcp_events  — список DHCP-событий (MAC, запрошенный IP).
    """
    dns_queries: list[dict] = []
    ip_addresses: Counter = Counter()
    dhcp_events: list[dict] = []

    cap = pyshark.FileCapture(pcap_path, keep_packets=False)

    for pkt in cap:
        # --- DNS-запросы ---
        if "DNS" in pkt and hasattr(pkt.dns, "qry_name"):
            dns_queries.append({
                "time": float(pkt.sniff_timestamp),
                "src_ip": pkt.ip.src if hasattr(pkt, "ip") else "unknown",
                "query": pkt.dns.qry_name,
            })

        # --- Учёт IP-адресов (источник и назначение) ---
        if hasattr(pkt, "ip"):
            ip_addresses[pkt.ip.src] += 1
            ip_addresses[pkt.ip.dst] += 1

        # --- DHCP-события (Discover/Request) ---
        if "DHCP" in pkt and hasattr(pkt.dhcp, "option_dhcp"):
            dhcp_events.append({
                "time": float(pkt.sniff_timestamp),
                "mac": pkt.eth.src if hasattr(pkt, "eth") else "unknown",
                "type": pkt.dhcp.option_dhcp,
                "requested_ip": getattr(pkt.dhcp, "ip_yiaddr", "0.0.0.0"),
            })

    cap.close()
    return {
        "dns_queries": dns_queries,
        "ip_addresses": ip_addresses,
        "dhcp_events": dhcp_events,
    }


def plot_dns_timeline(dns_queries: list[dict], out_path: str) -> None:
    """Строит и сохраняет график количества DNS-запросов по времени (по минутам)."""
    if not dns_queries:
        print("DNS-запросов не найдено — график пропущен.")
        return

    # Приводим метки времени к минутам для агрегации
    minutes = [
        datetime.fromtimestamp(q["time"]).strftime("%H:%M")
        for q in dns_queries
    ]
    counter = Counter(minutes)
    ordered = sorted(counter.items())

    labels = [m for m, _ in ordered]
    values = [c for _, c in ordered]

    plt.figure(figsize=(10, 4))
    plt.bar(labels, values, color="steelblue")
    plt.title("Количество DNS-запросов по времени")
    plt.xlabel("Минута")
    plt.ylabel("Число запросов")
    plt.xticks(rotation=45, ha="right")
    plt.tight_layout()
    plt.savefig(out_path)
    plt.close()


def main() -> None:
    """Точка входа: извлечение артефактов, поиск подозрительных доменов, отчёт."""
    artifacts = extract_artifacts(PCAP_FILE)
    http_downloads = extract_http_downloads(PCAP_FILE)

    # --- DNS ---
    domain_counts: Counter[str] = Counter(
        q["query"] for q in artifacts["dns_queries"] if q["query"]
    )
    suspicious_domains = find_suspicious_domains(domain_counts)
    suspicious_domains.sort(key=lambda d: (-d["query_count"], d["domain"]))

    # --- HTTP ---
    suspicious_http = [h for h in http_downloads if h["suspicious"]]
    suspicious_http.sort(key=lambda h: h["time"])

    # --- Отчёт ---
    report = {
        "total_dns_queries": len(artifacts["dns_queries"]),
        "unique_domains": len(domain_counts),
        "suspicious_domains": suspicious_domains,
        "http_requests_total": len(http_downloads),
        "suspicious_http_downloads": suspicious_http,
        "top_ip_addresses": artifacts["ip_addresses"].most_common(10),
        "dhcp_events": artifacts["dhcp_events"],
    }
    with open(REPORT_FILE, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    # --- Консоль ---
    print(f"DNS-запросов: {report['total_dns_queries']}, "
          f"уникальных доменов: {report['unique_domains']}")
    print(f"Подозрительных доменов: {len(suspicious_domains)}")
    print(f"HTTP-запросов: {report['http_requests_total']}, "
          f"подозрительных загрузок: {len(suspicious_http)}")
    for item in suspicious_http:
        print(f"  [{item['time']:.0f}] {item['src_ip']} → {item['host']}"
              f"{item['uri']} ({item['ext']})")

    plot_dns_timeline(artifacts["dns_queries"], GRAPH_FILE)


if __name__ == "__main__":
    main()