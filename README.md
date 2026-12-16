# Анализ сетевого дампа

Скрипт извлекает ключевые артефакты из дампа сети: DNS-запросы, IP-адреса,
DHCP-события и HTTP-загрузки подозрительных файлов (`.exe`, `.dll` и др.).
Результат сохраняется в `report.json` и наглядный график `dns_timeline.png`.

## Возможности

- **DNS-артефакты** — все запросы с привязкой ко времени и IP источника.
- **Эвристики подозрительности доменов**:
  - IP-адрес в качестве имени (обход DNS);
  - аномально длинные метки (DGA / DNS-туннелирование);
  - высокая доля цифр в имени;
  - рискованные TLD-зоны (`.tk`, `.ml`, `.top`, `.xyz`, `.zip` и др.).
- **HTTP-загрузки** — фильтр запросов на файлы с потенциально опасными
  расширениями (`.exe`, `.dll`, `.scr`, `.bat`, `.ps1`, `.vbs`, `.js`).
- **DHCP-события** — MAC-адреса и запрошенные IP.
- **Топ-10 IP-адресов** по количеству пакетов.
- **Визуализация** — график количества DNS-запросов по минутам.

## Структура проекта

```
project/
├── analyzer.py
├── training.pcap
├── requirements.txt
├── README.md
├── report.json          # генерируется
└── dns_timeline.png     # генерируется
```

## Требования

| Компонент | Версия / примечание |
|-----------|---------------------|
| Python    | ≥ 3.14 |
| pyshark   | ≥ 0.6 |
| matplotlib | ≥ 3.8 |
| tshark    | входит в состав Wireshark |

> **Важно:** pyshark — обёртка над `tshark`. Без установленного
> Wireshark (или отдельного tshark) скрипт упадёт с
> `TSharkNotFoundException`.

## Установка

### 1. Установить Wireshark (tshark)

- **Windows:** скачать установщик с https://www.wireshark.org/download.html
  и при установке отметить компонент **TShark**.
- **Debian/Ubuntu:** `sudo apt install tshark`
- **macOS:** `brew install wireshark`

Проверка: `tshark --version` должен вывести номер версии.

### 2. Установить Python-зависимости

```bash
pip install pyshark matplotlib
```

Или через `requirements.txt`:

```bash
pip install -r requirements.txt
```

## Запуск

```bash
python analyzer.py
```

Скрипт ожидает файл `training.pcap` в текущем каталоге. После завершения
появятся:

- `report.json` — полный отчёт;
- `dns_timeline.png` — график DNS-активности.

## Структура отчёта `report.json`

```json
{
  "total_dns_queries": 42,
  "unique_domains": 15,
  "suspicious_domains": [
    {
      "domain": "a1b2c3d4e5f6g7h8.tk",
      "query_count": 3,
      "reasons": ["аномально длинное доменное имя/метка", "потенциально рискованная TLD-зона"]
    }
  ],
  "http_requests_total": 120,
  "suspicious_http_downloads": [
    {
      "time": 1700000000.0,
      "src_ip": "192.168.1.10",
      "dst_ip": "203.0.113.5",
      "host": "evil.example",
      "uri": "/payload.exe",
      "method": "GET",
      "ext": ".exe",
      "suspicious": true
    }
  ],
  "top_ip_addresses": [["192.168.1.1", 250], ["192.168.1.10", 180]],
  "dhcp_events": [
    {
      "time": 1700000001.0,
      "mac": "aa:bb:cc:dd:ee:ff",
      "type": "1",
      "requested_ip": "192.168.1.10"
    }
  ]
}
```

### Описание полей

| Ключ | Что содержит |
|------|--------------|
| `total_dns_queries` | Общее число DNS-запросов в дампе |
| `unique_domains` | Число уникальных доменных имён |
| `suspicious_domains` | Список доменов, сработавших хотя бы по одной эвристике |
| `http_requests_total` | Общее число HTTP-запросов |
| `suspicious_http_downloads` | HTTP-запросы на файлы с опасным расширением |
| `top_ip_addresses` | Топ-10 IP-адресов по числу пакетов |
| `dhcp_events` | DHCP-события (Discover/Request) |

## Как читать результаты

- **График `dns_timeline.png`** — резкие пики часто указывают на
  автоматизированную активность (DGA, DNS-туннели, beacon).
- **`suspicious_domains`** — сопоставьте с `suspicious_http_downloads`:
  если HTTP-загрузка идёт на тот же `host`, что и подозрительный DNS-запрос,
  это почти готовый инцидент.
- **`top_ip_addresses`** — поможет быстро выделить внешние адреса
  (не из RFC1918: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`).


## Возможные проблемы

| Ошибка | Причина | Решение |
|--------|---------|---------|
| `TSharkNotFoundException` | Не установлен tshark | Установить Wireshark/TShark, проверить `tshark --version` |
| `RuntimeError: There is no current event loop` | Python ≥ 3.14 | Создать event loop вручную (см. выше) |
| `FileNotFoundError: dhcp.pcapng` | Файл не в текущем каталоге | Положить рядом или изменить `PCAP_FILE` |
| Пустой `report.json` | Дамп без DNS/HTTP | Проверить, что дамп не пуст и формат pcapng поддерживается |
