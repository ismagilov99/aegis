# ⚡ SWILL — Network Security Auditor & System Monitor

Модульный инструмент для аудита сетей и мониторинга системы. Работает в Termux (Android, без root) и на ПК (Linux/macOS/Windows).

> ⚠️ Только для авторизованного аудита собственных сетей. Не используйте против чужих систем.

## Возможности

- Обнаружение хостов (ping sweep, многопоточно)
- TCP и UDP сканирование портов (default / deep / full)
- Banner grabbing (HTTP/HTTPS, SSH, FTP, Redis, MySQL, SMTP)
- Детект уязвимостей по внешней базе CVE (`will/data/cve_db.json`)
- Безопасные active-probes: Redis no-auth, FTP anonymous, HTTP headers, TLS
- OS detection по TTL, reverse DNS, MAC из ARP
- Risk scoring
- Отчёты: JSON, HTML (dark theme), SARIF 2.1.0
- Красивый TUI на rich, прогресс-бары, фильтры
- TOML-конфиг, интерактивный выбор режима

## Режимы

| Режим | Описание |
|---|---|
| **Core** | Базовое сканирование, без root |
| **Tactical** | Расширенный Wi-Fi (адаптер) |
| **Strategic** | Полный контроль (ПК) |

## Установка

```bash
pkg install python git -y
pip install -r requirements.txt
```

## Использование

```bash
python -m will
python -m will modes
python -m will scan -t 192.168.1.0/24
python -m will scan -t 192.168.1.1 --udp --sarif --min-severity Medium
python -m will config init
python -m will config show
```

Отчёты сохраняются в `~/storage/shared/SWILL_Reports/` (или `~/swill_reports/`).

## Тесты

```bash
pip install -r requirements-dev.txt
python -m pytest will/tests -q
```

## Архитектура

```
will/
├── core/       конфиг, логирование, исключения, интерактив
├── models/     типизированные модели данных
├── data/       внешняя база CVE (JSON) + загрузчик
├── scanner/    discovery, ports (TCP/UDP), banners, vulns, engine
├── reporters/  JSON, HTML, SARIF
├── ui/         rich TUI
└── cli.py      точка входа
```

## Лицензия

MIT © ismagilov99

## Монитор (v3) — страницы и инструменты

- Страницы: `1` главная, `2` сеть+графики, `3` датчики+алерты; `T` тема, `P` диспетчер, `K PID` kill.
- История метрик в SQLite, экспорт CSV/JSON, большие графики.
- Алерты по порогам (CPU/ОЗУ/диск/батарея/перегрев) через termux-notification.
- Датчики: освещённость, GPS, здоровье батареи, VPN (при наличии разрешений).
- Live-веб: `python -m will web` → http://127.0.0.1:8080/live.html

```bash
python -m will speedtest
python -m will geo 8.8.8.8
python -m will trace example.com
python -m will ports 192.168.1.1 22,80,443
python -m will history export --format csv --minutes 60
python -m will sensors
```

## Установка в одну команду

```bash
python bootstrap.py
```
