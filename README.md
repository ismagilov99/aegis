# ⚡ AEGIS

<p align="center">
  <strong>Network Security Auditor & System Monitor</strong>
</p>

<p align="center">
  Модульная Python-платформа для предварительного аудита сетевой инфраструктуры
  и системного мониторинга. Без root. Local-first.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/AEGIS-2.0-00e5a0?style=for-the-badge"/>
  <img src="https://img.shields.io/badge/Python-3.11%2B-3776ab?style=for-the-badge&logo=python&logoColor=white"/>
  <img src="https://img.shields.io/badge/Tests-62%20passed-brightgreen?style=for-the-badge"/>
  <img src="https://img.shields.io/badge/SARIF-2.1.0-orange?style=for-the-badge"/>
  <img src="https://github.com/ismagilov99/aegis/actions/workflows/ci.yml/badge.svg"/>
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge"/>
</p>

<p align="center">
  <b>Network Auditor</b> · <b>System Monitor</b> · <b>Modular Architecture</b>
</p>

---

## 📑 Содержание

- [Обзор](#-обзор)
- [Что это и для кого](#-что-это-и-для-кого)
- [Архитектура](#-архитектура)
- [Network Auditor](#-network-auditor)
- [System Monitor](#-system-monitor)
- [Технологический стек](#-технологический-стек)
- [Установка](#-установка)
- [Примеры использования](#-примеры-использования)
- [Тестирование](#-тестирование)
- [Ограничения](#-ограничения)
- [Приватность](#-приватность)
- [Документация](#-документация)
- [История проекта](#-история-проекта)
- [Лицензия](#-лицензия)

---

## 🎯 Обзор

**AEGIS** — модульная платформа из двух инструментов с общей инфраструктурой:

| | Network Auditor | System Monitor |
|---|---|---|
| Назначение | Предварительный аудит сети | Мониторинг устройства |
| Команда | `aegis scan` | `aegis monitor` |
| Функции | Discovery, TCP/UDP сканирование, анализ баннеров, CVE-детекция | CPU, RAM, Disk, сеть, датчики |
| Отчётность | JSON, HTML, SARIF 2.1.0 | SQLite, CSV, JSON |
| Интерфейс | CLI, TUI, Web | CLI, TUI, Web |

### Ключевые показатели

- **7 функциональных пакетов** + CLI-модуль
- **62 автоматических теста**
- **25 сигнатур версий** + **36 port-risk правил** в JSON-базе
- **SARIF 2.1.0** — экспорт для GitHub Code Scanning
- **0 телеметрии** — данные не отправляются разработчику

---

## 👥 Что это и для кого

**Что это:** инструмент для предварительного аудита (preliminary audit) — быстро показывает, какие устройства и сервисы видны в сети, какие версии ПО работают, какие порты открыты. Не заменяет Nessus/OpenVAS, но даёт структурированную картину без root и без установки тяжёлых сканеров.

**Для кого:**

- **Владелец домашней сети** — проверить, что торчит наружу, без root на телефоне.
- **DevOps** — SARIF-экспорт встраивается в CI/CD для базовой проверки инфраструктуры.
- **Разработчик на Termux** — мониторинг телефона: ресурсы, процессы, сеть, алерты.
- **Студент** — пример модульной архитектуры на Python с тестами и CI.

---

## 🏗 Архитектура

```text
                       AEGIS PLATFORM
                             |
                 +-----------+-----------+
                 |                       |
           NETWORK AUDITOR          SYSTEM MONITOR
                 |                       |
          +------+------+          +-----+------+
          |      |      |          |     |      |
       Discovery Ports Analysis  Metrics History Alerts
          |      |      |          |     |      |
          +------+------+          +-----+------+
                 |                       |
                 +-----------+-----------+
                             |
                        SHARED CORE
                             |
             +---------------+---------------+
             |               |               |
          Config           Models         Storage
             |               |               |
             +---------------+---------------+
                             |
                   REPORTERS / UI / WEB
```

### Структура проекта

```text
aegis/
├── will/
│   ├── core/          # config, logging, exceptions
│   ├── models/        # host, port, banner, vulnerability, scan_result
│   ├── data/          # cve_db.json + loader
│   ├── scanner/       # discovery, ports, banners, vulns, engine
│   ├── monitor/       # system, processes, netio, history, alerts, sensors
│   ├── reporters/     # json_report, html_report, sarif, webdash
│   ├── ui/            # tui, monitor_tui, graphs
│   └── cli.py
├── will/tests/        # 62 теста
├── pyproject.toml
├── bootstrap.py
└── README.md
```

---

## 🕸 Network Auditor

### Возможности

**Discovery:**
- ICMP sweep с TCP-fallback
- Reverse DNS
- MAC-адреса из ARP-таблицы
- OUI-идентификация (TP-Link, Xiaomi, Huawei, Apple, Samsung, Intel)
- Определение ОС по TTL

**Port Scanning:**
- TCP connect scan: default (25 портов), deep (1–1024), full (1–65535)
- UDP probes: DNS, NTP
- Многопоточное выполнение
- Авто-понижение full→deep при сканировании подсети

**Service Detection:**
- Баннеры: HTTP/HTTPS, SSH, FTP, SMTP, POP3/IMAP, Telnet, Redis, MySQL
- Извлечение версий ПО

**Vulnerability Assessment:**
- Сопоставление версий с CVE-сигнатурами (regex-based)
- Проверка Redis no-auth, FTP anonymous
- Анализ HTTP Security Headers
- Проверка TLS-сертификатов (self-signed, untrusted)
- Risk Score 0–100

**Reporting:**
- JSON (machine-readable)
- HTML (тёмная тема)
- SARIF 2.1.0 (GitHub Code Scanning)

---

## 🖥 System Monitor

### Возможности

**Метрики:**
- CPU, RAM, Disk, SWAP
- Температура, батарея, аптайм
- Сеть: RX/TX, скорость, интерфейсы через `/proc/net/dev`

**История:**
- SQLite с авто-очисткой (7 дней)
- Графики, sparkline на 120 сэмплов
- Экспорт CSV/JSON

**Алерты:**
- CPU/RAM/Disk ≥90%, батарея ≤15%, температура ≥45°C
- Cooldown против повторных уведомлений
- Termux-уведомления, опционально Telegram

**ECO Mode:**
- Авто-замедление при низкой батарее

**Сетевые утилиты:**
- Speedtest, Geo IP, Traceroute, Ports, Sensors

---

## 🧰 Технологический стек

| Технология | Назначение |
|---|---|
| Python 3.11+ | Основной язык |
| Rich | TUI |
| Click | CLI |
| SQLite | История |
| TOML | Конфигурация |
| SARIF 2.1.0 | Отчётность |
| pytest | Тесты |
| GitHub Actions | CI |

---

## 🚀 Установка

### Требования

- Python 3.11+
- Git

### Быстрая установка

```bash
git clone https://github.com/ismagilov99/aegis.git
cd aegis
python bootstrap.py
```

### Установка через pip

```bash
pip install -e .
```

### Установка в Termux

```bash
pkg update && pkg install python git -y
git clone https://github.com/ismagilov99/aegis.git
cd aegis
pip install -r requirements.txt
python -m will config init
```

---

## ⚡ Примеры использования

### Network Auditor

```bash
# Аудит подсети
aegis scan -t 192.168.1.0/24 --udp --sarif

# Deep-сканирование
aegis scan -t 192.168.1.1 -s deep --workers 64

# Только находки Medium+
aegis scan -t 192.168.1.0/24 --min-severity Medium --only-findings

# Веб-дашборд
aegis web
```

### System Monitor

```bash
aegis monitor                 # Live TUI
aegis monitor --rotate        # Авто-смена страниц
aegis graphs --minutes 5      # Графики
aegis speedtest               # Скорость
aegis geo 8.8.8.8             # Геолокация IP
aegis history export --format csv --minutes 5
```

---

## 🧪 Тестирование

**62 автоматических теста:**

- Network Scanner: discovery, TCP/UDP, баннеры, CVE-сопоставление
- Cross-platform: ping-аргументы для Linux/macOS/Windows
- Reporting: JSON, HTML, SARIF 2.1.0, HTML-экранирование
- System Monitor: SQLite-история, алерты, cooldown
- Integration: локальные сокеты, CLI smoke-тесты

```bash
pip install -r requirements-dev.txt
python -m pytest will/tests -q
python -m coverage run --source=will -m pytest will/tests -q
python -m coverage report
```

**CI:** GitHub Actions запускает тесты на каждый push (Ubuntu, Python 3.12).

---

## ⚠️ Ограничения

**Network Auditor:**

- **Не является полноценным vulnerability scanner.** CVE-детекция основана на regex-сопоставлении версий с локальной базой сигнатур. Нет интеграции с NVD/CPE/CVSS.
- **UDP-сканирование ограничено.** Отсутствие ответа на UDP-пробу не позволяет надёжно отличить `filtered` от `open`.
- **Cross-platform заявлен, но в основном Linux/Android.** Большая часть метрик читается из `/proc`, `/sys`, Android API. Windows/macOS поддержка частичная.
- **Risk Score не учитывает confidence.** Все находки имеют одинаковый вес в расчёте.

**System Monitor:**

- **Автоматические внешние запросы.** Монитор в фоне запрашивает внешний IP (`ifconfig.me`) и погоду (`wttr.in`) с кэшем 2–5 мин. Это не телеметрия, но это внешние вызовы без явной команды пользователя.
- **Геолокация, speedtest, Telegram** — только по явной команде.

**Общее:**

- **Нет SAST, coverage gate, матрицы платформ в CI.** CI запускает только Ubuntu 3.12.
- **Нет mypy, Ruff, bandit.** Статический анализ не автоматизирован.

---

## 🔒 Приватность

- История и конфигурация хранятся локально.
- **Нет встроенной телеметрии** — данные не отправляются разработчику.
- **Монитор автоматически запрашивает внешний IP и погоду** (публичные API, без ключей).
- Геолокация конкретного IP, speedtest, Telegram-доставка — только по явной команде.
- Веб-интерфейс слушает `127.0.0.1:8080` по умолчанию.
- HTML-отчёты экранируют динамические данные.

**Назначение:** инструмент для оборонительного аудита собственных сетей и устройств или сетей/устройств, на тестирование которых получено разрешение.

---

## 📚 Документация

| Документ | Описание |
|---|---|
| [CHANGELOG.md](CHANGELOG.md) | История изменений |
| [SECURITY.md](SECURITY.md) | Политика безопасности |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Руководство по участию |
| [README_EN.md](README_EN.md) | Английская версия |

---

## 🧬 История проекта

AEGIS — архитектурный преемник [`termux-utils`](https://github.com/ismagilov99/termux-utils).

Первоначальная реализация включала два монолитных скрипта:
- `net_audit.py` — сетевой аудит
- `sysmon.py` — системный мониторинг

В AEGIS оба направления переработаны: модульная архитектура, типизация, 62 теста, CI, SARIF-отчётность, веб-дашборд.

Исходный репозиторий архивирован как историческая версия.

---

## 📄 Лицензия

MIT License. Copyright © ismagilov99.

Подробнее: [LICENSE](LICENSE)
