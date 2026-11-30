# 🛡️ localauditor — IoT Local Network Security Auditor

Модульный инструмент оборонительного аудита сетевой безопасности устройств умного дома (IoT) в локальной сети для учебных проектов по кибербезопасности и практик Hardening / Defensive Security.

Совместим с **Windows 11** и **Debian-based Linux дистрибутивами (Kali Linux, Ubuntu, Debian)**. Устанавливается глобально через **pipx**, поэтому команда `localauditor` доступна из любого каталога.

---

## 1. Цель и строгие рамки безопасности (Strict Constraints)

Программа разработана в строгом соответствии с концепцией оборонительной безопасности (Defensive Security):

* **Ограничение области (RFC 1918 + Loopback):** Разрешено сканирование **только** адресов локальной сети:
  * `10.0.0.0/8`
  * `172.16.0.0/12`
  * `192.168.0.0/16`
  * `127.0.0.0/8` (Loopback)
  * При попытке указать публичный IP-адрес или доменное имя (FQDN) запрос немедленно отклоняется с понятным сообщением.
* **Исключительно неинтрузивный анализ:** в программе **отсутствуют** эксплойты, подбор паролей (брутфорс), DoS-проверки и фаззинг. Анализ строится на пассивном обнаружении, сборе баннеров сервисов, проверке TLS/HTTP-заголовков и сопоставлении с базой знаний уязвимостей.

---

## 2. Архитектура проекта

```text
iot_auditor/
├── iot_auditor/              # Python-пакет (устанавливается через pip/pipx)
│   ├── __init__.py
│   ├── __main__.py           # python -m iot_auditor
│   ├── analyzer.py           # анализ портов, TLS, HTTP, NVD CVE
│   ├── cli.py                # команда localauditor + флаг --web
│   ├── discovery.py          # ARP + mDNS + OUI, парсеры Windows/Linux
│   ├── models.py             # модели Pydantic v2
│   ├── remediation.py        # рекомендации по защите
│   ├── reporter.py           # вывод в терминал, JSON и HTML
│   ├── resources.py          # поиск bundled data/templates
│   ├── scanner.py            # Nmap + AsyncIO fallback
│   ├── validator.py          # проверка RFC 1918 / Loopback
│   ├── web_app.py            # Streamlit-дашборд
│   ├── data/
│   │   ├── ports.json        # профили портов и метаданные сервисов
│   │   ├── brands.json       # офлайн-таблица OUI производителей
│   │   ├── mdns_services.json # типы mDNS/DNS-SD сервисов
│   │   ├── knowledge_base.json # риски портов и сигнатуры сервисов
│   │   └── remediation.json  # пошаговые рекомендации
│   └── templates/
│       └── report_template.html
├── tests/                    # pytest
├── LICENSE                   # MIT
├── pyproject.toml
├── MANIFEST.in
├── requirements.txt
└── README.md
```

`data/` и `templates/` находятся **внутри пакета** и объявлены как package data. Благодаря этому они доступны после `pipx install`, а не только при запуске из исходников.

### 2.1. Редактируемые каталоги данных

Все данные программы вынесены в `iot_auditor/data/` в JSON. Файлы загружаются через `importlib.resources`, поэтому правки работают и в исходниках, и после установки wheel. После изменения данных переустановите пакет: `pipx reinstall localauditor`.

| Файл | Содержимое |
|---|---|
| `ports.json` | Профили портов (`smart_home`, `critical`, `cameras`, `hubs`, `media`, `home_server`, `network`), метаданные сервисов, признаки `tls` и тип активного зонда (`http`, `rtsp`). |
| `brands.json` | 102 бренда и 2273 префикса OUI для офлайн-распознавания производителей. Один префикс принадлежит только одному бренду. |
| `mdns_services.json` | 70 типов mDNS/DNS-SD сервисов с понятными подписями (HomeKit, Matter, Google Cast, ESPHome, ONVIF и др.). |
| `knowledge_base.json` | 61 рискованный порт и 65 сигнатур встроенных веб-серверов/прошивок. Каждая запись ссылается на `remediation_id`. |
| `remediation.json` | 41 пошаговая рекомендация по защите. ID из базы знаний обязаны существовать в этом файле. |

Стандартный профиль `smart_home` содержит **72 порта**: от классических Telnet/FTP/SMB и RTSP-камер до MQTT, Home Assistant, Docker API, Redis, NAS и фирменных портов Hikvision/Dahua/XMEye. Профили `cameras`, `hubs`, `media`, `home_server` и `network` позволяют сканировать только нужный сегмент.

> Некоторые записи (`UPnP/1900`, `CoAP/5683`, `TFTP/69`, `SNMP/161`) стандартно работают по UDP. Сканер выполняет только TCP-подключения, поэтому такие порты отмечены в `ports.json` полем `note` и проверяются по TCP для совместимости.

---

## 3. Установка

### 3.1. Установка прямо из GitHub

Самый быстрый способ — установить пакет напрямую из публичного репозитория, без клонирования:

```powershell
pipx install git+https://github.com/Mirmeks-dev/IOT-Auditor.git
localauditor --version
```

Если нужен исходный код для разработки:

```powershell
git clone https://github.com/Mirmeks-dev/IOT-Auditor.git
cd IOT-Auditor
pipx install .
```

Обновление установленной версии:

```powershell
pipx reinstall localauditor
```

### 3.2. Windows 11 (pipx)

1. Установите **Python 3.11+** (проверка: `py --version`).
2. Установите `pipx` и добавьте его в PATH:
```powershell
py -m pip install --user pipx
py -m pipx ensurepath
```
3. **Откройте новый терминал** (чтобы применился обновлённый PATH) и установите программу из корня проекта:
```powershell
cd "C:\путь\к\iot_auditor"
pipx install .
localauditor --version
```

Если команда `pipx` всё ещё не найдена, используйте `py -m pipx ...` или проверьте, что каталог скриптов Python добавлен в PATH (обычно `%APPDATA%\Python\Python3xx\Scripts`).

**Опционально, для расширенных возможностей:**

* **Npcap** — для ARP-сканирования через Scapy: [npcap.com](https://npcap.com/#download) (при установке включите *"Install Npcap in WinPcap API-compatible Mode"*). Без Npcap программа использует системную таблицу `arp -a` и mDNS.
* **Nmap** — для расширенного определения сервисов: [nmap.org](https://nmap.org/download.html), добавьте каталог Nmap в `PATH`. Без Nmap используется встроенный AsyncIO-сканер.

### 3.3. Kali Linux / Ubuntu / Debian (pipx)

```bash
sudo apt update
sudo apt install -y pipx python3-venv nmap libpcap-dev
pipx ensurepath
```

Откройте новый терминал и установите программу из корня проекта:
```bash
cd /путь/к/iot_auditor
pipx install .
localauditor --version
```

Если `pipx` не найден, используйте `python3 -m pipx ...`. Пакеты `nmap` и `libpcap-dev` опциональны, но рекомендуются для полной функциональности; без них работают AsyncIO-сканер и системная таблица ARP.

### 3.4. Обновление и удаление

```bash
pipx reinstall localauditor   # переустановить после изменения исходников
pipx uninstall localauditor   # удалить программу
```

`pipx` создаёт изолированное окружение и не конфликтует с системным Python. Папку проекта после установки можно перемещать — глобальная команда продолжит работать.

### 3.5. Установка для разработки (по желанию)

```bash
python -m venv .venv
# Windows: .\.venv\Scripts\Activate.ps1
# Linux:   source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
pytest -v tests/
```

---

## 4. Использование CLI (`localauditor`)

После установки команда доступна из любого каталога.

```bash
localauditor --help
localauditor --version
```

### 1. Поиск устройств в локальной сети (`discover`)

Обнаруживает активные устройства, определяет MAC-адреса, производителей (более 100 брендов: Philips Hue, Espressif, Xiaomi, Aqara, Tuya, TP-Link, Shelly, Hikvision, Dahua, Sonos, Raspberry Pi и др.) и mDNS-сервисы (70 типов: HomeKit, Matter, Google Cast, ESPHome, ONVIF, Home Assistant и др.):

```bash
localauditor discover --network 192.168.1.0/24
```

* `--network`, `-n` — подсеть в формате CIDR (по умолчанию `192.168.1.0/24`);
* `--timeout`, `-t` — таймаут обнаружения в секундах (по умолчанию `3.0`).

### 2. Аудит безопасности устройства (`audit`)

Проводит неинтрузивный аудит портов умного дома, собирает баннеры, инспектирует TLS и HTTP-заголовки, рассчитывает Risk Score и выдаёт рекомендации:

```bash
localauditor audit 192.168.1.50
```

Экспорт в HTML и JSON:
```bash
localauditor audit 192.168.1.50 --html report.html --json report.json
```

Опциональный онлайн-поиск публичных CVE через NIST NVD:
```bash
localauditor audit 192.168.1.50 --cve
localauditor audit 192.168.1.50 --cve --nvd-key "ВАШ_NVD_API_KEY"
```

Выбор профиля портов из `data/ports.json` (по умолчанию `smart_home`, 72 порта):
```bash
localauditor audit 192.168.1.50 --profile cameras
localauditor audit 192.168.1.50 --profile home_server
localauditor audit 192.168.1.50 --ports 80,443,554,1883,8123
```

Принудительный запуск встроенного AsyncIO-сканера (без Nmap):
```bash
localauditor audit 192.168.1.50 --force-async
```

Запуск через Python в окружении, куда установлен пакет (например, в dev-venv):
```bash
python -m iot_auditor --help
```

---

## 5. Графический веб-интерфейс (Streamlit)

Запуск дашборда одной командой:

```bash
localauditor --web
```

По умолчанию интерфейс доступен только локально: `http://127.0.0.1:8501`.

### Параметры

```bash
localauditor --web --web-port 8502
localauditor --web --web-host 127.0.0.1 --web-port 8501
localauditor --web --web-headless          # не открывать браузер (сервер/Kali без графики)
```

* `--web` — запустить Streamlit-дашборд;
* `--web-host` — адрес прослушивания (по умолчанию `127.0.0.1`);
* `--web-port` — порт (по умолчанию `8501`);
* `--web-headless` — не открывать браузер автоматически.

В дашборде можно:
* в один клик запускать аудит любого адреса в RFC 1918;
* выбирать профиль портов (список и количество портов формируются из `ports.json`);
* просматривать карточки обнаруженных рисков и бейджи уязвимостей;
* изучать пошаговый чеклист устранения угроз;
* скачивать автономный HTML-отчёт.

> ⚠️ **Безопасность:** у дашборда нет аутентификации. Не используйте `--web-host 0.0.0.0` в недоверенной сети. Для Kali без графической оболочки используйте `--web-headless` и подключайтесь к `127.0.0.1:8501` через SSH-туннель.

---

## 6. Кроссплатформенность: Windows 11 и Linux

| Компонент | Windows 11 | Kali / Ubuntu / Debian |
|---|---|---|
| ARP-обнаружение | Scapy (Npcap) → `arp -a` | Scapy → `/proc/net/arp` → `ip neigh` |
| mDNS | `zeroconf` | `zeroconf` |
| Сканирование портов | Nmap (если установлен) → AsyncIO | Nmap (если установлен) → AsyncIO |
| Веб-интерфейс | `localauditor --web` | `localauditor --web` / `--web-headless` |
| Пути и временные файлы | `pathlib`, `tempfile` | `pathlib`, `tempfile` |

Парсер `arp -a` корректно работает с английской и русской локалью Windows: тип записи (`dynamic` / `динамический`) не используется для фильтрации. На Linux `/proc/net/arp` и `ip neigh` читаются без внешних зависимостей.

Если Scapy не может открыть raw-сокет (нет Npcap на Windows или прав на Linux), программа автоматически переходит на системную ARP-таблицу и mDNS, поэтому базовое обнаружение работает и без административных прав. Nmap в режиме `-sT` также не требует root.

---

## 7. Запуск тестов (`pytest`)

```bash
pytest -v tests/
```

66 тестов проверяют:
* строгую фильтрацию недопустимых внешних IP, подсетей и доменов;
* работу AsyncIO-сканера и захвата баннеров;
* сопоставление портов и сервисов с `knowledge_base.json`;
* целостность всех JSON-каталогов: профили, OUI без дублей, mDNS, ссылки `remediation_id`;
* расчёт индекса риска (Risk Score);
* формирование рекомендаций по защите;
* загрузку bundled-ресурсов после установки;
* парсеры ARP для Windows (EN/RU) и Linux;
* наличие и запуск флага `--web`.

---

## 8. Лицензия и правила ответственного использования

Проект распространяется под лицензией **MIT** — см. файл [LICENSE](LICENSE). Вы можете использовать, изменять и распространять код при сохранении текста лицензии и уведомления об авторских правах.

Программа создана исключительно в образовательных целях для повышения защищённости домашних сетей и обучения специалистов по информационной безопасности. Аудит разрешён только в собственных авторизованных сетях.
