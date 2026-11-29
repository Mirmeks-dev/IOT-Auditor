"""Remediation and hardening catalog in Russian for smart home IoT devices."""

from typing import Dict, List, Set
from iot_auditor.models import Remediation, RiskLevel, Vulnerability

REMEDIATION_CATALOG: Dict[str, Remediation] = {
    "REM-TELNET-DISABLE": Remediation(
        id="REM-TELNET-DISABLE",
        title="Полное отключение службы Telnet и переход на SSH",
        severity=RiskLevel.CRITICAL,
        category="Управление сервисами",
        risk_description="Telnet передает логины и пароли открытым текстом. Позволяет злоумышленнику в локальной сети захватить контроль над устройством за считанные секунды.",
        action_steps=[
            "1. Зайдите в веб-интерфейс или консоль устройства.",
            "2. Перейдите в раздел 'Администрирование' / 'Службы' / 'System Services'.",
            "3. Снимите галочку 'Enable Telnet' или отключите демон 'telnetd'.",
            "4. Если требуется удаленный доступ, включите SSH с аутентификацией исключительно по открытым ключам.",
            "5. Перезагрузите устройство и повторите аудит для подтверждения закрытия порта 23.",
        ],
    ),
    "REM-ADB-DISABLE": Remediation(
        id="REM-ADB-DISABLE",
        title="Отключение сетевой отладки Android Debug Bridge (ADB)",
        severity=RiskLevel.CRITICAL,
        category="Управление сервисами",
        risk_description="Открытый сетевой порт ADB на Android TV / приставках позволяет удаленно устанавливать вредоносные приложения и извлекать приватные данные без запроса подтверждения.",
        action_steps=[
            "1. В меню телевизора/приставки откройте 'Настройки' -> 'Настройки устройства' -> 'Для разработчиков'.",
            "2. Найдите пункт 'Отладка по сети' (Network debugging) и переведите его в положение 'Выключено'.",
            "3. Если режим разработчика не нужен, выключите его целиком в верхнем переключателе.",
            "4. Перезагрузите телевизор.",
        ],
    ),
    "REM-FTP-DISABLE": Remediation(
        id="REM-FTP-DISABLE",
        title="Отказ от открытого FTP в пользу SFTP / SCP",
        severity=RiskLevel.HIGH,
        category="Защита трафика",
        risk_description="FTP не обеспечивает защиту целостности и конфиденциальности передаваемых файлов и учетных записей.",
        action_steps=[
            "1. Отключите службу FTP в настройках умного устройства или роутера.",
            "2. Для передачи файлов используйте защищенный протокол SFTP (через SSH на порту 22) или сетевые шары SMBv3 с включенным шифрованием трафика.",
            "3. Убедитесь, что анонимный доступ (Anonymous FTP) заблокирован.",
        ],
    ),
    "REM-RTSP-SECURE": Remediation(
        id="REM-RTSP-SECURE",
        title="Защита RTSP-видеопотока камер видеонаблюдения",
        severity=RiskLevel.HIGH,
        category="Защита персональных данных",
        risk_description="Незащищенный RTSP-поток позволяет любому узлу в сети перехватывать живую трансляцию с видеокамер и микрофонов.",
        action_steps=[
            "1. В настройках IP-камеры включите обязательную аутентификацию для RTSP (выберите режим Digest Authentication вместо Basic).",
            "2. Установите надежный сложный пароль на доступ к потоку (не менее 14 символов).",
            "3. Если камера поддерживает RTSPS (RTSP over TLS), переведите трансляцию на защищенный порт.",
            "4. Изолируйте IP-камеры в отдельный закрытый VLAN без прямого доступа в Интернет и к другим домашним ПК.",
        ],
    ),
    "REM-MQTT-TLS": Remediation(
        id="REM-MQTT-TLS",
        title="Перевод MQTT-брокера на защищенный порт 8883 (MQTTS)",
        severity=RiskLevel.HIGH,
        category="Защита телеметрии IoT",
        risk_description="MQTT передает данные датчиков, статус замков и управляющие команды умного дома открытым текстом.",
        action_steps=[
            "1. Сгенерируйте локальный CA и сертификаты для брокера (Mosquitto / EMQX).",
            "2. Настройте слушатель на порту 8883 с обязательным использованием TLS 1.2/1.3.",
            "3. Отключите анонимный доступ (allow_anonymous false) и настройте доступ по индивидуальным логинам/паролям для каждого датчика.",
            "4. Закройте порт 1883 или оставьте его доступным только для localhost (127.0.0.1).",
        ],
    ),
    "REM-UPNP-DISABLE": Remediation(
        id="REM-UPNP-DISABLE",
        title="Отключение UPnP на маршрутизаторе и устройствах",
        severity=RiskLevel.HIGH,
        category="Конфигурация периметра",
        risk_description="UPnP позволяет устройствам автоматически пробрасывать порты во внешний интернет, минуя межсетевой экран роутера.",
        action_steps=[
            "1. Зайдите в веб-панель управления домашним роутером (обычно 192.168.1.1 или 192.168.0.1).",
            "2. Перейдите в раздел 'Расширенные настройки' -> 'Переадресация портов' / 'UPnP'.",
            "3. Отключите функцию 'UPnP' (Universal Plug and Play).",
            "4. Если отдельным приложениям (игровые консоли) нужен проброс портов, настройте его вручную с жесткой привязкой к IP.",
        ],
    ),
    "REM-HTTP-TLS": Remediation(
        id="REM-HTTP-TLS",
        title="Включение HTTPS для веб-интерфейса управления",
        severity=RiskLevel.MEDIUM,
        category="Криптография",
        risk_description="HTTP-интерфейс уязвим к перехвату сессионных cookie и паролей администратора в локальной сети.",
        action_steps=[
            "1. В настройках устройства включите опцию 'Redirect HTTP to HTTPS' или 'Force HTTPS'.",
            "2. Выпустите локальный сертификат (например, через внутренний УЦ или mkcert) или используйте Let's Encrypt через DNS-01 челлендж.",
            "3. Закройте внешний доступ к порту 80.",
        ],
    ),
    "REM-TLS-MODERN": Remediation(
        id="REM-TLS-MODERN",
        title="Отказ от устаревших версий TLS 1.0/1.1",
        severity=RiskLevel.HIGH,
        category="Криптография",
        risk_description="Устаревшие протоколы содержат архитектурные уязвимости шифрования (POODLE, BEAST).",
        action_steps=[
            "1. В конфигурации веб-сервера (nginx/lighttpd) укажите 'ssl_protocols TLSv1.2 TLSv1.3;'.",
            "2. Отключите использование слабых шифров CBC и 3DES.",
            "3. Обновите микропрограмму (прошивку) устройства, если веб-сервер является закрытым встроенным компонентом.",
        ],
    ),
    "REM-HTTP-HEADERS": Remediation(
        id="REM-HTTP-HEADERS",
        title="Внедрение HTTP Security Headers (X-Frame-Options, CSP, HSTS)",
        severity=RiskLevel.LOW,
        category="Веб-безопасность",
        risk_description="Отсутствие заголовков защиты упрощает атаки кликджекинга и внедрения сценариев.",
        action_steps=[
            "1. Добавьте заголовок 'X-Frame-Options: DENY' или 'SAMEORIGIN' для защиты от встраивания в iframe.",
            "2. Добавьте 'X-Content-Type-Options: nosniff'.",
            "3. Для HTTPS добавьте заголовок 'Strict-Transport-Security: max-age=31536000'.",
        ],
    ),
    "REM-PATCH-FIRMWARE": Remediation(
        id="REM-PATCH-FIRMWARE",
        title="Обновление прошивки до актуальной версии вендора",
        severity=RiskLevel.HIGH,
        category="Управление обновлениями",
        risk_description="В установленной версии программного обеспечения обнаружены известные публичные CVE.",
        action_steps=[
            "1. Проверьте текущую версию прошивки в меню 'Сведения об устройстве'.",
            "2. Перейдите на официальный сайт производителя и загрузите последнюю стабильную версию прошивки.",
            "3. Установите обновление и включите автоматическую проверку обновлений безопасности.",
            "4. Если устройство снято с поддержки (End-of-Life), изолируйте его в гостевой сети без доступа во внешнюю сеть.",
        ],
    ),
    "REM-VLAN-ISOLATION": Remediation(
        id="REM-VLAN-ISOLATION",
        title="Изоляция умных устройств в отдельный IoT VLAN / Гостевой Wi-Fi",
        severity=RiskLevel.MEDIUM,
        category="Сетевая архитектура",
        risk_description="Нахождение IoT-устройств в одной подсети с рабочими компьютерами и смартфонами создает риск горизонтального перемещения (Lateral Movement) злоумышленника в случае взлома умной розетки или камеры.",
        action_steps=[
            "1. На домашнем роутере включите 'Гостевую сеть Wi-Fi' с изоляцией клиентов (Client Isolation) либо настройте отдельный VLAN для IoT.",
            "2. Подключите все умные лампы, розетки, пылесосы и датчики к этой изолированной сети.",
            "3. Настройте правила межсетевого экрана (Firewall): запретите устройствам из IoT-сети инициировать соединения с вашими основными компьютерами и NAS.",
        ],
    ),
}


def get_remediations_for_vulnerabilities(vulns: List[Vulnerability]) -> List[Remediation]:
    """Map detected vulnerabilities to practical, actionable remediation guidelines."""
    applied_ids: Set[str] = set()
    remediations: List[Remediation] = []

    for v in vulns:
        rem_id = v.remediation_id
        if rem_id and rem_id in REMEDIATION_CATALOG and rem_id not in applied_ids:
            remediations.append(REMEDIATION_CATALOG[rem_id])
            applied_ids.add(rem_id)

    # If critical or high vulnerabilities are present, always recommend VLAN isolation
    has_serious_issues = any(v.severity in (RiskLevel.CRITICAL, RiskLevel.HIGH) for v in vulns)
    if has_serious_issues and "REM-VLAN-ISOLATION" not in applied_ids:
        remediations.append(REMEDIATION_CATALOG["REM-VLAN-ISOLATION"])
        applied_ids.add("REM-VLAN-ISOLATION")

    # Sort by severity
    severity_order = {
        RiskLevel.CRITICAL: 0,
        RiskLevel.HIGH: 1,
        RiskLevel.MEDIUM: 2,
        RiskLevel.LOW: 3,
        RiskLevel.INFO: 4,
    }
    remediations.sort(key=lambda r: severity_order.get(r.severity, 5))
    return remediations
