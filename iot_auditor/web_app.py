"""Streamlit interactive web dashboard for IoT Local Network Security Auditor."""

import asyncio
import datetime
import tempfile
from pathlib import Path

import streamlit as st

from iot_auditor.analyzer import SecurityAnalyzer
from iot_auditor.discovery import DeviceDiscoverer
from iot_auditor.models import AuditReport, Device
from iot_auditor.remediation import get_remediations_for_vulnerabilities
from iot_auditor.reporter import ReportGenerator
from iot_auditor.scanner import (
    HTTP_PORTS,
    PORT_PROFILES,
    TLS_PORTS,
    PortScanner,
    get_profile_ports,
)
from iot_auditor.validator import (
    SecurityScopeViolationError,
    validate_target_ip,
    validate_target_network,
)

st.set_page_config(
    page_title="localauditor - IoT Security Auditor",
    page_icon="🛡️",
    layout="wide",
)

def _ports_label(count: int) -> str:
    """Return a Russian label with the correct plural form for the port count."""
    if count % 10 == 1 and count % 100 != 11:
        word = "порт"
    elif 2 <= count % 10 <= 4 and not 12 <= count % 100 <= 14:
        word = "порта"
    else:
        word = "портов"
    return f"{count} {word}"


st.title("🛡️ IoT Local Network Security Auditor")
st.caption("Оборонительный неинтрузивный аудит безопасности устройств умного дома в локальной сети")

# Sidebar
st.sidebar.header("Параметры аудита")
mode = st.sidebar.radio("Выберите действие:", ["🎯 Аудит устройства", "🔎 Поиск устройств в сети"])

st.sidebar.markdown("---")
st.sidebar.markdown(
    "**⚠️ Рамки безопасности (RFC 1918):**\n"
    "Разрешены только адреса локальной сети (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) и `127.0.0.0/8`. "
    "Сканирование внешних IP и доменов отклоняется."
)

if mode == "🎯 Аудит устройства":
    col1, col2 = st.columns([2, 1])
    with col1:
        target_ip = st.text_input("IP-адрес целевого устройства:", value="127.0.0.1", help="Только приватный IP-адрес RFC 1918")
    with col2:
        profile_choices = {
            f"{meta.get('label', key)} ({_ports_label(len(meta.get('ports', [])))})": key
            for key, meta in PORT_PROFILES.items()
        }
        custom_label = "Пользовательский список"
        port_preset = st.selectbox(
            "Профиль портов:",
            [*profile_choices, custom_label],
            help="Профили и их порты описаны в iot_auditor/data/ports.json.",
        )

    custom_ports_str = ""
    if port_preset == custom_label:
        custom_ports_str = st.text_input("Порты через запятую:", value="21, 22, 23, 80, 443, 1883, 554, 8080")

    col_opt1, col_opt2, col_opt3 = st.columns(3)
    with col_opt1:
        force_async = st.checkbox("Использовать AsyncIO сканер (без Nmap)", value=False)
    with col_opt2:
        check_cve = st.checkbox("Поиск известных CVE (NVD API)", value=False)
    with col_opt3:
        timeout_val = st.slider("Таймаут подключения (сек):", min_value=0.5, max_value=5.0, value=2.0, step=0.5)

    if st.button("🚀 Запустить аудит безопасности", type="primary"):
        # Validate IP
        try:
            validate_target_ip(target_ip)
        except SecurityScopeViolationError as e:
            st.error(f"❌ {e}")
            st.stop()

        # Ports selection
        if port_preset == custom_label:
            try:
                scan_ports = [int(p.strip()) for p in custom_ports_str.split(",") if p.strip()]
            except ValueError:
                st.error("Некорректный формат списка портов.")
                st.stop()
        else:
            scan_ports = get_profile_ports(profile_choices[port_preset])

        progress_bar = st.progress(0, text="Инициализация сканирования...")
        scanner = PortScanner()
        analyzer = SecurityAnalyzer()
        discoverer = DeviceDiscoverer()

        progress_bar.progress(25, text=f"Сканирование портов на {target_ip}...")
        engine_name, open_ports = asyncio.run(
            scanner.scan(target_ip, custom_ports=scan_ports, timeout=timeout_val, force_async=force_async)
        )

        progress_bar.progress(50, text="Анализ протоколов, TLS и HTTP заголовков...")
        all_vulns = analyzer.analyze_ports(open_ports)
        tls_results = []
        http_results = []

        for p in open_ports:
            if p.port in TLS_PORTS or "ssl" in p.service_name.lower():
                tls_res, tls_vulns = asyncio.run(analyzer.inspect_tls(target_ip, p.port))
                tls_results.append(tls_res)
                all_vulns.extend(tls_vulns)

            if p.port in HTTP_PORTS or "http" in p.service_name.lower():
                http_res, http_vulns = asyncio.run(analyzer.inspect_http_headers(target_ip, p.port))
                http_results.append(http_res)
                all_vulns.extend(http_vulns)

            if check_cve and p.product and p.version:
                nvd_vulns = asyncio.run(analyzer.query_nvd_cve(p.product, p.version))
                all_vulns.extend(nvd_vulns)

        progress_bar.progress(85, text="Расчет риска и формирование рекомендаций...")
        risk_score, overall_risk = analyzer.calculate_risk_score(all_vulns)
        remediations = get_remediations_for_vulnerabilities(all_vulns)

        dev_info = Device(
            ip=target_ip,
            hostname=discoverer._resolve_hostname(target_ip),
            vendor="Local Gateway / Host" if target_ip.startswith("127.") else "Local IoT Device",
        )

        now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        report = AuditReport(
            target_ip=target_ip,
            device=dev_info,
            timestamp=now_str,
            scanner_engine=engine_name,
            ports=open_ports,
            tls_checks=tls_results,
            http_checks=http_results,
            vulnerabilities=all_vulns,
            remediations=remediations,
            risk_score=risk_score,
            overall_risk=overall_risk,
        )
        progress_bar.progress(100, text="Аудит завершен!")

        # Results Display
        st.markdown("---")
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Индекс риска (Risk Score)", f"{report.risk_score} / 100")
        m2.metric("Уровень риска", report.overall_risk.value)
        m3.metric("Открытых портов", len(report.ports))
        m4.metric("Найдено проблем", len(report.vulnerabilities))

        # Open ports table
        st.subheader(f"🔌 Открытые порты ({len(report.ports)})")
        if report.ports:
            ports_data = [
                {
                    "Порт": p.port,
                    "Протокол": p.protocol,
                    "Сервис": p.service_name,
                    "Версия / Продукт": f"{p.product} {p.version}".strip() or "-",
                    "Баннер": p.banner or "-",
                }
                for p in report.ports
            ]
            st.dataframe(ports_data, width="stretch")
        else:
            st.info("Открытых портов не обнаружено.")

        # Vulnerabilities
        st.subheader(f"⚠️ Выявленные уязвимости и риски ({len(report.vulnerabilities)})")
        if report.vulnerabilities:
            for v in report.vulnerabilities:
                sev_icon = "🔴" if v.severity.value in ("CRITICAL", "HIGH") else ("🟡" if v.severity.value == "MEDIUM" else "🔵")
                with st.expander(f"{sev_icon} [{v.severity.value}] {v.title} (CVSS: {v.cvss_score})"):
                    st.write(f"**ID:** `{v.id}` | **Порт:** `{v.affected_port or 'N/A'}` | **Источник:** `{v.source}`")
                    st.write(v.description)
        else:
            st.success("Уязвимостей не обнаружено. Сервисы сконфигурированы безопасно.")

        # Remediations
        st.subheader(f"🛠️ Пошаговые рекомендации по защите ({len(report.remediations)})")
        for r in report.remediations:
            with st.container():
                st.markdown(f"#### 🔧 [{r.category}] {r.title}")
                st.write(f"**Уровень важности:** `{r.severity.value}`")
                st.write(r.risk_description)
                for step in r.action_steps:
                    st.markdown(f"- {step}")
                st.markdown("---")

        # HTML Export Download. Use the system temp directory so the dashboard
        # also works when launched from an arbitrary working directory via pipx.
        reports_dir = Path(tempfile.gettempdir()) / "localauditor_reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        html_export_path = reports_dir / f"report_{target_ip.replace('.', '_')}.html"
        rep_gen = ReportGenerator()
        rep_gen.export_html(report, str(html_export_path))
        with open(html_export_path, "r", encoding="utf-8") as f:
            html_content = f.read()

        st.download_button(
            label="📥 Скачать полный HTML-отчет",
            data=html_content,
            file_name=f"audit_report_{target_ip}.html",
            mime="text/html",
        )

else:
    st.subheader("🔎 Обнаружение активных IoT-устройств в локальной сети")
    subnet_str = st.text_input("CIDR подсеть (RFC 1918):", value="192.168.1.0/24")
    disc_timeout = st.slider("Время сканирования (сек):", min_value=1.0, max_value=8.0, value=3.0, step=0.5)

    if st.button("Начать обнаружение устройств", type="primary"):
        try:
            validate_target_network(subnet_str)
        except SecurityScopeViolationError as e:
            st.error(f"❌ {e}")
            st.stop()

        with st.spinner("Сканирование сети через ARP и mDNS..."):
            discoverer = DeviceDiscoverer()
            devices = asyncio.run(discoverer.discover(subnet_str, timeout=disc_timeout))

        st.success(f"Обнаружено устройств: {len(devices)}")
        if devices:
            dev_table = [
                {
                    "IP": d.ip,
                    "MAC-адрес": d.mac or "-",
                    "Производитель (Vendor)": d.vendor,
                    "Имя (Hostname)": d.hostname or "-",
                    "mDNS сервисы": ", ".join(d.mdns_services) if d.mdns_services else "-",
                }
                for d in devices
            ]
            st.dataframe(dev_table, width="stretch")
        else:
            st.info("Активных устройств в данной подсети не обнаружено.")
