import socket
import requests
import urllib3
import ipaddress
import dns.resolver
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL",
    3389: "RDP",
    5000: "Flask / Web App",
    8080: "HTTP-Proxy",
}

RISKY_PORTS = {
    21: ("high", "Unencrypted FTP service (Port 21) is exposed."),
    23: ("critical", "Insecure Telnet service (Port 23) is publicly accessible."),
    3306: ("critical", "MySQL Database port (3306) is exposed to the internet."),
    3389: ("high", "Remote Desktop Protocol (Port 3389) is publicly exposed."),
}

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
]


def clean_target(target: str) -> str:
    target = target.strip()
    if not target:
        return ""
    if not target.startswith(("http://", "https://")):
        target = "http://" + target
    parsed = urlparse(target)
    return parsed.hostname or ""


def is_ip_address(target: str) -> bool:
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return False


def _check_single_port(ip: str, port: int, service: str):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(1.0)
    try:
        if sock.connect_ex((ip, port)) == 0:
            return {"port": port, "service": service, "status": "Open"}
    except Exception:
        pass
    finally:
        sock.close()
    return None


def scan_ports(ip: str) -> list[dict]:
    open_ports = []
    with ThreadPoolExecutor(max_workers=15) as executor:
        futures = [
            executor.submit(_check_single_port, ip, port, service)
            for port, service in COMMON_PORTS.items()
        ]
        for future in futures:
            res = future.result()
            if res:
                open_ports.append(res)
    return sorted(open_ports, key=lambda x: x["port"])


def analyze_headers(domain: str) -> dict:
    headers_report = {header: "Unreachable" for header in SECURITY_HEADERS}
    server_info = "Unreachable"
    status_code = "Offline / Blocked"

    custom_headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) NetGuard-Scanner/2.0"
    }

    for protocol in ["https://", "http://"]:
        try:
            response = requests.get(
                f"{protocol}{domain}",
                headers=custom_headers,
                timeout=4,
                verify=False,
            )
            status_code = str(response.status_code)
            server_info = response.headers.get("Server", "Hidden / Not Disclosed")
            for header in SECURITY_HEADERS:
                headers_report[header] = response.headers.get(header, "Missing")
            break
        except requests.RequestException:
            continue

    return {
        "status_code": status_code,
        "server": server_info,
        "headers": headers_report,
    }


def get_dns_records(domain: str) -> dict:
    if is_ip_address(domain):
        return {
            "A": [domain],
            "MX": ["N/A (Direct IP Input)"],
            "NS": ["N/A (Direct IP Input)"],
        }

    records = {}
    for record_type in ["A", "MX", "NS"]:
        try:
            answers = dns.resolver.resolve(domain, record_type, lifetime=3.0)
            records[record_type] = [str(rdata) for rdata in answers]
        except Exception:
            records[record_type] = []
    return records


def evaluate_security(open_ports: list[dict], http_info: dict) -> tuple[float, list[dict]]:
    score = 100.0
    alerts = []

    for p in open_ports:
        port_num = p["port"]
        if port_num in RISKY_PORTS:
            severity, msg = RISKY_PORTS[port_num]
            score -= 20.0 if severity == "critical" else 12.0
            alerts.append({"severity": severity, "message": msg})

    headers = http_info.get("headers", {})
    missing_headers = [h for h, val in headers.items() if val == "Missing"]
    if missing_headers:
        score -= len(missing_headers) * 8.0
        alerts.append({
            "severity": "medium" if len(missing_headers) >= 3 else "low",
            "message": f"Missing {len(missing_headers)} HTTP security headers: {', '.join(missing_headers)}.",
        })

    if http_info.get("status_code") == "Offline / Blocked":
        score = max(score - 15.0, 0.0)

    return round(max(score, 0.0), 1), alerts


def run_full_scan(raw_target: str) -> dict:
    domain = clean_target(raw_target)
    if not domain:
        raise ValueError("Invalid domain or IP address.")

    try:
        ip_address = socket.gethostbyname(domain)
    except socket.gaierror:
        raise LookupError(f"Could not resolve hostname: {domain}")

    open_ports = scan_ports(ip_address)
    http_info = analyze_headers(domain)
    dns_info = get_dns_records(domain)
    score, alerts = evaluate_security(open_ports, http_info)

    return {
        "target": domain,
        "ip": ip_address,
        "open_ports": open_ports,
        "http": http_info,
        "dns": dns_info,
        "security_score": score,
        "alerts": alerts,
    }