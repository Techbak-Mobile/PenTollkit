"""
Port scanner TCP (connect scan) multithread.

Usa conexoes TCP completas via socket - nao requer privilegios de root/admin
e nao faz spoofing. Serve para mapear servicos expostos em um host que voce
esteja autorizado a testar.
"""

import socket
import concurrent.futures

# Portas comuns e o servico tipicamente associado.
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPC", 135: "MSRPC", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 1521: "Oracle", 2049: "NFS", 2375: "Docker",
    3000: "Node/Dev", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5601: "Kibana", 5900: "VNC", 6379: "Redis", 8000: "HTTP-alt",
    8080: "HTTP-Proxy", 8443: "HTTPS-alt", 9200: "Elasticsearch",
    27017: "MongoDB",
}


def _grab_banner(sock):
    """Tenta ler um banner curto do servico (best-effort)."""
    try:
        sock.settimeout(1.0)
        data = sock.recv(128)
        return data.decode(errors="replace").strip()
    except Exception:
        return ""


def _scan_port(host, port, timeout):
    """Testa uma unica porta. Retorna dict se aberta, senao None."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((host, port)) == 0:
                banner = _grab_banner(sock)
                return {
                    "port": port,
                    "service": COMMON_PORTS.get(port, "desconhecido"),
                    "banner": banner,
                }
    except socket.gaierror:
        raise
    except Exception:
        return None
    return None


def scan(host, ports=None, timeout=0.8, threads=100):
    """
    Escaneia portas TCP no host.

    Args:
        host: IP ou hostname.
        ports: lista de portas. None = COMMON_PORTS.
        timeout: timeout por porta em segundos.
        threads: numero de workers concorrentes.

    Returns:
        dict com {host, ip, open_ports: [...]}.
    """
    host = (host or "").strip()
    host = host.replace("https://", "").replace("http://", "").strip("/")
    if not host:
        raise ValueError("Host nao informado.")

    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror:
        raise ValueError(f"Nao foi possivel resolver o host '{host}'.")

    ports = ports or sorted(COMMON_PORTS.keys())
    open_ports = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        futures = {pool.submit(_scan_port, ip, p, timeout): p for p in ports}
        for fut in concurrent.futures.as_completed(futures):
            res = fut.result()
            if res:
                open_ports.append(res)

    open_ports.sort(key=lambda x: x["port"])
    return {"host": host, "ip": ip, "open_ports": open_ports}


def parse_ports(spec):
    """
    Converte uma spec de portas em lista de inteiros.
    Aceita "80,443,8080" e ranges "1-1024". None/"" = None (usa comuns).
    """
    if not spec or not spec.strip():
        return None
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-", 1)
            ports.update(range(int(a), int(b) + 1))
        elif part.isdigit():
            ports.add(int(part))
    return sorted(p for p in ports if 0 < p <= 65535)
