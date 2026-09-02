"""
Reconhecimento de DNS e WHOIS.

Coleta registros DNS (A, AAAA, MX, NS, TXT, CNAME, SOA), faz reverse DNS
e consulta WHOIS via protocolo whois (porta 43). Somente leitura.
"""

import socket

try:
    import dns.resolver
    import dns.reversename
    _HAS_DNSPYTHON = True
except ImportError:
    _HAS_DNSPYTHON = False

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]

# Servidores WHOIS por TLD (subset). Fallback vai no IANA.
WHOIS_SERVERS = {
    "com": "whois.verisign-grs.com",
    "net": "whois.verisign-grs.com",
    "org": "whois.pir.org",
    "io": "whois.nic.io",
    "br": "whois.registro.br",
    "dev": "whois.nic.google",
    "app": "whois.nic.google",
}


def dns_lookup(domain):
    """Consulta os principais registros DNS do dominio."""
    domain = _clean(domain)
    if not _HAS_DNSPYTHON:
        # Fallback minimo usando socket (apenas A).
        try:
            ip = socket.gethostbyname(domain)
            return {"A": [ip], "_warning": "dnspython nao instalado; apenas registro A."}
        except socket.gaierror:
            raise ValueError(f"Nao foi possivel resolver '{domain}'.")

    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 5
    records = {}
    for rtype in RECORD_TYPES:
        try:
            answers = resolver.resolve(domain, rtype)
            records[rtype] = [r.to_text() for r in answers]
        except Exception:
            records[rtype] = []
    return records


def reverse_dns(ip):
    """Reverse DNS (PTR) de um IP."""
    ip = ip.strip()
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return {"ip": ip, "hostname": host}
    except Exception:
        return {"ip": ip, "hostname": None}


def whois_lookup(domain):
    """
    Consulta WHOIS via porta 43. Retorna o texto bruto da resposta.
    """
    domain = _clean(domain)
    tld = domain.rsplit(".", 1)[-1]
    server = WHOIS_SERVERS.get(tld, "whois.iana.org")

    try:
        raw = _query_whois(server, domain)
        # Alguns servidores retornam o whois autoritativo em "Registrar WHOIS Server".
        for line in raw.splitlines():
            low = line.lower()
            if "whois server:" in low:
                ref = line.split(":", 1)[1].strip()
                if ref and ref != server:
                    try:
                        raw = _query_whois(ref, domain)
                    except Exception:
                        pass
                    break
        return {"domain": domain, "server": server, "raw": raw}
    except Exception as e:
        raise ValueError(f"Falha na consulta WHOIS: {e}")


def _query_whois(server, domain):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(8)
        s.connect((server, 43))
        s.sendall((domain + "\r\n").encode())
        chunks = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks).decode(errors="replace")


def _clean(domain):
    domain = (domain or "").strip().lower()
    domain = domain.replace("https://", "").replace("http://", "").strip("/")
    if not domain:
        raise ValueError("Dominio nao informado.")
    return domain.split("/")[0]
