"""
Enumeracao de subdominios por brute-force de DNS.

Testa uma wordlist de prefixos contra o dominio-alvo resolvendo cada
candidato. Metodo passivo/leve: apenas resolucao DNS, sem enviar trafego
aos servidores web do alvo.
"""

import socket
import concurrent.futures

# Wordlist embutida de subdominios comuns.
DEFAULT_WORDLIST = [
    "www", "mail", "ftp", "webmail", "smtp", "pop", "imap", "ns1", "ns2",
    "dns", "vpn", "remote", "portal", "admin", "administrator", "dev",
    "test", "testing", "staging", "stage", "uat", "qa", "demo", "beta",
    "api", "api-dev", "app", "apps", "mobile", "m", "cdn", "static",
    "assets", "img", "images", "media", "files", "download", "downloads",
    "docs", "wiki", "blog", "news", "shop", "store", "cart", "checkout",
    "pay", "payment", "secure", "login", "auth", "sso", "id", "account",
    "accounts", "my", "dashboard", "panel", "cpanel", "whm", "webdisk",
    "git", "gitlab", "jenkins", "ci", "build", "jira", "confluence",
    "db", "database", "sql", "mysql", "postgres", "redis", "mongo",
    "backup", "old", "new", "internal", "intranet", "extranet", "corp",
    "cloud", "s3", "storage", "monitor", "monitoring", "grafana",
    "kibana", "elastic", "status", "health", "mx", "mx1", "mx2",
    "gw", "gateway", "proxy", "fw", "firewall", "router", "email",
    "support", "help", "helpdesk", "ticket", "crm", "erp", "hr",
]


def _resolve(subdomain, domain):
    """Resolve subdomain.domain. Retorna dict se existir, senao None."""
    fqdn = f"{subdomain}.{domain}"
    try:
        ip = socket.gethostbyname(fqdn)
        return {"subdomain": fqdn, "ip": ip}
    except socket.gaierror:
        return None
    except Exception:
        return None


def enumerate_subs(domain, wordlist=None, threads=50):
    """
    Enumera subdominios do dominio via brute-force DNS.

    Args:
        domain: dominio base, ex.: "exemplo.com".
        wordlist: lista de prefixos. None = DEFAULT_WORDLIST.
        threads: workers concorrentes.

    Returns:
        dict com {domain, found: [ {subdomain, ip}, ... ], tested}.
    """
    domain = (domain or "").strip().lower()
    domain = domain.replace("https://", "").replace("http://", "").strip("/")
    domain = domain.split("/")[0]
    if not domain:
        raise ValueError("Dominio nao informado.")

    words = wordlist or DEFAULT_WORDLIST
    found = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        futures = [pool.submit(_resolve, w, domain) for w in words]
        for fut in concurrent.futures.as_completed(futures):
            res = fut.result()
            if res:
                found.append(res)

    found.sort(key=lambda x: x["subdomain"])
    return {"domain": domain, "found": found, "tested": len(words)}
