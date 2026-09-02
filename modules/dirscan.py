"""
Descoberta de diretorios e arquivos (content discovery).

Testa uma wordlist de caminhos comuns contra a URL base e reporta os que
respondem com status relevante. Envia trafego HTTP ao alvo - use apenas
com autorizacao explicita.
"""

import concurrent.futures
import requests

# Caminhos comuns de interesse em pentest web.
DEFAULT_PATHS = [
    "admin", "administrator", "login", "wp-admin", "wp-login.php",
    "phpmyadmin", "pma", "dashboard", "panel", "cpanel", "webmail",
    "robots.txt", "sitemap.xml", ".git/", ".git/config", ".svn/",
    ".env", ".env.bak", "config.php", "config.php.bak", "config.json",
    "backup", "backup.zip", "backup.sql", "db.sql", "dump.sql",
    "api", "api/v1", "api/v2", "graphql", "swagger", "swagger-ui.html",
    "api-docs", "actuator", "actuator/health", "server-status",
    "phpinfo.php", "info.php", "test.php", "test", "tests",
    "uploads", "uploads/", "files", "images", "assets", "static",
    "old", "new", "dev", "staging", "tmp", "temp", "logs", "log",
    "console", "manager", "manager/html", "shell.php", "cmd.php",
    ".htaccess", ".htpasswd", "web.config", "readme.md", "README.md",
    "CHANGELOG.md", "LICENSE", "composer.json", "package.json",
]

# Status HTTP considerados "interessantes".
INTERESTING = {200, 201, 202, 203, 204, 301, 302, 307, 401, 403, 500}


def _probe(base, path, timeout):
    url = base.rstrip("/") + "/" + path.lstrip("/")
    try:
        resp = requests.get(
            url, timeout=timeout, allow_redirects=False,
            headers={"User-Agent": "Mozilla/5.0 (PenToolkit)"},
            verify=False,
        )
        if resp.status_code in INTERESTING:
            return {
                "path": path,
                "url": url,
                "status": resp.status_code,
                "size": len(resp.content),
            }
    except requests.exceptions.RequestException:
        return None
    return None


def scan(base_url, paths=None, timeout=6, threads=30):
    """
    Faz brute-force de caminhos contra a URL base.

    Args:
        base_url: URL raiz, ex.: "https://exemplo.com".
        paths: lista de caminhos. None = DEFAULT_PATHS.
        timeout: timeout por requisicao.
        threads: workers concorrentes.

    Returns:
        dict com {base, found: [...], tested}.
    """
    base_url = (base_url or "").strip()
    if not base_url:
        raise ValueError("URL base nao informada.")
    if not base_url.startswith(("http://", "https://")):
        base_url = "https://" + base_url

    paths = paths or DEFAULT_PATHS
    found = []

    # Silencia o warning de verify=False.
    try:
        requests.packages.urllib3.disable_warnings()
    except Exception:
        pass

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        futures = [pool.submit(_probe, base_url, p, timeout) for p in paths]
        for fut in concurrent.futures.as_completed(futures):
            res = fut.result()
            if res:
                found.append(res)

    found.sort(key=lambda x: (x["status"], x["path"]))
    return {"base": base_url, "found": found, "tested": len(paths)}
