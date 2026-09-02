"""
Analise de headers HTTP e fingerprint de tecnologias.

Faz uma requisicao HTTP(S) ao alvo, coleta os headers de resposta, avalia
headers de seguranca e tenta identificar servidor/tecnologias.
"""

import requests

# Headers de seguranca esperados e uma dica do que fazem.
SECURITY_HEADERS = {
    "Strict-Transport-Security": "Forca HTTPS (HSTS).",
    "Content-Security-Policy": "Mitiga XSS e injecao de conteudo.",
    "X-Frame-Options": "Protege contra clickjacking.",
    "X-Content-Type-Options": "Impede MIME sniffing.",
    "Referrer-Policy": "Controla o header Referer enviado.",
    "Permissions-Policy": "Restringe APIs do navegador.",
    "X-XSS-Protection": "Filtro XSS legado (navegadores antigos).",
}

# Pistas de tecnologia a partir de headers.
TECH_HINTS = {
    "Server": "Servidor web",
    "X-Powered-By": "Framework/linguagem",
    "X-AspNet-Version": "ASP.NET",
    "X-Generator": "Gerador/CMS",
    "Via": "Proxy/CDN",
    "CF-RAY": "Cloudflare",
    "X-Drupal-Cache": "Drupal",
}


def analyze(url, timeout=8):
    """
    Analisa os headers HTTP de uma URL.

    Args:
        url: URL alvo (com ou sem esquema).
        timeout: timeout da requisicao.

    Returns:
        dict com status, headers, seguranca (presentes/ausentes), tecnologias.
    """
    url = (url or "").strip()
    if not url:
        raise ValueError("URL nao informada.")
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    try:
        resp = requests.get(
            url, timeout=timeout, allow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0 (PenToolkit)"},
            verify=True,
        )
    except requests.exceptions.SSLError:
        # Tenta sem verificar TLS (comum em alvos com cert autoassinado).
        resp = requests.get(
            url, timeout=timeout, allow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0 (PenToolkit)"},
            verify=False,
        )
    except requests.exceptions.RequestException as e:
        raise ValueError(f"Falha ao conectar: {e}")

    headers = dict(resp.headers)

    present, missing = {}, {}
    for h, desc in SECURITY_HEADERS.items():
        if h in headers:
            present[h] = headers[h]
        else:
            missing[h] = desc

    tech = {}
    for h, label in TECH_HINTS.items():
        if h in headers:
            tech[label] = headers[h]

    # Chain de redirecionamentos.
    redirects = [r.url for r in resp.history] + [resp.url]

    return {
        "final_url": resp.url,
        "status_code": resp.status_code,
        "redirects": redirects,
        "headers": headers,
        "security_present": present,
        "security_missing": missing,
        "technologies": tech,
    }
