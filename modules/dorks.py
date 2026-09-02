"""
Gerador de Google Dorks para reconhecimento (OSINT / footprinting).

Gera queries de busca avancada categorizadas para um dominio-alvo e monta
URLs de busca prontas (Google, Bing, DuckDuckGo). Nao executa scraping
automatico contra os buscadores - isso viola os Termos de Servico deles e
costuma resultar em bloqueio por CAPTCHA. O fluxo correto e gerar a query
e abrir no navegador.
"""

from urllib.parse import quote_plus

# Categorias de dorks. Cada entrada usa {d} como placeholder do dominio.
DORK_CATEGORIES = {
    "Arquivos expostos": [
        'site:{d} ext:pdf OR ext:doc OR ext:docx OR ext:xls OR ext:xlsx',
        'site:{d} ext:txt OR ext:log OR ext:bak OR ext:old OR ext:sql',
        'site:{d} ext:conf OR ext:cnf OR ext:config OR ext:ini OR ext:env',
        'site:{d} ext:csv OR ext:xml OR ext:json',
        'site:{d} intitle:"index of"',
        'site:{d} intitle:"index of" (backup OR bak OR old OR db OR sql)',
    ],
    "Paineis de login / admin": [
        'site:{d} inurl:admin OR inurl:login OR inurl:signin',
        'site:{d} intitle:"login" OR intitle:"admin panel"',
        'site:{d} inurl:wp-admin OR inurl:wp-login',
        'site:{d} inurl:phpmyadmin OR inurl:pma',
        'site:{d} inurl:cpanel OR inurl:webmail',
    ],
    "Credenciais / dados sensiveis": [
        'site:{d} intext:"password" OR intext:"senha" filetype:txt',
        'site:{d} intext:"BEGIN RSA PRIVATE KEY"',
        'site:{d} intext:"api_key" OR intext:"apikey" OR intext:"secret"',
        'site:{d} ext:env intext:"DB_PASSWORD"',
        'site:{d} intext:"@{d}" ext:txt OR ext:csv',
    ],
    "Erros e debug": [
        'site:{d} intext:"sql syntax near" OR intext:"syntax error has occurred"',
        'site:{d} intext:"Warning: mysql_" OR intext:"Fatal error"',
        'site:{d} intext:"stack trace" OR intext:"Traceback (most recent call last)"',
        'site:{d} inurl:"error" OR inurl:"debug"',
    ],
    "Parametros / possiveis injecoes": [
        'site:{d} inurl:"id=" OR inurl:"pid=" OR inurl:"cat="',
        'site:{d} inurl:"page=" OR inurl:"file=" OR inurl:"path="',
        'site:{d} inurl:"redirect=" OR inurl:"url=" OR inurl:"next="',
        'site:{d} inurl:"search=" OR inurl:"q=" OR inurl:"query="',
    ],
    "Diretorios e backups": [
        'site:{d} inurl:backup OR inurl:bak OR inurl:old',
        'site:{d} inurl:.git OR inurl:.svn',
        'site:{d} inurl:wp-content OR inurl:uploads',
        'site:{d} inurl:phpinfo OR intitle:"phpinfo()"',
    ],
    "Tecnologias e infraestrutura": [
        'site:{d} inurl:"/api/" OR inurl:"/rest/" OR inurl:"/graphql"',
        'site:{d} inurl:"jenkins" OR inurl:"gitlab" OR inurl:"jira"',
        'site:{d} inurl:"swagger" OR inurl:"api-docs"',
        'site:{d} ext:php OR ext:asp OR ext:aspx OR ext:jsp',
    ],
    "Documentos e planilhas em nuvem": [
        '"{d}" site:docs.google.com',
        '"{d}" site:drive.google.com',
        '"{d}" site:trello.com',
        '"{d}" site:pastebin.com',
        '"{d}" site:github.com',
    ],
    "Subdominios e paginas": [
        'site:*.{d}',
        'site:{d} -www',
        'site:{d} inurl:dev OR inurl:test OR inurl:staging OR inurl:uat',
    ],
}

SEARCH_ENGINES = {
    "google": "https://www.google.com/search?q={q}",
    "bing": "https://www.bing.com/search?q={q}",
    "duckduckgo": "https://duckduckgo.com/?q={q}",
}


def generate(domain, categories=None, engine="google"):
    """
    Gera a lista de dorks para o dominio informado.

    Args:
        domain: dominio alvo, ex.: "exemplo.com".
        categories: lista de categorias a incluir. None = todas.
        engine: buscador para montar a URL ("google", "bing", "duckduckgo").

    Returns:
        dict com {categoria: [ {query, url}, ... ]}.
    """
    domain = (domain or "").strip().lower()
    domain = domain.replace("https://", "").replace("http://", "").strip("/")
    if not domain:
        raise ValueError("Dominio nao informado.")

    engine_tmpl = SEARCH_ENGINES.get(engine, SEARCH_ENGINES["google"])
    selected = categories or list(DORK_CATEGORIES.keys())

    result = {}
    for cat in selected:
        templates = DORK_CATEGORIES.get(cat)
        if not templates:
            continue
        items = []
        for tmpl in templates:
            query = tmpl.format(d=domain)
            url = engine_tmpl.format(q=quote_plus(query))
            items.append({"query": query, "url": url})
        result[cat] = items
    return result


def list_categories():
    """Retorna os nomes das categorias disponiveis."""
    return list(DORK_CATEGORIES.keys())
