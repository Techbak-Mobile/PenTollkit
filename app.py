"""
PenToolkit - painel web de reconhecimento para pentest.

USO AUTORIZADO SOMENTE. Utilize estas ferramentas apenas contra sistemas
que voce possui ou para os quais tem autorizacao escrita explicita para
testar. O uso indevido pode ser crime (no Brasil, Lei 12.737/2012 e
Lei 14.155/2021, entre outras).

Executar:
    pip install -r requirements.txt
    python app.py
    Acesse http://127.0.0.1:5000
"""

from flask import Flask, render_template, request, jsonify

from modules import (
    dorks,
    portscan,
    dns_recon,
    headers,
    subdomain,
    dirscan,
    utils,
)

app = Flask(__name__)


def _ok(data):
    return jsonify({"ok": True, "data": data})


def _err(msg, code=400):
    return jsonify({"ok": False, "error": str(msg)}), code


@app.route("/")
def index():
    return render_template("index.html", categories=dorks.list_categories())


# ---------------------------------------------------------------- Google Dorks
@app.route("/api/dorks", methods=["POST"])
def api_dorks():
    data = request.get_json(force=True, silent=True) or {}
    try:
        result = dorks.generate(
            data.get("domain", ""),
            categories=data.get("categories") or None,
            engine=data.get("engine", "google"),
        )
        return _ok(result)
    except Exception as e:
        return _err(e)


# ----------------------------------------------------------------- Port Scanner
@app.route("/api/portscan", methods=["POST"])
def api_portscan():
    data = request.get_json(force=True, silent=True) or {}
    try:
        ports = portscan.parse_ports(data.get("ports", ""))
        result = portscan.scan(data.get("host", ""), ports=ports)
        return _ok(result)
    except Exception as e:
        return _err(e)


# -------------------------------------------------------------------- DNS/WHOIS
@app.route("/api/dns", methods=["POST"])
def api_dns():
    data = request.get_json(force=True, silent=True) or {}
    try:
        return _ok(dns_recon.dns_lookup(data.get("domain", "")))
    except Exception as e:
        return _err(e)


@app.route("/api/whois", methods=["POST"])
def api_whois():
    data = request.get_json(force=True, silent=True) or {}
    try:
        return _ok(dns_recon.whois_lookup(data.get("domain", "")))
    except Exception as e:
        return _err(e)


# ------------------------------------------------------------------ HTTP Headers
@app.route("/api/headers", methods=["POST"])
def api_headers():
    data = request.get_json(force=True, silent=True) or {}
    try:
        return _ok(headers.analyze(data.get("url", "")))
    except Exception as e:
        return _err(e)


# --------------------------------------------------------------------- Subdomain
@app.route("/api/subdomain", methods=["POST"])
def api_subdomain():
    data = request.get_json(force=True, silent=True) or {}
    try:
        return _ok(subdomain.enumerate_subs(data.get("domain", "")))
    except Exception as e:
        return _err(e)


# ------------------------------------------------------------------- Directory
@app.route("/api/dirscan", methods=["POST"])
def api_dirscan():
    data = request.get_json(force=True, silent=True) or {}
    try:
        return _ok(dirscan.scan(data.get("url", "")))
    except Exception as e:
        return _err(e)


# ----------------------------------------------------------------------- Utils
@app.route("/api/utils/encode", methods=["POST"])
def api_encode():
    data = request.get_json(force=True, silent=True) or {}
    try:
        return _ok({"result": utils.encode(data.get("text", ""), data.get("method", "base64"))})
    except Exception as e:
        return _err(e)


@app.route("/api/utils/decode", methods=["POST"])
def api_decode():
    data = request.get_json(force=True, silent=True) or {}
    try:
        return _ok({"result": utils.decode(data.get("text", ""), data.get("method", "base64"))})
    except Exception as e:
        return _err(e)


@app.route("/api/utils/hashes", methods=["POST"])
def api_hashes():
    data = request.get_json(force=True, silent=True) or {}
    try:
        return _ok(utils.hashes(data.get("text", "")))
    except Exception as e:
        return _err(e)


@app.route("/api/utils/identify", methods=["POST"])
def api_identify():
    data = request.get_json(force=True, silent=True) or {}
    try:
        return _ok(utils.identify_hash(data.get("hash", "")))
    except Exception as e:
        return _err(e)


@app.route("/api/utils/password", methods=["POST"])
def api_password():
    data = request.get_json(force=True, silent=True) or {}
    try:
        return _ok(utils.gen_password(
            length=int(data.get("length", 16)),
            symbols=bool(data.get("symbols", True)),
            digits=bool(data.get("digits", True)),
            upper=bool(data.get("upper", True)),
        ))
    except Exception as e:
        return _err(e)


if __name__ == "__main__":
    print("=" * 60)
    print(" PenToolkit  -  USO AUTORIZADO SOMENTE")
    print(" http://127.0.0.1:5000")
    print("=" * 60)
    app.run(host="127.0.0.1", port=5000, debug=False)
