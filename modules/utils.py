"""
Utilidades diversas: encoders/decoders, hashes, identificacao de hash e
gerador de senhas. Tudo local, sem rede.
"""

import base64
import hashlib
import html
import secrets
import string
import re
from urllib.parse import quote, unquote


def encode(text, method):
    """Codifica texto. method: base64 | url | hex | html."""
    if text is None:
        text = ""
    b = text.encode("utf-8", errors="replace")
    if method == "base64":
        return base64.b64encode(b).decode()
    if method == "url":
        return quote(text)
    if method == "hex":
        return b.hex()
    if method == "html":
        return html.escape(text)
    raise ValueError(f"Metodo de encode invalido: {method}")


def decode(text, method):
    """Decodifica texto. method: base64 | url | hex | html."""
    if text is None:
        text = ""
    try:
        if method == "base64":
            # Corrige padding ausente.
            pad = len(text) % 4
            if pad:
                text += "=" * (4 - pad)
            return base64.b64decode(text).decode("utf-8", errors="replace")
        if method == "url":
            return unquote(text)
        if method == "hex":
            return bytes.fromhex(text.strip()).decode("utf-8", errors="replace")
        if method == "html":
            return html.unescape(text)
    except Exception as e:
        raise ValueError(f"Falha ao decodificar ({method}): {e}")
    raise ValueError(f"Metodo de decode invalido: {method}")


def hashes(text):
    """Gera md5/sha1/sha256/sha512 do texto."""
    b = (text or "").encode("utf-8", errors="replace")
    return {
        "md5": hashlib.md5(b).hexdigest(),
        "sha1": hashlib.sha1(b).hexdigest(),
        "sha256": hashlib.sha256(b).hexdigest(),
        "sha512": hashlib.sha512(b).hexdigest(),
    }


# Padroes de identificacao de hash por tamanho/charset.
_HASH_PATTERNS = [
    (32, r"^[a-f0-9]{32}$", ["MD5", "NTLM", "MD4"]),
    (40, r"^[a-f0-9]{40}$", ["SHA-1", "RIPEMD-160"]),
    (56, r"^[a-f0-9]{56}$", ["SHA-224"]),
    (64, r"^[a-f0-9]{64}$", ["SHA-256", "SHA3-256"]),
    (96, r"^[a-f0-9]{96}$", ["SHA-384"]),
    (128, r"^[a-f0-9]{128}$", ["SHA-512", "SHA3-512"]),
]


def identify_hash(value):
    """Tenta identificar o tipo de um hash pelo formato."""
    value = (value or "").strip().lower()
    if not value:
        raise ValueError("Hash nao informado.")

    candidates = []
    if value.startswith("$2a$") or value.startswith("$2b$") or value.startswith("$2y$"):
        candidates.append("bcrypt")
    elif value.startswith("$1$"):
        candidates.append("MD5 crypt (Unix)")
    elif value.startswith("$5$"):
        candidates.append("SHA-256 crypt (Unix)")
    elif value.startswith("$6$"):
        candidates.append("SHA-512 crypt (Unix)")
    elif value.startswith("$argon2"):
        candidates.append("Argon2")

    for _, pattern, names in _HASH_PATTERNS:
        if re.match(pattern, value):
            candidates.extend(names)

    return {
        "hash": value,
        "length": len(value),
        "candidates": candidates or ["Formato nao reconhecido"],
    }


def gen_password(length=16, symbols=True, digits=True, upper=True):
    """
    Gera uma senha aleatoria criptograficamente segura.
    Garante pelo menos um caractere de cada classe selecionada.
    """
    length = max(4, min(int(length), 128))
    lower = string.ascii_lowercase
    pools = [lower]
    if upper:
        pools.append(string.ascii_uppercase)
    if digits:
        pools.append(string.digits)
    if symbols:
        pools.append("!@#$%^&*()-_=+[]{};:,.?")

    alphabet = "".join(pools)
    # Garante ao menos um de cada classe.
    pwd = [secrets.choice(p) for p in pools]
    pwd += [secrets.choice(alphabet) for _ in range(length - len(pwd))]
    secrets.SystemRandom().shuffle(pwd)
    password = "".join(pwd[:length])

    return {"password": password, "length": len(password)}
