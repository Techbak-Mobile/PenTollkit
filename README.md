# PenToolkit

Painel web de reconhecimento para pentest, escrito em Python/Flask. Reúne
várias ferramentas de recon em uma interface única, com destaque para o
**gerador de Google Dorks**.

> ⚠️ **USO AUTORIZADO SOMENTE.** Utilize estas ferramentas apenas contra
> sistemas que você possui ou para os quais tem **autorização escrita
> explícita** para testar. O uso indevido pode configurar crime — no Brasil,
> veja a Lei 12.737/2012 (invasão de dispositivo) e a Lei 14.155/2021.

## Funções

| Módulo | O que faz |
|--------|-----------|
| 🔍 **Google Dorks** | Gera queries de busca avançada categorizadas (arquivos expostos, painéis de login, credenciais, erros, parâmetros injetáveis, backups, tecnologias, docs em nuvem, subdomínios) e monta links prontos para Google/Bing/DuckDuckGo. |
| 📡 **Port Scanner** | Scan TCP connect multithread. Portas comuns ou range customizado (`80,443` ou `1-1024`). Faz banner grabbing best-effort. |
| 🌐 **DNS / WHOIS** | Registros DNS (A, AAAA, MX, NS, TXT, CNAME, SOA) e consulta WHOIS via porta 43. |
| 📜 **HTTP Headers** | Coleta headers de resposta, avalia headers de segurança (HSTS, CSP, X-Frame-Options...) e faz fingerprint de tecnologias. |
| 🌱 **Subdomínios** | Brute-force DNS de subdomínios comuns (só resolução, não gera tráfego ao alvo). |
| 📁 **Directory Scan** | Descoberta de diretórios/arquivos comuns via HTTP. |
| 🔧 **Utils** | Encode/decode (Base64, URL, Hex, HTML), geração de hashes, identificação de hash e gerador de senhas seguras. |

## Instalação

```bash
pip install -r requirements.txt
python app.py
```

Acesse **http://127.0.0.1:5000**.

Requer Python 3.9+. Dependências: Flask, requests, dnspython.

## Notas sobre os Google Dorks

O módulo **não** faz scraping automático dos buscadores — isso viola os
Termos de Serviço deles e resulta em bloqueio por CAPTCHA. O fluxo correto é:
gerar a query e abri-la no navegador (botão **Abrir ↗**) ou copiá-la
(botão **Copiar**).

## Estrutura

```
google-dorks/
├── app.py                # entrypoint Flask + rotas da API
├── requirements.txt
├── modules/              # lógica de cada ferramenta
│   ├── dorks.py
│   ├── portscan.py
│   ├── dns_recon.py
│   ├── headers.py
│   ├── subdomain.py
│   ├── dirscan.py
│   └── utils.py
├── templates/index.html  # dashboard
└── static/
    ├── style.css
    └── app.js
```

## Aviso legal

Este software é fornecido para fins educacionais e de teste de segurança
autorizado. Os autores não se responsabilizam por uso indevido. Ao utilizá-lo
você declara ter autorização para testar os alvos informados.
