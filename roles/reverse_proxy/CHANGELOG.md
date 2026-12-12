# Changelog — roles/reverse_proxy

## 2026-10-31 — SOC LAB: paleta NEUTRA (cor só pra atenção)

Revisão da identidade a pedido do dono: **cromo neutro, cor reservada pra
atenção**. Antes era violeta→ciano espalhado; agora o menu, top bar,
botões e logo são grafite/off-white, e a cor entra SÓ em severidade:
`--attn-critical #f2555a` / `--attn-warning #e3a008` / `--attn-ok #3fb950`.

- `logo.svg` / `favicon.svg` — agora MONOCROMÁTICOS (off-white `#e6e8ea`,
  "LAB" em cinza `#9aa0a6` pra hierarquia por tom, não por cor).
- `custom.css` — tokens neutros (`--lab-bg #0b0c0e`, surfaces, border,
  ink) + tokens de atenção (reservados). Botão de login neutro (off-white);
  menu/top bar com borda neutra; item ativo com barra off-white. Classes
  utilitárias `.attn-*` pra usar severidade nos painéis.

## 2026-10-29 — Identidade SOC LAB (logo + rebrand do Grafana)

Criada a identidade que o edge injeta no Grafana (antes era só scaffold).
Marca **SOC LAB**. Símbolo = hexágono
(nó/segurança) com linha de pulso (SOC). Mecânica (mantida na revisão):

- `custom.js` — Grafana 13.2.0 é SPA: troca logo (`img[src*=grafana_icon]`),
  favicon e `<title>` via MutationObserver (reaplica em cada rota). Nada
  depende das classes efêmeras do Emotion; ganchos confirmados no bundle.
- Seletores estáveis 13.2.0: `data-testid Login button`, `data-testid Nav
  menu`, `data-testid Nav toolbar`, `img[src*=grafana_icon]`.

Seletores ancorados no Grafana **13.2.0** (tag fixa no role grafana). Ao
subir de versão, reinspecione no DevTools e revalide os arquivos de brand.

## 2026-10-29 — Criação (edge: TLS + roteamento + injeção de identidade)

nginx na frente do Grafana **neste laptop**, fazendo
três coisas:

1. **TLS** (cert autoassinado, SANs `grafana.lab`/`auth.lab`/localhost/IP,
   mesmo esquema usado em outras roles) — OIDC do Authelia precisa de https.
   Publica HTTPS na **8443** (a 443 do laptop é do dashboard do Wazuh);
   as URLs/redirects OIDC carregam a porta.
2. **Roteamento** por Host: `grafana.lab` → `grafana:3000`,
   `auth.lab` → `authelia:9091`, tudo na rede `edge`. Usa o DNS embutido
   do Docker (`resolver 127.0.0.11`) com upstream em variável, pro nginx
   subir mesmo que o upstream venha depois. `Host`/`X-Forwarded-*` via
   `$http_host` pra preservar a :8443 (o Authelia monta o issuer OIDC a
   partir disso).
3. **Injeção da identidade visual** via `sub_filter`: injeta
   `/brand/custom.css` + `/brand/custom.js` antes do `</head>` do Grafana
   (desligando o gzip do upstream, que o sub_filter exige). É o mecanismo
   do restyle — sem fork, sem tocar na imagem do Grafana.

**Decisões:**
- Assets de marca **versionados** em `files/brand/` (fonte da verdade),
  servidos pelo proxy em `/brand/`. Editar + reaplicar. O `custom.css`
  já traz a abordagem certa documentada: mirar `data-testid`/`aria`/
  estrutura, **nunca** as classes efêmeras do Emotion (`.css-hash`).
- `reverse_proxy_inject_css` (default true) desliga a injeção pra isolar
  problema de auth do de estilo durante o bring-up.
- WebSocket (Grafana Live) repassado (Upgrade/Connection).
- Reload do nginx sem recriar container quando muda só conf/brand.

**Pendente / verificar no primeiro apply:**
- Porta **80** e **8443** livres no laptop (a 443 é do Wazuh, por isso 8443).
- Aceitar/importar o cert autoassinado no navegador.
- Depois disso, acessar **https://grafana.lab:8443** (não mais :3000).
