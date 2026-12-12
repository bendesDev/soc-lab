# Changelog — roles/n8n

## 2026-11-01 — SOAR Linux completo (dedup + enriquecimento + 10 workflows)

Expansão pedida pelo dono ("quero meu SOAR muito completo", foco **Linux** —
VMs Windows desligadas). O gerador `build_soar.py` agora emite **10 workflows**
(`soar_*.json`, chat id placeholder `__CHAT_ID__`). Playbook de PowerShell
removido (`soar-pb-powershell.json` apagado; `pbPowerShellAR01` despublicado).

**Camada compartilhada:**
- **Dedup/throttle** no dispatcher: nó Code com `$getWorkflowStaticData('global')`,
  chave `rule.id + '|' + (srcip||agent.id)`, janela 5 min, poda > 1h. Validado:
  o estado persiste entre execuções (alerta repetido espaçado é derrubado).
  **Caveat:** o staticData só grava no fim da execução → rajada **sub-segundo**
  do mesmo alerta escapa (corrida); alertas espaçados (o caso real) deduplicam.
- **Enriquecimento LOCAL** (sem API externa, como o dono escolheu): nó HTTP
  consulta o indexer (`wazuh-alerts-*/_search`) pelo histórico do srcip em 7d —
  nº de alertas, regras distintas (cardinality rule.id), nível máx. Entra nos
  playbooks de IP; o card do Telegram mostra o score. Cred `wazuhindexerbasic`.

**Roteamento (switch, 1ª-regra-vence), MITRE + rule.groups, só Linux:**
execução `T1059` → `pbExecLinux00001`; privesc `T1548/T1068` → `pbPrivesc0000001`;
persistência `T1053/T1547/T1098` → `pbPersist0000001`; lateral `T1021` →
`pbLateral0000001`; exfil/C2 `T1041/T1071` → `pbExfilC2000001`; brute force
`authentication_fail/ssh` → `pbBruteForceAR01`; resto → `pbTriagemTG00001`.

**Resposta por tipo:** rede → **AR automático** (`firewall-drop`): brute force
(srcip) e exfil (dstip); host → **enriquece + card rico** pra decisão humana
(exec/privesc/persist/lateral) — não há AR limpo de "matar processo/cron" no
Linux. Operacionais: `pbResumoDiario01` (Schedule 8h → agрега 24h no indexer →
Telegram) e `pbAccountLock001` (`disable-account`, AR nativo; standalone, pronto
pra ligar na rota de brute force confirmado).

**Validado com dado real (2026-11-01):** brute force SSH no linux-target →
regra 5712 (nível 10, srcip 10.10.99.1) → push → Dispatcher `success` → PB
Brute force `success` (enriquecimento no indexer + auth na API + chamada AR +
Telegram, sem erro de nó). AR de fato ainda depende do `<command>` no ossec.conf
(acabamento pendente — ver roles/wazuh_n8n; o dono não pediu esse passo nesta onda).

## 2026-11-01 — Mini-SOAR: dispatcher + playbooks (push, não polling)

Virada de arquitetura pedida pelo dono: em vez do n8n ficar **puxando** o
indexer (poller de 5 min, agora despublicado), o **Wazuh empurra** pro
webhook (ver roles/wazuh_n8n) e o n8n **roteia pra playbooks**.

4 workflows versionados em `files/workflows/` (gerados por `build_soar.py`,
a fonte legível; chat id como placeholder `__CHAT_ID__`, sem segredo):

- `soar-dispatcher.json` (**SOAR — Dispatcher**): Webhook `POST
  /webhook/wazuh-alert` → Set "Normaliza alerta" (`$json.body`) → Switch
  roteando por **MITRE** (`rule.mitre.id` ~ T1059) e **rule.groups**
  (powershell/sysmon → PS; authentication_fail/ssh → brute force; resto →
  triagem) → Execute Workflow pro playbook.
- `soar-pb-triagem.json`: notifica no Telegram (fallback, todo alerta).
- `soar-pb-powershell.json` [AR]: auth na API do Wazuh → Active Response
  `custom-ps-contain` no agente → Telegram. (scaffold; alvo Windows.)
- `soar-pb-bruteforce.json` [AR]: auth → AR `firewall-drop` no srcip →
  Telegram.

**Gotchas do n8n v2 aprendidos (gravados na memória [[n8n-automation]]):**
- Workflow é **"published"** (coluna `active`+`activeVersionId`), não só
  `active=1` no DB. Ativar = `publish:workflow --id=…` + restart; o CLI
  `update:workflow --active` é deprecated. Setar `active=1` no DB sozinho
  NÃO registra o webhook.
- **Sub-workflow chamado por Execute Workflow precisa estar publicado** —
  senão "Workflow is not active and cannot be executed".
- Registro de webhook (tabela `webhook_entity`) só é populado pelo fluxo
  de publish; e sobe uns segundos DEPOIS do healthz (POST pode dar 404 no
  intervalo).
- URL/headers com `{{ }}` precisam do campo inteiro como expression
  (começar com `=`), senão o `{{ }}` vai literal (deu 400 na API).
- Reimport sem `id` no topo duplica; com `id` atualiza (mas despublica —
  tem que republicar).

## 2026-11-01 — Criação (n8n no laptop, pra automação SOC → Telegram)

Primeiro role do n8n (automação de workflows). Decisões:

- **Roda no laptop**, play `local` — casa com o caso de uso inicial: o
  indexer do Wazuh roda aqui mesmo.
- **Entra na rede `single-node_default`** (external, do stack Wazuh) pra
  alcançar o indexer em `https://wazuh.indexer:9200` e puxar alertas. A
  saída pra internet (API do Telegram) funciona normal nessa rede.
- **Auth = conta dona do n8n** (criada no 1º acesso pela UI), acessível
  na LAN e via Tailscale. Simples, sem depender do edge/Authelia (que
  está no laptop, mas é uma peça a mais). Dá pra plugar no SSO depois.
- **Versão fixa** (`n8n_image_tag`, `2.46.3`) — atualizar é evento
  consciente (muda UI e migra schema do banco).
- **`N8N_ENCRYPTION_KEY` fixa** em `vars/main.yml` (gitignored): sem ela,
  o n8n gera uma chave aleatória no volume e as credenciais salvas viram
  lixo se recriar o volume. Fixa = reproduzível. Gerar com
  `openssl rand -hex 32`.

**Gotcha (importante):** `N8N_SECURE_COOKIE=false`. Fora de `localhost`,
o n8n manda o cookie de sessão como `Secure`; sem HTTPS o navegador o
descarta e o login falha silenciosamente ("não consigo logar via LAN").
Como aqui o acesso é HTTP puro (http://192.168.1.10:5678 / Tailscale),
desliga-se o flag. Se um dia for pro proxy com TLS, religar.

Persistência no volume `n8n_data` (`/home/node/.n8n`): workflows,
credenciais e o SQLite interno. Banco default (SQLite) basta pro volume
de homelab — sem Postgres/queue mode.

## 2026-11-01 — Template de workflow "SOC → Telegram"

`files/workflows/soc-telegram.json`: Schedule (5 min) → HTTP Request no
indexer (`POST wazuh-alerts-*/_search`, `rule.level>=7` nos últimos 5 min,
`allowUnauthorizedCerts`) → IF (`hits.total.value > 0`) → nó Telegram com
resumo dos alertas. Importado uma vez via `n8n import:workflow`.

**De propósito NÃO é auto-importado pelo tasks/main.yml:** reimportar a
cada apply sobrescreveria as duas coisas que o dono liga na UI — a
credencial Basic Auth do indexer (`admin:<senha>`), a credencial Telegram
API (token do bot) e o `chatId` (placeholder `REPLACE_WITH_CHAT_ID` no
template). É um template de ponto de partida, versionado pra referência e
pra recriar do zero; a instância viva é a fonte da verdade depois de
plugadas as credenciais. Reimportar manualmente:
`docker cp … n8n:/tmp/wf.json && docker exec n8n n8n import:workflow --input=/tmp/wf.json`.
