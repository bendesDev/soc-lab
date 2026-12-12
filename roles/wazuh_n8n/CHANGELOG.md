# Changelog — roles/wazuh_n8n

## 2026-11-01 — Criação (Wazuh → webhook do n8n, push de alertas)

Integração que faz o **Wazuh empurrar** cada alerta nível ≥7 pro webhook
do dispatcher do mini-SOAR no n8n (substitui o polling do workflow antigo).

- `files/custom-n8n` — integração custom do Wazuh (shebang do python
  embutido `/var/ossec/framework/python/bin/python3`). Lê o alerta
  (argv[1]) e faz POST do JSON pro `<hook_url>` (argv[3]). Modelada na
  convenção dos scripts nativos (slack/shuffle). Erros vão pro
  `/var/ossec/logs/integrations.log`.
- `files/ensure-integration.py` — insere, idempotente, o bloco
  `<integration>` no `ossec.conf` antes de `</ossec_config>`
  (name custom-n8n, hook_url, level, alert_format json).
- `tasks/main.yml` — entrega os scripts por **docker cp**, ajusta
  permissões (root:wazuh 0750), insere o bloco e dá
  **wazuh-control restart**. NÃO recria o container (recreate derruba a
  rede pentest_lab — mesmo cuidado do roles/wazuh_rules).

**Pré-requisitos:** n8n de pé e o dispatcher **publicado** (webhook
`/webhook/wazuh-alert` vivo) — senão a integração recebe 404. Manager e
n8n na mesma rede `single-node_default` (o manager alcança `http://n8n:5678`).

**Validado (2026-11-01):** brute force SSH real no linux-target → regra
5712 (nível 10) → custom-n8n postou → dispatcher roteou por `rule.groups`
(authentication_failures) → playbook Brute force → auth na API + chamada de
Active Response → Telegram. Ponta a ponta, com dado real.

**Acabamento pendente (Active Response de fato):** a API respondeu "command
not defined in configuration" — pra o AR realmente rodar falta definir o
`<command>` no ossec.conf do manager (ex.: firewall-drop no Linux; já tem
script no agente) e, pro playbook PowerShell, o script AR no agente Windows
(win-a/win-b, hoje offline). O caminho n8n→API→AR está provado.
