# Detecção de Discovery/Evasão: Caldera → auditd → Sigma → Wazuh

**Data:** 2026-10-27 · (com Claude Code)
**Escopo:** montar e validar, de ponta a ponta, a detecção de técnicas de
*discovery* e *defense evasion* em Linux no SOC lab, usando emulação de
adversário real (MITRE Caldera) como fonte de verdade.

> TL;DR — Um teste de adversário mostrou que o Wazuh só alertava sobre
> `ps`. A causa eram DUAS lacunas: **coleta** (o auditd não registrava
> os comandos) e **regra** (não havia regra elevando-os a alerta).
> Fechamos as duas: a config de auditd do **Neo23x0**
> (`roles/auditd_rules`) passou a capturar todo `execve`, e regras locais
> no Wazuh (`roles/wazuh_rules`, derivadas das regras **Sigma**)
> promovem o recon a alerta com tag MITRE. Validado com operação real do
> Caldera: `whoami` (T1033) e `cut /etc/passwd` (T1087.001), antes
> invisíveis, agora geram alerta.

---

## 1. Por que isso existe

O lab tem emulação de adversário (MITRE Caldera, `roles/caldera`) atacando
VMs-alvo monitoradas pelo Wazuh. O primeiro teste de *discovery* contra a
`caldera-target` revelou que, dos comandos executados, **só `ps` (T1057)
virava alerta**. `whoami`, `groups`, leitura de `/etc/passwd` e a limpeza
de histórico passavam totalmente em branco.

Investigando, as falhas se dividiam em **três categorias** — distinção
que guiou todo o resto do trabalho:

| Categoria | Significado | Exemplo observado |
|---|---|---|
| ✅ **Alertado** | auditd coletou **e** havia regra | `ps` → regra nativa 92604 |
| ⚠️ **Coletado, sem alerta** | auditd tinha o dado, faltava **regra** | `whoami`, `cut /etc/passwd` |
| 🕳️ **Nem coletado** | auditd **não** registrou o evento | `> ~/.bash_history` (builtin de shell) |

Ou seja: parte era lacuna de **detecção** (regra), parte era lacuna de
**coleta** (telemetria). Precisávamos atacar as duas.

---

## 2. A cadeia de detecção (como tudo se conecta)

```
┌─────────────┐   Sandcat     ┌──────────────┐  execve   ┌──────────┐
│   Caldera    │──agente────▶ │ caldera-target│─────────▶│  auditd  │
│ (adversário) │   beacon      │  (VM Debian)  │           │ Neo23x0  │
└─────────────┘               └──────────────┘           └────┬─────┘
                                                               │ /var/log/audit/audit.log
                                                               ▼
┌──────────┐   índice    ┌──────────────┐  regras    ┌──────────────┐
│ Grafana  │◀──wazuh-──── │   indexer    │◀──locais── │ Wazuh manager │◀── agente Wazuh
│ wazuh-html│  alerts-*   │ (OpenSearch) │  100300+   │ (analysisd)   │    (na VM)
└──────────┘             └──────────────┘            └──────────────┘
```

Cada elo foi exercitado e confirmado neste trabalho.

---

## 3. Coleta — auditd do Neo23x0 (`roles/auditd_rules`)

O auditd default das VMs era mínimo: só alguns `execve` apareciam. A
config **Best Practice do Neo23x0** (Nextron Systems,
`github.com/Neo23x0/auditd`) resolve isso — e não por acaso: é a config
que as regras **Sigma de auditd** assumem como base.

**O que a role faz** (`roles/auditd_rules`):
- Renderiza `templates/audit.rules.j2` (o upstream do Neo23x0 com duas
  edições Jinja: `auid>=UID_MIN` detectado do host, e imutabilidade
  condicional) em `/etc/audit/rules.d/audit.rules`.
- Remove outros `*.rules` conflitantes (toggle `auditd_rules_purge_others`)
  pra que o Neo23x0 seja a fonte autoritativa.
- Recarrega com `augenrules --load` (handler) — **sem reboot**.

**Ganho principal:** captura de TODO `execve`/`execveat` (chave
`process_creation`). Confirmado na `caldera-target` — o comando completo
aparece no log:

```
type=EXECVE ... a0="cut" a1="-d:" a2="-f1" a3="/etc/passwd"
```

**Toggles importantes** (`defaults/main.yml`):
- `auditd_rules_execve_user_only` — quando `true`, filtra execve por
  `auid>=UID_MIN` (só usuário humano). **Ligado no laptop** (é host
  Docker; captura total afogaria o Wazuh com o exec dos containers),
  **desligado nas VMs** (num alvo de pentest o atacante pode ser qualquer
  uid, queremos tudo).
- `auditd_rules_immutable` — `-e 2`. `false` no lab pra iterar sem reboot.

**Cross-distro:** instala via `ansible.builtin.package` — pacote `auditd`
no Debian (VMs), `audit` no Arch/CachyOS (laptop).

**Aplicado em:** `caldera-target` ✅, `linux-target` ✅.
**Pendente:** laptop (`local`) — exige `-K` (sudo com senha), rodar manualmente
quando quiser: `ansible-playbook site.yml --tags auditd_rules --limit local -K`.

---

## 4. As regras Sigma (SigmaHQ) e por que o sigWah NÃO serviu

**SigmaHQ** (`github.com/SigmaHQ/sigma`, clonado em `~/soc-lab/sigma`) é o
repositório comunitário de regras de detecção genéricas (~3160 regras,
211 Linux). Cruzamos cada TTP observado com a regra Sigma correspondente:

| Técnica | Regra Sigma | Encaixe na nossa telemetria |
|---|---|---|
| T1033 `whoami` | `auditd/execve/lnx_auditd_user_discovery` | ✅ **1:1** (logsource auditd, `type:EXECVE`, `a0 ∈ {whoami,id,...}`) |
| T1057 `ps` | `auditd/syscall/..._sysinfo_syscall` | ❌ é do syscall `sysinfo`, não `ps`; Wazuh já cobre com a 92604 |
| T1070.003 limpar histórico | `builtin/lnx_shell_clear_cmd_history` | ⚠️ não cobre o `>` puro, e `unset HISTFILE` está comentado |
| T1087.001 `/etc/passwd` | `process_creation/..._local_account` | ⚠️ cobre cat/head/tail… mas **não `cut`** (que o Caldera usou) |
| T1069.001 `groups` | `process_creation/..._local_groups` | ✅ lógica casa (mas em logsource process_creation) |
| T1016 / T1018 | `process_creation/..._network`/`_remote_system` | ✅ lógica casa (process_creation) |

**Duas fontes de log**, só uma encaixa direto no nosso pipeline:
- 🟢 `service: auditd` (campos `type`, `a0`) = exatamente o que a VM manda.
- 🟡 `category: process_creation` (campos `Image`/`CommandLine`) = esquema
  **Sysmon-for-Linux**, que **não temos** — exige tradução de campos.

### sigWah (`github.com/SanWieb/sigWah`) — avaliado, descartado pro Linux

O conversor Sigma→Wazuh que cogitamos é **hardcoded para Windows/Sysmon**:
toda regra gerada leva `<if_group>sysmon_event1</if_group>` e mapeia
campos pra `win.eventdata.*`; a lista de campos conhecidos é 100% Windows.
Pras nossas regras de auditd ele produziria XML pra reescrever do zero.

> **Decisão:** escrever as regras à mão, mapeando o decoder de auditd do
> Wazuh (campos `audit.execve.aN`), usando a regra nativa **92604** como
> gabarito. O sigWah **continua útil** pro alvo Windows do pentest_lab —
> quando chegarmos nas regras Sysmon, ele converte direto.

---

## 5. Detecção — regras locais do Wazuh (`roles/wazuh_rules`)

A role versiona o `local_rules.xml` do manager e aplica com **docker cp +
`wazuh-control restart` interno** — nunca recriando o container (um
recreate derruba a conexão do manager com a rede `pentest_lab`; ver
seção 7). Gate de segurança: `wazuh-analysisd -t` testa a config antes de
recarregar; se o XML estiver inválido, o play aborta sem aplicar.

Regras (grupo `audit_detections`, padrão `if_group audit` +
`audit.execve.aN` em pcre2 + `<mitre>`):

| ID | Nível | Técnica | O que detecta |
|---|---|---|---|
| 100300 | 6 | T1033 | `whoami`/`id`/`hostname`/`uname`/`users`/`who`/`w`/`last` |
| 100301 | 6 | T1069.001 | comando `groups` |
| 100302 | 6 | T1069.001 | leitura de `/etc/group` com cat/head/tail/… |
| 100303 | 6 | T1087.001 | leitura de `/etc/passwd\|shadow` (**inclui `cut`**) |
| 100304 | 3 | T1016 | `ip`/`ss`/`netstat`/`ifconfig`/… (fidelidade baixa) |
| 100305 | 6 | T1018 | `arp` |
| 100306 | 10 | T1070.003 | `rm`/`shred`/`truncate`/`ln` em `*_history` |

> O `ps` (T1057) **não** foi reimplementado — a regra nativa 92604 já
> cobre.

**Deploy:** `ansible-playbook site.yml --tags wazuh_rules` (play `local`,
**sem `-K`** — usa o grupo docker, sem become).

---

## 6. Validação ponta a ponta (teste real, não teórico)

### Nível de regra — `wazuh-logtest` contra eventos auditd reais da VM

| Regra | Evento | Resultado |
|---|---|---|
| 100300 | `type=EXECVE a0="whoami"` | ✅ nível 6, MITRE T1033 |
| 100303 | `a0="cut" … a3="/etc/passwd"` | ✅ nível 6, MITRE T1087.001 |
| 100301 | `a0="groups"` | ✅ nível 6, MITRE T1069.001 |

### Ponta a ponta — operação Caldera `validacao-regras-100300`

Adversário **Discovery**, grupo `red`, via API. Comandos executados:
`whoami` (T1033), `cut -d: -f1 /etc/passwd` (T1087.001), `ps aux` (T1057).
Correlação no índice `wazuh-alerts-*` após a operação:

| Regra | Técnica | Hits | Observação |
|---|---|---|---|
| **100300** | T1033 | 2× | **NOVA** — antes invisível |
| **100303** | T1087.001 | 1× | **NOVA** — Sigma original não cobria `cut` |
| 92604 | T1057 | 3× | nativa, já funcionava |

### Bateria completa (todos os comandos, direto na VM)

Depois, uma bateria exercitando TODA regra (não só o que o Discovery toca)
e o gap de propósito. Correlação no índice:

| Regra | Técnica | Hits | Disparou com |
|---|---|---|---|
| 100300 | T1033 | 8× | whoami, id, hostname, uname, w, last |
| 100301 | T1069.001 | 1× | `groups` |
| 100302 | T1069.001 | 2× | leitura de `/etc/group` |
| 100303 | T1087.001 | 4× | `/etc/passwd` via cut, cat, grep, awk |
| 100304 | T1016 | 3× | `ip addr`, `ss`, `ip route` |
| 100306 | T1070.003 | 4× | `rm`/`truncate` em `*_history` |
| 100305 | T1018 | 0× | `arp` ausente na VM (net-tools não instalado) |

**Gap confirmado ao vivo:** o `> ~/.bash_history` (redirecionamento) NÃO
gerou alerta — builtin de shell, sem execve. Os 4× da 100306 vieram do
`rm`/`truncate`, não do `>`.

**Conclusão:** o recon que antes passava em branco (`whoami`, leitura de
`/etc/passwd`) agora gera alerta com a técnica MITRE correta. No dashboard
`wazuh-html` do Grafana aparecem em tom neutro (nível ≤ 10, abaixo do
limiar de cor ≥ 12) — comportamento correto: discovery não é crítico.

---

## 7. Lacunas conhecidas e pegadinhas

- 🕳️ **T1070.003 via `> ~/.bash_history`** (o que o Caldera realmente fez)
  é **builtin de shell**, não gera `execve` — nenhuma regra o pega. As
  variantes `rm`/`shred`/`truncate`/`ln` já são detectadas (100306).
  **Fechar exige uma watch de auditoria no arquivo de histórico**
  (`-w /home/*/.bash_history -p wa`) — TODO em `roles/auditd_rules`.
- ⚠️ **Nunca recriar o container do Wazuh manager.** Um recreate faz o
  manager perder a conexão com a rede `pentest_lab` (fica só na
  `single-node_default`) e **todos** os agentes das VMs ficam
  Disconnected silenciosamente. Reconectar: `ansible-playbook site.yml
  --tags pentest_network -K`. Por isso `roles/wazuh_rules` usa
  `wazuh-control restart` interno, não recreate.
- ⚠️ **Volume de coleta:** captura total de `execve` é verbosa. Nas VMs de
  lab tranquilo; no laptop usamos `auditd_rules_execve_user_only: true`.
- ⚠️ **auditd pode ficar `enabled 0` silenciosamente** (detecção morre sem
  aviso). Visto uma vez na caldera-target. Diagnóstico: `auditctl -s`
  (procurar `enabled`). Correção imediata: `auditctl -e 1`. Um
  `augenrules --load` normal mantém `enabled 1` (não recorre), mas vale
  checar o `-s` quando um teste "não aparece no Wazuh" e o pipeline parece
  ok. O `local_rules.xml` não ajuda aqui — é estado do kernel na VM.
- ℹ️ **Regras SELinux no Neo23x0** (`subj_type=crond_t`) são inválidas no
  Debian/AppArmor e no CachyOS — geram `audit rule ... is invalid` no
  dmesg. Ficam atrás de `auditd_rules_selinux` (default false); o `-i` no
  topo do ruleset impede que abortem a carga de qualquer forma.
- ⚠️ **Perfis do Caldera são Windows por padrão.** Pra alvo Linux use
  **Discovery** ou **Nosy Neighbor** (têm abilities com executor `sh`).
  O `Enumerator`, por exemplo, é 100% Windows e não despacha nada.

---

## 8. Como operar

**Rodar um teste de adversário (API):**
```bash
KEY=$(cat ~/soc-lab/caldera/secrets/api_key_red)
curl -s -X POST -H "KEY: $KEY" -H 'Content-Type: application/json' \
  http://localhost:8888/api/v2/operations -d '{
    "name":"meu-teste","group":"red","auto_close":true,"state":"running",
    "adversary":{"adversary_id":"0f4c3c67-845e-49a0-927e-90ed33c044e0"},
    "planner":{"id":"aaa7c857-37a0-4c4a-85f7-4e9f7f30e31a"},
    "source":{"id":"ed32b9c3-9593-4c33-b0db-e2007315096b"}}'
```
(ou pela UI em `http://localhost:8888`, login `red`). Há também
`~/soc-lab/caldera/run-discovery-test.sh`.

**Ver no Wazuh** (atenção à JANELA DE TEMPO — cobrir o horário do teste):
```
agent.name: caldera-target and rule.id: (100300 OR 100301 OR 100303 OR 92604)
```

**Aplicar as roles:**
```bash
ansible-playbook site.yml --tags auditd_rules --limit caldera-target   # VM (sem -K)
ansible-playbook site.yml --tags auditd_rules --limit linux-target     # VM (sem -K)
ansible-playbook site.yml --tags auditd_rules --limit local -K         # laptop (com -K)
ansible-playbook site.yml --tags wazuh_rules                           # regras (sem -K)
```

---

## 9. Pendências / próximos passos

- [x] Validar 100300-100304 e 100306 end-to-end (bateria 2026-10-28).
- [ ] Aplicar `auditd_rules` no **laptop** (`--limit local -K`).
- [ ] **Watch de histórico** no auditd pra fechar a T1070.003 `>`.
- [ ] Instalar `net-tools` na VM (ou trocar a regra 100305 pra `ip neigh`)
      pra validar T1018 — hoje `arp` não existe no alvo.
- [ ] Alvo **Windows**: converter regras Sigma de Sysmon com o **sigWah**.
- [ ] Monitorar `auditctl -s enabled` (healthcheck) pra pegar um
      `enabled 0` silencioso antes que mate a detecção.
- [ ] Limpar operações antigas travadas em `running` no Caldera.

---

## 10. Referências

- Repos locais: `~/soc-lab/sigma` (SigmaHQ), `~/soc-lab/sigwah` (sigWah),
  `~/soc-lab/caldera` (Caldera).
- Roles: `roles/auditd_rules`, `roles/wazuh_rules`, `roles/caldera`,
  `roles/caldera_target` (cada uma com seu `CHANGELOG.md`).
- Neo23x0 auditd: https://github.com/Neo23x0/auditd
- SigmaHQ: https://github.com/SigmaHQ/sigma
- sigWah: https://github.com/SanWieb/sigWah
- Regra nativa gabarito: `0850-audit_rules.xml` (92604) no manager.
