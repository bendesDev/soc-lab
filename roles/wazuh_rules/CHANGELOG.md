# Changelog — roles/wazuh_rules

## 2026-10-27 — Criação

Versiona o `local_rules.xml` do Wazuh manager e aplica sem recriar o
container (docker cp + `wazuh-control restart` interno, preservando a
rede pentest_lab).

**Conteúdo inicial:** detecções de *discovery* e *defense evasion* em
Linux, derivadas das regras Sigma de auditd (SigmaHQ, clonado em
`~/soc-lab/sigma`) e validadas contra os TTPs reais do MITRE Caldera na
`caldera-target`. Dependem da telemetria do auditd Neo23x0
(`roles/auditd_rules`). Espelham o grupo nativo `audit_detections`
(if_group audit + pcre2 em `audit.execve.aN` + `<mitre>`), IDs 100300+:

- 100300 — T1033 System Owner/User Discovery (whoami/id/...); encaixe 1:1
  com a regra Sigma `lnx_auditd_user_discovery`.
- 100301/100302 — T1069.001 Local Groups (comando `groups` / leitura de
  `/etc/group`).
- 100303 — T1087.001 Local Account (`/etc/passwd|shadow`), **incluindo
  `cut`**, que a regra Sigma original não cobria e o Caldera usou.
- 100304 — T1016 System Network Config (nível 3, baixa fidelidade).
- 100305 — T1018 Remote System Discovery (`arp`).
- 100306 — T1070.003 Clear Command History (rm/shred/truncate/ln em
  *_history). Cobertura PARCIAL: a variante `> ~/.bash_history` é builtin
  de shell, não gera execve — fechar exige watch de auditoria no arquivo
  de histórico (TODO em `roles/auditd_rules`).

O `ps` (T1057) já é coberto nativamente pela regra 92604 — não repetido.

**Deploy:** `ansible-playbook site.yml --tags wazuh_rules` (play `local`,
sem `-K`: usa o grupo docker, sem become). O gate `wazuh-analysisd -t`
aborta antes de recarregar se o XML estiver inválido.
