# Roadmap

Histórico de decisões e pendências do lab SOC (laptop + `pentest_lab`).
Três categorias: **corrigir** (algo está errado ou incompleto de um jeito
que importa), **melhorar** (funciona, mas dá pra deixar melhor), e
**futuro** (ideias já discutidas, de propósito adiadas).

## Corrigir

- [ ] **Sysmon/auditd + agente Wazuh dentro das VMs do `pentest_lab`** — as
  VMs (`win-a`, `win-b`, `linux-target`) aparecem **desconectadas** no
  Wazuh (`agent_control -l` confirma). Rodar o Atomic Red Team só faz
  sentido depois disso.

## Melhorar

- [x] **Grafana com Prometheus + SMART** — **resolvido**: `roles/prometheus`/
  `roles/node_exporter` já existiam prontos mas nunca rodados; nova
  `roles/smartctl_exporter` cobre saúde SMART (faltava, node_exporter só
  dá espaço livre/usado); dois dashboards do grafana.com provisionados
  (Node Exporter Full + smartctl_exporter). Confirmado com dado real: os
  targets do Prometheus em `up`, query pelo proxy do Grafana devolvendo o
  hostname. Detalhes/gotcha do `${DS_PROMETHEUS}` no `CHANGELOG.md`.

## Futuro (discutido, de propósito adiado)

- [ ] **Ingestão de log de firewall/rede externo real**: hardware já tem
  regra de firewall preparada e decoders no Wazuh testados ponta a ponta
  — falta só o comando no próprio equipamento (`config log syslogd
  setting...`, documentado em `docs/OPERATIONS.md`).
- [ ] **Roadmap do lab SOC** (`roles/soc_lab`, já documentado em
  `docs/OPERATIONS.md`): SOAR (Shuffle/DFIR-IRIS), threat intel
  (MISP/VirusTotal), Velociraptor — nada disso começou ainda.

## O que já está saudável (não mexer)

SOC lab da máquina principal (Wazuh + Grafana + Kali) de pé; mini-SOAR
(n8n) roteando alertas por MITRE/severidade pro Telegram e disparando
Active Response via API; Caldera + alvo dedicado funcionando ponta a
ponta (ver `docs/deteccao-discovery-caldera.md`).
