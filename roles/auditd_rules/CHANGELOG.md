# Changelog — roles/auditd_rules

## 2026-10-27 — Criação

Deploy da configuração do auditd baseada no **Neo23x0/auditd** (Best
Practice Configuration, Nextron Systems) nas VMs-alvo do SOC lab.

**Porquê:** a validação das regras Sigma de auditd (SigmaHQ) mostrou que
elas assumem essa config como base. O auditd mínimo das VMs só capturava
`execve` de alguns binários — `whoami`, `cut`, `groups`, limpeza de
histórico etc. passavam em branco (lacuna de coleta). O ruleset do
Neo23x0 captura TODO `execve`/`execveat` (chave `process_creation`) e
adiciona watches (`/etc/passwd`, `/etc/group`, time, módulos, rede…),
alinhando a telemetria ao que o Sigma espera.

**Como:** `templates/audit.rules.j2` é o upstream com duas edições Jinja:
`auid>=1000` → `auid>={{ auditd_uid_min }}` (detectado do
`/etc/login.defs` do host) e o bloco final de imutabilidade condicional
(`-e 1` mutável no lab / `-e 2` imutável se `auditd_rules_immutable`).
Renderiza em `/etc/audit/rules.d/audit.rules`, remove outras `*.rules`
conflitantes e recarrega com `augenrules --load` (handler). Sem reboot.

## 2026-10-27 — Cross-distro + toggles

- Instalação via `ansible.builtin.package` (não mais `apt`): pacote
  `auditd` no Debian, `audit` no Arch/CachyOS — pra rodar também no play
  `local` (laptop CachyOS).
- `auditd_rules_purge_others` (default true): torna o purge de outros
  `*.rules` opcional.
- `auditd_rules_execve_user_only` (default false): quando true, a captura
  de execve ganha `-F auid>=UID_MIN -F auid!=unset`, restringindo a
  comandos de usuário humano. Ligado no laptop (host Docker — senão o
  exec dos containers afoga o Wazuh); desligado nas VMs-alvo (captura
  total, o atacante pode ser qualquer uid).
- Aplicada em `linux-target` além da `caldera-target`.

## 2026-10-28 — Guard SELinux + validação

- Regras `subj_type=crond_t` (SELinux) agora atrás de
  `auditd_rules_selinux` (default false): no Debian/AppArmor e no CachyOS
  elas só geram `audit rule ... is invalid` no dmesg. Reaplicado nas duas
  VMs (205 -> 203 regras).
- Validação end-to-end (bateria direto na VM → indexer): regras do Wazuh
  100300/100301/100302/100303/100304/100306 dispararam; 100305 (arp) não
  (net-tools ausente). Gap T1070.003 via `>` confirmado (sem execve).
- **GOTCHA:** flagrado uma vez o auditd com `enabled 0` (kernel audit
  desligado) na caldera-target — a detecção morre em silêncio. `auditctl
  -e 1` restaura; um `augenrules --load` normal mantém enabled 1 (não
  recorre). Checar `auditctl -s` quando um teste não aparecer no Wazuh.

**Notas:**
- Default mutável (`-e 1`) de propósito, pra iterar regras sem reiniciar.
- Os watches de `/etc/passwd`/`/etc/group` são `-p wa` (escrita/atributo)
  — pegam *adulteração*, não leitura; a leitura de recon (`cut`/`cat`
  do passwd) é pega pela captura de `execve`.
- Não inclui a regra de syscall `sysinfo` (a regra Sigma T1057 que a usa
  traz o `-a ... -S sysinfo` necessário na própria `definition`; adicionar
  se quisermos aquela detecção específica).
