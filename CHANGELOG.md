# Changelog

Registro cronológico do que foi feito nesta máquina e por quê.

## 2026-10-29 — White-label + SSO do Grafana (roles/authelia, reverse_proxy, grafana)

Fundação do projeto de reestilização completa do Grafana com identidade
da empresa + login único. **No laptop** (onde o Grafana realmente roda —
um registro DNS antigo que apontava grafana.lab pra outro host estava
defasado). Três roles novas/ajustadas no play `local`:

- **roles/authelia** (nova): Authelia 4.38.17 como provedor **OIDC**. O
  Grafana passa a autenticar VIA Authelia (`generic_oauth`), não mais ter
  o Authelia como 2º portão — resolve o problema das "duas senhas". Cria
  a rede Docker `edge`. Auto-valida a config (`validate-config`) no apply.
- **roles/reverse_proxy** (nova): nginx no edge — TLS autoassinado,
  roteia `grafana.lab`/`auth.lab` em **https://…:8443** (a 443 é do
  dashboard do Wazuh), e **injeta `/brand/custom.css` via `sub_filter`**
  (mecanismo do restyle, sem fork). Assets versionados em `files/brand/`.
- **roles/grafana** (ajuste + reconciliação): reconciliado pra bater com
  o Grafana real do laptop (rede `single-node_default`, datasource
  `wazuh.indexer:9200`) **+** rede `edge` + `generic_oauth` + `root_url`
  https + `extra_hosts` pro back-channel OIDC + **tag fixável**. Voltou
  pro play `local`.
- **roles/dns**: registros `grafana.lab` e `auth.lab` → laptop.

**Verdade sobre manutenção (pesquisado):** white-label oficial é só
Enterprise; no OSS o restyle é CSS injetado, e a UI usa classes efêmeras
do Emotion (`.css-hash`, "zero garantia de estabilidade entre builds" —
mantenedor do Grafana). Por isso: tag fixa + mirar `data-testid`/`aria`/
estrutura + CSS num arquivo versionado. O upgrade é o único evento que
pode quebrar o brand — vira passo deliberado de revalidação.

**Toggles seguros:** `grafana_oauth_auto_login`/`grafana_disable_login_form`
começam **false** (evita lockout enquanto valida o OIDC); viram true
depois pra senha única sem tela de login.

**Pendente (primeiro apply):** preencher os segredos
(`vars/main.yml` de authelia + grafana), rodar
`ansible-playbook site.yml --tags dns,edge,grafana --limit local -K`,
aceitar o cert, validar o fluxo OIDC em https://grafana.lab:8443, então
ligar os toggles. Recria o container do Grafana (dados persistem no
volume). Portas 80 e 8443 do laptop precisam estar livres.

## 2026-10-27 — Detecção de discovery/evasão no Wazuh (roles/wazuh_rules)

Nova role `wazuh_rules`: versiona o `local_rules.xml` do manager e aplica
via docker cp + `wazuh-control restart` interno (sem recriar o container,
pra preservar a rede pentest_lab). Gate `wazuh-analysisd -t` antes de
recarregar.

Regras 100300-100306 (discovery + defense evasion em Linux), derivadas das
regras Sigma de auditd e validadas com `wazuh-logtest` contra eventos
reais: T1033 whoami ✅, T1087.001 `cut /etc/passwd` ✅ (a Sigma original
não cobria `cut`), T1069.001 groups ✅, mais T1016/T1018/T1070.003.

**sigWah NÃO serve pro Linux:** avaliado (`~/soc-lab/sigwah`), é
hardcoded pra Windows/Sysmon (`if_group sysmon_event1`, campos
`win.eventdata.*`). Serve pro alvo Windows do pentest_lab, não pras
regras de auditd — estas foram escritas à mão mapeando o decoder auditd
do Wazuh (campos `audit.execve.aN`, gabarito: regra nativa 92604).

## 2026-10-27 — auditd Neo23x0 nas VMs-alvo (roles/auditd_rules)

Nova role `auditd_rules`: deploy da config do auditd do **Neo23x0**
(Nextron Best Practice) nas VMs-alvo (plays `linux_targets` e
`caldera_targets`). Motivada pela validação das regras Sigma de auditd
(SigmaHQ clonado em `~/soc-lab/sigma`): elas assumem essa config. O
auditd mínimo das VMs só pegava alguns `execve`; agora captura TODO
`execve`/`execveat` (chave `process_creation`) + watches. Aplicada na
`caldera-target`: confirmado que `whoami`/`groups`/`cut /etc/passwd` são
capturados com a linha de comando completa (fecha a lacuna de COLETA
que o teste do Caldera expôs). Removeu um `hardening.rules` pré-existente
(Neo23x0 é superset e vira a fonte autoritativa). Falta a camada de
DETECÇÃO: portar/ajustar as regras Sigma pro ruleset do Wazuh. Ver
`roles/auditd_rules/CHANGELOG.md`.

## 2026-10-27 — Fix: login do Caldera com senha só-números

**Sintoma:** clicar em "Log in" na UI do Caldera não fazia nada (redirect
silencioso pra `/`, de volta à tela de login); nenhuma senha funcionava.

**Causa:** senhas red/blue de 6 dígitos renderizavam SEM aspas no
`conf/local.yml`, então o YAML as carregava como `int`. O login do Caldera
(`DefaultLoginHandler._check_credentials`) faz `user.password == password`
e o lado do form chega sempre como `str` — `123456` (int) nunca casa com
`"123456"` (str). Falha silenciosa: `handle_login` só faz `raise
HTTPFound('/')` quando não verifica, sem Set-Cookie.

**Fix:** `roles/caldera/templates/local.yml.j2` passa as senhas por
`| to_json` → sempre string (e seguro para caractere especial). Container
em produção corrigido na hora (aspas no `local.yml` do host + restart).
Reaplicar com `ansible-playbook site.yml --tags caldera` re-renderiza certo.

## 2026-10-26 — MITRE Caldera + VM-alvo

**Emulação de adversário no SOC lab.** `roles/caldera` (laptop, play
`local`) e `roles/caldera_target` (VM, novo grupo `caldera_targets`).

- `roles/caldera`: servidor Caldera **5.3.0** em Docker, construído
  localmente do fonte `apache/caldera` (tag fixada; >= 5.1.0 por causa
  da CVE-2025-27364/RCE — o GHCR deles pode estar velho). Entra na rede
  `pentest_lab` com IP fixo `10.10.99.7` (os agentes falam com ele aí),
  UI/contato HTTP publicados na `:8888` do laptop, mais portas de
  contato TCP/UDP/websocket/DNS. Config por `conf/local.yml` renderizado
  (o entrypoint usa `--environment local` por padrão): senhas red/blue
  em `vars/main.yml` (gitignored); `encryption_key`/`crypt_salt`/
  api_keys gerados uma vez via lookup `password` e persistidos em
  `{{ caldera_dir }}/secrets/` fora do git (trocar = invalida os dados
  cifrados). `data/` em volume nomeado. Sem `become` — aplica sem `-K`.
- `roles/caldera_target`: VM Debian 12 cloud-init `caldera-target` em
  `10.10.99.21` (VNC 5921), molde do `linux_target` mas separada (o
  linux-target é alvo do Atomic Red Team; esta é do Caldera, pra não
  misturar). Recebe só o agente Wazuh (quem ataca é o Caldera), então
  os TTPs caem no Wazuh → dashboard `wazuh-html`. Desligada por padrão.
- `site.yml`: `caldera` no play `local` (após `soc_lab`);
  `caldera_target` no play das VMs; novo play aplicando
  `wazuh_agent_linux` ao grupo `caldera_targets`.
- `inventory/hosts.ini`: grupo `[caldera_targets]`.
- `roles/dns`: registro `caldera.lab` → laptop. Precisa de `--tags dns`.

Aplicado e no ar: servidor Caldera (http://localhost:8888 e
10.10.99.7:8888 na pentest_lab) e VM `caldera-target` (10.10.99.21) com
agente Wazuh **Active** — TTPs já caem no dashboard wazuh-html. O agente
Sandcat é entregue pela UI do Caldera no alvo (fluxo normal da ferramenta).

Dois bugs corrigidos durante o apply:
- `caldera_target`: o download da imagem base do Debian agora é guardado
  por `stat` (`when: not exists`). A base é compartilhada com o
  linux_target e, depois do primeiro uso, o libvirt a chowna pra
  libvirt-qemu — o get_url sem guard tentava reescrevê-la e quebrava
  ("not writable"). O linux_target tem o mesmo bug latente (só aparece
  ao criar uma 2ª VM); não mexi nele, mas fica o registro.
- `caldera`: o build da imagem passou a disparar só quando a imagem não
  existe (a tag embute a versão). Antes disparava também por "clone
  changed", e o git module reporta changed num clone raso a cada apply —
  rebuild de 6 GB à toa.

**Achado que afeta o lab inteiro (não só o Caldera):** o manager do
Wazuh estava fora da rede `pentest_lab` (só na `single-node_default`).
Toda vez que o stack do Wazuh é recriado, o manager perde a conexão com
a pentest_lab que a role `pentest_network` cria — e aí nenhum agente das
VMs (linux-target, caldera-target) alcança o manager em 10.10.99.6.
Reconectado na mão (`docker network connect --ip 10.10.99.6 pentest_lab
single-node-wazuh.manager-1`, = o que a role faz). Reaplicar
`ansible-playbook site.yml --tags pentest_network -K` depois de qualquer
recriação do stack do Wazuh.

## 2026-10-26 — Dashboard Wazuh

**Dashboard Wazuh em HTML/CSS no Grafana** (`roles/grafana`, já aplicado
à mão no Grafana do laptop copiando o JSON pra `provisioning/dashboards`).

- `roles/grafana/files/dashboards/wazuh-html.json` (uid `wazuh-html`):
  6 painéis; cada um cruza informação em vez de repetir números em cards.
  Faixa de status sem moldura ("nada pedindo atenção" ou "N alertas pedem
  atenção — último há X em <agente>: <regra>") + contexto numa linha;
  volume por severidade (legenda já com totais); padrão horário (dia da
  semana × hora); agentes por dia (rótulo com total e nº de graves);
  detecções (regra + agentes + táticas MITRE + visto por último, nível
  12+ sobe pro topo); últimos alertas. Cor **só** em nível ≥ 12 (alto
  laranja, crítico vermelho) — baixo/médio, barras e mapas de calor em
  cinza. Variáveis `ds` (oculta, datasource OpenSearch provisionado) e
  `filtro` (Lucene). Padrão: 30 dias.
- `docker-compose.yml.j2`: Business Text e Business Charts no
  `GF_INSTALL_PLUGINS` (o Text estava só no volume, instalado pela UI) e
  `GF_PANELS_DISABLE_SANITIZE_HTML=true` (já estava no container rodando,
  mas não no template — drift). No laptop, o Charts foi instalado com
  `grafana cli plugins install` + restart.
- `vars/main.yml` (gitignored): `wazuh_indexer_password` estava
  desatualizada, e o datasource provisionado respondia *Unauthorized*.
  Sincronizada com a senha real do indexer (a mesma do `INDEXER_PASSWORD`
  do container do dashboard do Wazuh).

Fica pendente: o botão "Test" do datasource "Wazuh - OpenSearch" ainda
diz "Index not found: wazuh-alerts-*" (plugin 2.34.6), mas todas as
queries (terms, date_histogram, raw data) funcionam — parece bug só do
health check. Os agentes ficaram *Disconnected* de 18/10 a 26/10
(chave do host duplicada, rejeitada pelo manager); corrigido.

## 2026-08-20

- Criado o repositório `infra` com a estrutura base de playbooks Ansible
  (`site.yml`, role `packages`).
- Instalado o pacote `ansible` via pacman.
- Adicionadas roles `docker` e `soc_lab`, e declarados `docker`
  + `docker-compose` em `pacman_packages`. Início do laboratório de
  estudo SOC:
  - `docker`: configura o `data-root` do Docker (`docker_data_root`).
  - `soc_lab`: clona `wazuh-docker` (tag `v4.14.7`) e sobe o stack
    single-node (manager + indexer + dashboard) via Docker Compose.
  - Roadmap de fases futuras (Graylog, Grafana, Shuffle/DFIR-IRIS, MISP,
    Kali+Atomic Red Team, Velociraptor) documentado no `README.md`.

## 2026-08-21

- Fix na role `docker`: `/etc/docker` não existia (pacote do Arch não cria
  o diretório), quebrando a task que escreve `daemon.json`.
- Trocada a senha padrão do Wazuh (`admin`/`SecretPassword` e a senha da
  API `wazuh-wui`) por senhas geradas aleatoriamente, seguindo o processo
  oficial (docker-compose.yml + hash via `hash.sh` + `internal_users.yml`
  + `securityadmin.sh`). Senhas não ficam no git — guardadas fora do
  repositório versionado (`docker-compose.yml` vive em `~/soc-lab`, fora
  do `infra`).
- Adicionada role `dns`: `dnsmasq` (declarado em `pacman_packages`)
  servindo o domínio local `.lab` pra rede inteira (`wazuh.lab` →
  `192.168.1.10`), mais um drop-in no `systemd-resolved`
  (`/etc/systemd/resolved.conf.d/lab.conf`) pra esta máquina rotear
  `*.lab` pro `dnsmasq` local sem afetar a resolução normal de DNS. IP
  local vem de DHCP — risco de mudar documentado no `README.md`.
- Corrigido acesso ao dashboard do Wazuh (erro 401 em `/api/check-api`):
  a troca de senha da API (`wazuh-wui`) tinha atualizado a env var e o
  manager (que resincroniza a cada boot), mas não o `wazuh.yml` do
  dashboard — arquivo estático, só lido uma vez na criação, guarda a
  senha usada pra falar com a API do manager. Atualizado
  `config/wazuh_dashboard/wazuh.yml` e reiniciado o container do
  dashboard.
- Fix na role `soc_lab`: `git clone` ganhou `update: false` — depois do
  clone inicial, arquivos do `wazuh-docker` (senhas, `wazuh.yml`) passam
  a ser editados manualmente, e o módulo `git` recusava (ou, com force,
  apagaria) essas mudanças a cada re-run do playbook.
- Fix na role `soc_lab`: task de verificar os certificados do indexer
  ganhou `become: true` — o diretório `wazuh_indexer_ssl_certs` é criado
  com `700` pelo container gerador (roda como root), ilegível pro usuário
  normal.
- Fix na role `dns`: `wazuh.lab` não resolvia mesmo com tudo `ok` no
  playbook — os handlers de restart (`dnsmasq`, `systemd-resolved`) só
  rodam no fim do play inteiro, e como a role `soc_lab` falhava logo
  depois (nos dois problemas acima), o play abortava antes de flushar os
  handlers: o `dnsmasq` chegou a subir certo (primeira ativação já lê a
  config nova), mas o `systemd-resolved` nunca foi reiniciado pra
  carregar o drop-in de roteamento do domínio `.lab`. Adicionado
  `meta: flush_handlers` no fim da role `dns`, pra não depender do resto
  do playbook terminar sem erro.
- Tentativa inicial de instalar o agente Wazuh via `.deb` + `dpkg`
  diretamente falhou (Arch não resolve dependências Debian por esse
  caminho — `libc6`, `lsb-release`, `debconf`, `adduser`, `procps` "não
  instalados", apesar dos equivalentes Arch existirem). Revertido com
  `dpkg -P wazuh-agent` e reinstalado corretamente via AUR
  (`paru -S wazuh-agent`, pacote mantido pela comunidade, mesma versão
  4.14.7 do manager).
- Corrigido bug pré-existente na role `packages`: a task de AUR chamava
  `yay`, que não está instalado nesta máquina (só `paru`). Trocado para
  `paru -S --needed --noconfirm`.
- Adicionada role `wazuh_agent`: aponta `/var/ossec/etc/ossec.conf` para
  `wazuh.lab` e garante o serviço `wazuh-agent` habilitado/rodando.
  `wazuh-agent` declarado em `aur_packages`. Agente já apareceu como
  ativo no dashboard. Fase 2 do roadmap do lab concluída.
- Adicionada role `wazuh_syslog`: listener de syslog (UDP 514) no
  manager, pra ingerir logs de um firewall real na rede local (Wazuh já traz
  decoders/regras nativas pra FortiGate/FortiOS). `ossec.conf` do manager
  fica num volume Docker nomeado (`wazuh_etc`), não em bind-mount no
  host — a role edita via `docker exec` + Python (idempotente),
  diferente do padrão `template` usado nas outras roles.
  - Testado ponta a ponta com pacote UDP simulado: decoder
    `fortigate-firewall-v6` reconheceu o log, regra `81606` ("Fortigate:
    Login failed") disparou, alerta indexado.
  - `allowed-ips` restrito a `192.168.1.0/24` — motivo real de um teste
    inicial ter falhado: pacote enviado via `127.0.0.1` chega ao manager
    como `172.18.0.1` (NAT do Docker pro localhost), fora da faixa
    permitida. Não é bug — confirma que o filtro de IP está funcionando;
    o FortiWiFi de verdade manda da rede local e passa normalmente.
  - Falta o passo manual no próprio FortiWiFi (`config log syslogd
    setting`, ver `README.md`) — não automatizável a partir daqui.
- Pré-baixadas as imagens `grafana/grafana`, `graylog/graylog:6.1` e
  `mongo:6`, adiantando a fase 3 do roadmap sem ainda decidir a
  arquitetura (aguardando decisão: Grafana direto no indexer do Wazuh
  primeiro, Graylog só quando houver fonte de log adicional pra ele).
- Decidido: Grafana primeiro (dado real disponível, zero sudo), Graylog
  fica pra quando o FortiWiFi estiver mandando log de verdade. Adicionada
  role `grafana`: container na rede Docker do stack do Wazuh
  (`single-node_default`), datasource "Wazuh - OpenSearch" provisionado
  automático contra o indexer.
  - Introduzido o padrão de segredos por role: `roles/<nome>/vars/main.yml`
    (gitignored) + `.example` versionado. `roles/grafana/vars/main.yml`
    guarda `wazuh_indexer_password` (reaproveitada da senha já trocada) e
    `grafana_admin_password` (gerada nova).
  - Dois bugs de configuração corrigidos ao testar: `jsonData.version`
    tinha que ser a versão real do OpenSearch (`2.19.5`), não `"2.11+"`
    ("No version set"); e o health-check do plugin falha com "Index not
    found" pra índice por wildcard mesmo funcionando (confirmado via
    query direta: contagem de documentos bate, 353). Detalhes no
    `README.md`.
  - Aplicado manualmente via `docker compose` (sem sudo, grupo `docker`
    já bastou) — não passou pelo `ansible-playbook site.yml -K` ainda,
    então falta confirmar idempotência na próxima rodada completa.
- Início do "shape" da fase 6 (simulação de adversário): Kali (atacante)
  + Windows 11 × 2 + VM Linux (alvos, vão rodar Atomic Red Team). Roles
  novas: `pentest_network`, `kali`, `windows_vm`, `linux_target`.
  - Decisão de rede: esta máquina só tem Wi-Fi, `macvlan` não é confiável
    nesse cenário (roteador filtra MAC spoofing) — criada rede Docker
    isolada `pentest_lab` (`10.10.99.0/24`), manager do Wazuh conectado
    nela também. Isola os alvos vulneráveis do resto da rede doméstica
    (bônus de segurança, não só contorno de limitação).
  - Decisão técnica: VM Linux alvo é uma VM de verdade (QEMU/KVM via
    `qemux/qemu`, `RAM_SIZE: 2G`), não um container Debian comum —
    `auditd` depende do subsistema de auditoria do kernel via netlink
    (system-wide), não teria visibilidade isolada/realista num container
    compartilhando o kernel do host.
  - Windows 11 × 2 via `dockurr/windows` (QEMU/KVM, instalação
    automatizada do ISO), `RAM_SIZE: 4G` cada, VNC web só em loopback
    (portas 8006/8007), RDP publicado (3389/3390).
  - Aplicado manualmente via `docker compose` (rede + 4 serviços,
    ~8GB RAM em uso no total, dentro da folga esperada). Ainda falta
    passar pelo `ansible-playbook site.yml -K` pra confirmar
    idempotência, e os passos manuais dentro de cada VM (Sysmon/auditd +
    agente Wazuh) documentados no `README.md`.

