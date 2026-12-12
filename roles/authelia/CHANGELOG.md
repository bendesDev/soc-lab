# Changelog — roles/authelia

## 2026-10-29 — Criação (SSO OIDC pro Grafana)

Provedor de identidade **Authelia** (4.38.17, fixo) **neste laptop**
(mesma máquina do Grafana), pra resolver o
problema da "senha única": o Grafana passa a autenticar VIA Authelia
(OIDC), em vez do Authelia ser um segundo portão na frente do login
próprio do Grafana. Uma senha (+ MFA opcional do Authelia), RBAC por
grupos.

**Arquitetura:** Authelia não publica porta — só o `reverse_proxy` (na
rede Docker `edge`, criada por esta role) o alcança em
`http://authelia:9091`; o proxy expõe `https://auth.lab:8443` (a 443 do
laptop é do dashboard do Wazuh). O Grafana usa `generic_oauth` apontando
pro Authelia (ver roles/grafana e roles/reverse_proxy).

**Decisões:**
- **Versão fixa** de propósito — o schema de config muda entre minors.
  A role roda `authelia validate-config` a cada apply (task dedicada):
  erro de schema estoura no apply, não em runtime.
- **Chave do emissor OIDC auto-gerada** (RSA 2048, `config/oidc.issuer.key`,
  fora do git, 0600). Apagar invalida os tokens já emitidos.
- **Backend de usuários em arquivo** (`users_database.yml`), hashes
  argon2id vindos de `vars/main.yml` (gitignored). Texto puro da senha
  nunca passa pelo git nem pelo chat.
- Segredo do cliente Grafana guardado como **hash pbkdf2** no Authelia e
  em **texto** no Grafana (dois campos do mesmo segredo, ver vars.example).
- `access_control` default `deny`; regra do Grafana `one_factor` (trocar
  pra `two_factor` após configurar MFA no portal). `auth.lab` em bypass
  (o próprio portal).
- `token_endpoint_auth_method: client_secret_basic`. Se o primeiro login
  falhar na troca de token, alinhar com o Grafana (basic vs. post nos
  dois lados).

**Pendente no primeiro apply (feito pelo labuser):**
- Preencher `vars/main.yml` (4 segredos + cliente Grafana + usuário).
- Aplicar: `ansible-playbook site.yml --tags edge --limit local -K`.
- A notificação (reset de senha) vai pra `config/notification.txt` (sem
  SMTP no lab).
