# Changelog — roles/grafana

## 2026-10-31 — Dashboard "SOC Overview" (dados reais)

Novo dashboard provisionado (`files/dashboards/soc-overview.json`),
painéis **nativos** (stat/timeseries/bargauge/table — sem plugin), queries
reais no datasource `Wazuh - OpenSearch` via variável `${ds}`. Filosofia de
cor: cromo neutro, cor só por **threshold de severidade**
(`rule.level` ≤6 neutro, ≥7 âmbar, ≥12 vermelho).

Painéis: Eventos(24h), Atenção(≥7), Críticos(≥12), Agentes ativos
(cardinality), Alertas ao longo do tempo, Top regras, Regras de atenção
(tabela com `rule.level` colorido por threshold).

**Gotcha importante (datasource OpenSearch):** `count` com `bucketAggs`
vazio dá **HTTP 400** — o datasource exige um bucket. Então os stats de
contagem usam `date_histogram` + reduce `sum` (total da janela), e "Agentes
ativos" usa `cardinality` num `date_histogram` de intervalo `1y` (1 bucket
= distinto global) com reduce `lastNotNull`. Todas as 7 queries validadas
via `/api/ds/query` (560 eventos, 60 atenção, 0 críticos, 3 agentes).

## 2026-10-29 — Reconciliação com a realidade (laptop) + edge/SSO

O role tinha derivado pra outra máquina, mas o Grafana **roda neste
laptop**, na rede do stack Wazuh. Reconciliado pra refletir a realidade
e, de quebra, ganhou a integração do edge (proxy + Authelia OIDC):

- **Volta pro play `local`** no site.yml. O DNS `grafana.lab` aponta pro
  laptop, via reverse_proxy em `https://grafana.lab:8443` (a 443 é do
  dashboard do Wazuh).
- **Datasource Wazuh reconciliado**: `wazuh_indexer_url` volta pra
  `https://wazuh.indexer:9200` (nome de container na rede
  `single-node_default`), não um IP de LAN (`wazuh_manager_ip`, que nem
  existe no play local).
- **Duas redes** no compose: `wazuh` (single-node_default, pro datasource
  alcançar o indexer) **+** `edge` (pro reverse_proxy falar com
  grafana:3000). Container pode estar nas duas.
- **SSO OIDC** via `generic_oauth` apontando pro Authelia
  (`https://auth.lab:8443/api/oidc/*`); papel por grupo (admins→Admin,
  editors→Editor, resto→Viewer); `TLS_SKIP_VERIFY` só no back-channel
  (cert autoassinado). `extra_hosts` resolve `auth.lab` → proxy:8443.
- **Tag de imagem fixável** (`grafana_image_tag`, default ainda `latest`
  pra não trocar versão sem querer) — fixar é pré-requisito da
  estabilidade do restyle CSS (classes efêmeras do Emotion).
- `prometheus_port` virou default do role, pro datasource Prometheus
  (via `host.docker.internal`, já que `roles/prometheus` roda no mesmo
  laptop em `network_mode: host`).

**Toggles seguros:** `grafana_oauth_auto_login` e
`grafana_disable_login_form` começam **false** (login local do Grafana
segue disponível enquanto valida o OIDC — evita lockout); viram true
depois, pra senha única sem tela de login.

**Atenção:** aplicar **recria o container** do Grafana (env/redes novas).
Os dados (dashboards, datasources, plugins extras) persistem no volume
`grafana_data`. Recria mantendo-o nas redes `single-node_default` + `edge`.
