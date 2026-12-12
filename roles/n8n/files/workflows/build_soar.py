#!/usr/bin/env python3
# Gera os workflows do mini-SOAR do n8n (foco Linux — as VMs Windows ficam
# desligadas). Fonte da verdade dos JSONs em files/workflows/.
#
# Arquitetura:
#   DISPATCHER  webhook -> normaliza -> DEDUP (Code, janela 5min) ->
#               SWITCH (MITRE/grupos, 1ª-regra-vence) -> playbook
#   Camada compartilhada: dedup (no dispatcher) + ENRIQUECIMENTO local
#     (consulta o indexer: histórico do IP em 7d) nos playbooks de IP.
#   Resposta: rede -> AR automático (firewall-drop); host -> enriquece +
#     card rico pra decisão humana (sem AR destrutivo de host no Linux).
#   Operacionais: resumo diário 8h + account-lockout (disable-account).
import json, os, sys

OUT = sys.argv[1]
# ---- ids fixos (idempotência de import) ----
DISP   = "wzDispatcherA001"
TRIAGE = "pbTriagemTG00001"
BF     = "pbBruteForceAR01"
EX     = "pbExecLinux00001"
PERS   = "pbPersist0000001"
PRIV   = "pbPrivesc0000001"
LAT    = "pbLateral0000001"
EXF    = "pbExfilC2000001"
SUMM   = "pbResumoDiario01"
LOCK   = "pbAccountLock001"

TG_CRED  = {"id": "telegramsocbotcred", "name": "Telegram (bot SOC)"}
API_CRED = {"id": "wazuhapibasiccr",   "name": "Wazuh API (wazuh-wui)"}
IDX_CRED = {"id": "wazuhindexerbasic", "name": "Wazuh Indexer (admin)"}
CHAT  = os.environ["TGCHAT"]
WZAPI = "https://wazuh.manager:55000"
WZIDX = "https://wazuh.indexer:9200"

# atalho pro alerta original (todo playbook começa no trigger do dispatcher)
A = "$('Quando chamado pelo dispatcher').item.json"


def wf(id, name, nodes, conns, active=False):
    return {"id": id, "name": name, "active": active,
            "settings": {"executionOrder": "v1", "timezone": "UTC"},
            "nodes": nodes, "connections": conns}


def nid(name):
    return name.replace(" ", "").replace("→", "").replace("/", "")[:28].ljust(8, "0")


def http(name, pos, method, url, body=None, headers=None, cred=None):
    # URL com {{ }} => campo inteiro vira expression (começa com '=').
    if "{{" in url and not url.startswith("="):
        url = "=" + url
    p = {"method": method, "url": url, "options": {"allowUnauthorizedCerts": True}}
    if cred:
        p["authentication"] = "genericCredentialType"
        p["genericAuthType"] = "httpBasicAuth"
    if headers:
        p["sendHeaders"] = True
        p["headerParameters"] = {"parameters": [{"name": k, "value": v} for k, v in headers.items()]}
    if body is not None:
        p["sendBody"] = True; p["specifyBody"] = "json"; p["jsonBody"] = body
    n = {"id": nid(name), "name": name, "type": "n8n-nodes-base.httpRequest",
         "typeVersion": 4.2, "position": pos, "parameters": p}
    if cred == "api":
        n["credentials"] = {"httpBasicAuth": API_CRED}
    elif cred == "indexer":
        n["credentials"] = {"httpBasicAuth": IDX_CRED}
    return n


def tgnode(name, pos, text):
    return {"id": nid(name), "name": name, "type": "n8n-nodes-base.telegram",
            "typeVersion": 1.2, "position": pos,
            "parameters": {"chatId": CHAT, "text": text,
                           "additionalFields": {"appendAttribution": False}},
            "credentials": {"telegramApi": TG_CRED}}


def code(name, pos, js):
    return {"id": nid(name), "name": name, "type": "n8n-nodes-base.code",
            "typeVersion": 2, "position": pos,
            "parameters": {"jsCode": js}}


def trigger(pos):
    return {"id": "pbTriggerStart0", "name": "Quando chamado pelo dispatcher",
            "type": "n8n-nodes-base.executeWorkflowTrigger", "typeVersion": 1,
            "position": pos, "parameters": {}}


def execnode(name, pos, wfid):
    return {"id": nid(name), "name": name, "type": "n8n-nodes-base.executeWorkflow",
            "typeVersion": 1.1, "position": pos,
            "parameters": {"source": "database",
                           "workflowId": {"__rl": True, "value": wfid, "mode": "id"},
                           "options": {}}}


def enrich_ip(ip_field, pos=[460, 300]):
    # Enriquecimento LOCAL (sem API externa): histórico do IP no indexer nos
    # últimos 7 dias — quantos alertas, quantas regras distintas, nível máx.
    ip = "{{ " + A + "." + ip_field + " }}"
    body = ('={ "size": 0, "query": { "bool": { "filter": ['
            ' { "term": { "data.srcip": "' + ip + '" } },'
            ' { "range": { "@timestamp": { "gte": "now-7d" } } } ] } },'
            ' "aggs": { "regras": { "cardinality": { "field": "rule.id" } },'
            ' "maxlvl": { "max": { "field": "rule.level" } } } }')
    return http("Enriquecer IP", pos, "POST",
                WZIDX + "/wazuh-alerts-*/_search", body=body, cred="indexer")


ENR = ("'\\n📊 hist(7d): ' + ($('Enriquecer IP').item.json.hits.total.value) + "
       "' alertas / ' + ($('Enriquecer IP').item.json.aggregations.regras.value) + "
       "' regras / maxlvl ' + ($('Enriquecer IP').item.json.aggregations.maxlvl.value)")


# ==================== DISPATCHER ====================
webhook = {"id": "webhookWazuh00", "name": "Webhook Wazuh", "webhookId": "wazuh-alert",
           "type": "n8n-nodes-base.webhook", "typeVersion": 2, "position": [160, 300],
           "parameters": {"httpMethod": "POST", "path": "wazuh-alert",
                          "responseMode": "onReceived", "responseData": "noData", "options": {}}}
# Wazuh manda {body:{...alerta...}}; levanta o body pro topo do item.
normaliza = {"id": "normalizaAlr0", "name": "Normaliza alerta",
             "type": "n8n-nodes-base.set", "typeVersion": 3.4, "position": [360, 300],
             "parameters": {"mode": "raw", "jsonOutput": "={{ $json.body || $json }}", "options": {}}}

# Dedup/throttle: mesma (rule.id + srcip|agent) em 5min não re-dispara.
# Estado persiste no DB via getWorkflowStaticData. Poda > 1h.
dedup = code("Dedup / throttle", [560, 300], """
const d = $getWorkflowStaticData('global');
if (!d.seen) d.seen = {};
const now = Date.now();
for (const k in d.seen) { if (now - d.seen[k] > 3600000) delete d.seen[k]; }
const out = [];
for (const it of $input.all()) {
  const a = it.json;
  const ip  = (a.data && a.data.srcip) ? a.data.srcip : '';
  const rid = (a.rule && a.rule.id) ? a.rule.id : 'x';
  const ag  = (a.agent && a.agent.id) ? a.agent.id : 'na';
  const key = rid + '|' + (ip || ag);
  if (d.seen[key] && (now - d.seen[key] < 300000)) continue;
  d.seen[key] = now;
  out.push(it);
}
return out;
""".strip())


def cond(pairs, combinator="or"):
    return {"options": {"caseSensitive": False, "leftValue": "", "typeValidation": "loose", "version": 2},
            "conditions": [{"id": "c" + str(i), "leftValue": l, "rightValue": r,
                            "operator": {"type": "string", "operation": "contains"}}
                           for i, (l, r) in enumerate(pairs)],
            "combinator": combinator}


GROUPS = "={{ ($json.rule && $json.rule.groups ? $json.rule.groups.join(',') : '') }}"
MITRE  = "={{ ($json.rule && $json.rule.mitre && $json.rule.mitre.id ? $json.rule.mitre.id.join(',') : '') }}"

# 1ª-regra-vence (allMatchingOutputs=false). Ordem = da mais específica à mais ampla.
ROUTES = [
    ("exec",       [(MITRE, "T1059")]),
    ("privesc",    [(MITRE, "T1548"), (MITRE, "T1068"), (GROUPS, "privilege_escalation")]),
    ("persist",    [(MITRE, "T1053"), (MITRE, "T1547"), (MITRE, "T1098"), (GROUPS, "persistence")]),
    ("lateral",    [(MITRE, "T1021")]),
    ("exfil",      [(MITRE, "T1041"), (MITRE, "T1071"), (GROUPS, "exfiltration")]),
    ("bruteforce", [(GROUPS, "authentication_fail"), (GROUPS, "ssh")]),
]
switch = {"id": "switchRoute00", "name": "Roteia (MITRE / grupos)",
          "type": "n8n-nodes-base.switch", "typeVersion": 3, "position": [780, 300],
          "parameters": {"mode": "rules",
                         "rules": {"values": [{"conditions": cond(p), "renameOutput": True, "outputKey": k}
                                              for k, p in ROUTES]},
                         "options": {"allMatchingOutputs": False, "fallbackOutput": "extra"}}}

# Execute Workflow por rota (ordem casa com os outputs do switch + fallback).
ex_exec = execnode("→ PB Execução",    [1020,  60], EX)
ex_priv = execnode("→ PB Privesc",     [1020, 160], PRIV)
ex_pers = execnode("→ PB Persistência", [1020, 260], PERS)
ex_lat  = execnode("→ PB Lateral",     [1020, 360], LAT)
ex_exf  = execnode("→ PB Exfil",       [1020, 460], EXF)
ex_bf   = execnode("→ PB Brute force", [1020, 560], BF)
ex_tr   = execnode("→ PB Triagem",     [1020, 660], TRIAGE)

disp = wf(DISP, "SOAR — Dispatcher (Wazuh → playbooks)",
          [webhook, normaliza, dedup, switch, ex_exec, ex_priv, ex_pers, ex_lat, ex_exf, ex_bf, ex_tr],
          {"Webhook Wazuh": {"main": [[{"node": "Normaliza alerta", "type": "main", "index": 0}]]},
           "Normaliza alerta": {"main": [[{"node": "Dedup / throttle", "type": "main", "index": 0}]]},
           "Dedup / throttle": {"main": [[{"node": "Roteia (MITRE / grupos)", "type": "main", "index": 0}]]},
           "Roteia (MITRE / grupos)": {"main": [
               [{"node": "→ PB Execução", "type": "main", "index": 0}],
               [{"node": "→ PB Privesc", "type": "main", "index": 0}],
               [{"node": "→ PB Persistência", "type": "main", "index": 0}],
               [{"node": "→ PB Lateral", "type": "main", "index": 0}],
               [{"node": "→ PB Exfil", "type": "main", "index": 0}],
               [{"node": "→ PB Brute force", "type": "main", "index": 0}],
               [{"node": "→ PB Triagem", "type": "main", "index": 0}],
           ]}})


# ==================== helpers de playbook ====================
def card(emoji, titulo, extra=""):
    # Card rico de alerta p/ Telegram (expression).
    return ("={{ '" + emoji + " " + titulo + " [' + " + A + ".rule.level + '] ' + "
            "" + A + ".rule.description + "
            "'\\n🖥️ Agente: ' + (" + A + ".agent && " + A + ".agent.name ? " + A + ".agent.name : '?') + "
            "'\\n🎯 MITRE: ' + (" + A + ".rule.mitre && " + A + ".rule.mitre.id ? " + A + ".rule.mitre.id.join(',') : '-') + "
            "'\\n🏷️ Grupos: ' + (" + A + ".rule.groups ? " + A + ".rule.groups.join(',') : '-') + "
            "(" + A + ".data && " + A + ".data.srcip ? '\\n🌐 srcip: ' + " + A + ".data.srcip : '') "
            + (("+ " + extra) if extra else "") + " }}")


def pb_alert(id, name, emoji, titulo, with_ip=None):
    # Playbook de alerta: trigger -> [enrich ip] -> Telegram card rico.
    t = trigger([220, 300])
    tg = tgnode("Notificar no Telegram", [900, 300], card(emoji, titulo, ENR if with_ip else ""))
    if with_ip:
        en = enrich_ip(with_ip, [540, 300])
        return wf(id, name, [t, en, tg],
                  {"Quando chamado pelo dispatcher": {"main": [[{"node": "Enriquecer IP", "type": "main", "index": 0}]]},
                   "Enriquecer IP": {"main": [[{"node": "Notificar no Telegram", "type": "main", "index": 0}]]}})
    return wf(id, name, [t, tg],
              {"Quando chamado pelo dispatcher": {"main": [[{"node": "Notificar no Telegram", "type": "main", "index": 0}]]}})


def pb_fwdrop(id, name, emoji, titulo, ip_field):
    # Playbook de AR: trigger -> enrich -> auth API -> firewall-drop(ip) -> Telegram.
    t  = trigger([220, 300])
    en = enrich_ip(ip_field, [440, 300])
    au = http("Autenticar na API", [640, 300], "POST",
              WZAPI + "/security/user/authenticate?raw=true", cred="api")
    agent = "{{ " + A + ".agent.id }}"
    ipexpr = "{{ JSON.stringify(" + A + "." + ip_field + ") }}"
    ar = http("Disparar firewall-drop", [840, 300], "PUT",
              WZAPI + "/active-response?agents_list=" + agent,
              headers={"Authorization": "=Bearer {{ $json.data }}"},
              body='={ "command": "firewall-drop", "arguments": [ ' + ipexpr + ' ] }')
    txt = ("={{ '" + emoji + " " + titulo + "\\n🚧 firewall-drop p/ IP ' + " + A + "." + ip_field + " + "
           "'\\n🖥️ agente: ' + " + A + ".agent.name + " + ENR + " }}")
    tg = tgnode("Avisar bloqueio", [1040, 300], txt)
    return wf(id, name, [t, en, au, ar, tg],
              {"Quando chamado pelo dispatcher": {"main": [[{"node": "Enriquecer IP", "type": "main", "index": 0}]]},
               "Enriquecer IP": {"main": [[{"node": "Autenticar na API", "type": "main", "index": 0}]]},
               "Autenticar na API": {"main": [[{"node": "Disparar firewall-drop", "type": "main", "index": 0}]]},
               "Disparar firewall-drop": {"main": [[{"node": "Avisar bloqueio", "type": "main", "index": 0}]]}})


# ==================== playbooks ====================
triage = pb_alert(TRIAGE, "PB — Triagem & Telegram", "🛡️", "Alerta SOC")
execpb = pb_alert(EX,   "PB — Execução suspeita (T1059)", "⚙️", "Execução suspeita")
privpb = pb_alert(PRIV, "PB — Escalonamento de privilégio (T1548/T1068)", "⬆️", "Privilege escalation")
perspb = pb_alert(PERS, "PB — Persistência (T1053/T1547/T1098)", "📌", "Persistência")
latpb  = pb_alert(LAT,  "PB — Lateral movement (T1021)", "↔️", "Lateral movement", with_ip="data.srcip")

bfpb   = pb_fwdrop(BF,  "PB — Brute force / firewall-drop [AR]", "🚨", "Brute force", "data.srcip")
exfpb  = pb_fwdrop(EXF, "PB — Exfil / C2 / firewall-drop [AR]", "📤", "Exfil / C2", "data.dstip")


# ---- Operacional: account-lockout (disable-account, AR nativo) ----
# Standalone: pronto pra ligar na rota de brute force confirmada. Desabilita
# o usuário (data.dstuser||srcuser) no agente via AR.
t = trigger([220, 300])
au = http("Autenticar na API", [440, 300], "POST",
          WZAPI + "/security/user/authenticate?raw=true", cred="api")
agent = "{{ " + A + ".agent.id }}"
userexpr = ("{{ JSON.stringify((" + A + ".data && (" + A + ".data.dstuser || " + A + ".data.srcuser)) || 'unknown') }}")
ar = http("Disparar disable-account", [640, 300], "PUT",
          WZAPI + "/active-response?agents_list=" + agent,
          headers={"Authorization": "=Bearer {{ $json.data }}"},
          body='={ "command": "disable-account", "arguments": [ ' + userexpr + ' ] }')
lock_txt = ("={{ '🔒 disable-account disparado p/ usuário ' + "
            "((" + A + ".data && (" + A + ".data.dstuser || " + A + ".data.srcuser)) || '?') + "
            "'\\n🖥️ agente: ' + " + A + ".agent.name }}")
tg = tgnode("Avisar lockout", [840, 300], lock_txt)
lockpb = wf(LOCK, "PB — Account lockout (disable-account) [AR]", [t, au, ar, tg],
            {"Quando chamado pelo dispatcher": {"main": [[{"node": "Autenticar na API", "type": "main", "index": 0}]]},
             "Autenticar na API": {"main": [[{"node": "Disparar disable-account", "type": "main", "index": 0}]]},
             "Disparar disable-account": {"main": [[{"node": "Avisar lockout", "type": "main", "index": 0}]]}})


# ---- Operacional: resumo diário 8h ----
sched = {"id": "schedResumo000", "name": "Todo dia 8h", "type": "n8n-nodes-base.scheduleTrigger",
         "typeVersion": 1.2, "position": [220, 300],
         "parameters": {"rule": {"interval": [{"field": "cronExpression", "expression": "0 8 * * *"}]}}}
sum_body = ('={ "size": 0, "query": { "range": { "@timestamp": { "gte": "now-24h" } } },'
            ' "aggs": { "grupos": { "terms": { "field": "rule.groups", "size": 10 } },'
            ' "niveis": { "terms": { "field": "rule.level", "size": 6 } },'
            ' "agentes": { "terms": { "field": "agent.name", "size": 6 } } } }')
sum_q = http("Consulta 24h no indexer", [440, 300], "POST",
             WZIDX + "/wazuh-alerts-*/_search", body=sum_body, cred="indexer")
sum_fmt = code("Formata resumo", [640, 300], """
const a = $json.aggregations || {};
const tot = ($json.hits && $json.hits.total ? $json.hits.total.value : 0);
const line = (b) => (b && b.buckets ? b.buckets.map(x => '  • ' + x.key + ': ' + x.doc_count).join('\\n') : '  —');
const text =
  '📅 Resumo SOC (24h)\\n' +
  'Total de alertas: ' + tot + '\\n\\n' +
  '🏷️ Top grupos:\\n' + line(a.grupos) + '\\n\\n' +
  '📈 Por nível:\\n' + line(a.niveis) + '\\n\\n' +
  '🖥️ Por agente:\\n' + line(a.agentes);
return [{ json: { text } }];
""".strip())
sum_tg = tgnode("Enviar resumo", [840, 300], "={{ $json.text }}")
summpb = wf(SUMM, "OP — Resumo diário 8h", [sched, sum_q, sum_fmt, sum_tg],
            {"Todo dia 8h": {"main": [[{"node": "Consulta 24h no indexer", "type": "main", "index": 0}]]},
             "Consulta 24h no indexer": {"main": [[{"node": "Formata resumo", "type": "main", "index": 0}]]},
             "Formata resumo": {"main": [[{"node": "Enviar resumo", "type": "main", "index": 0}]]}})


ALL = [(disp, "disp"), (triage, "triage"), (execpb, "exec"), (privpb, "privesc"),
       (perspb, "persist"), (latpb, "lateral"), (bfpb, "bruteforce"), (exfpb, "exfil"),
       (lockpb, "lockout"), (summpb, "resumo")]
for w, fn in ALL:
    json.dump(w, open(os.path.join(OUT, f"soar_{fn}.json"), "w"), ensure_ascii=False)
    print("gerado", fn, "->", w["id"], "|", w["name"])
