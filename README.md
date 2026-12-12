# soc-lab

*A self-hosted SOC homelab, 100% reproducible via Ansible.*

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Built with Ansible](https://img.shields.io/badge/built%20with-Ansible-black.svg)](https://www.ansible.com/)

A real Security Operations Center, built from the ground up and driven
entirely by a single Ansible playbook: SIEM, SOAR, adversary emulation
and observability, all defined as code.

The rule since day one: **nothing is configured by hand.** Every change
to the system becomes a role; the whole playbook can be reapplied on a
fresh machine, and a second run should report nothing as `changed` once
the system is already in the desired state.

---

## Overview

| Layer | What it does |
|---|---|
| **SIEM** | Wazuh (manager + indexer + dashboard) ingests host, target and external syslog |
| **SOAR** | n8n routes Wazuh alerts by MITRE ATT&CK into playbooks (notification + Active Response) |
| **Adversary emulation** | Caldera (C2) and Atomic Red Team run real TTPs against isolated Windows/Linux targets |
| **Edge** | Single sign-on (Authelia OIDC) in front of a white-labeled Grafana, behind nginx |
| **Observability** | Prometheus + exporters track the health of the host running the lab |

---

## Components

### Core SOC / SIEM

| Component | Role |
|---|---|
| **Wazuh** | SIEM — manager + indexer (OpenSearch) + dashboard, in Docker (`soc_lab`) |
| **Custom rules** | Decoders/rules applied to the manager without rebuilding the container (`wazuh_rules`) |
| **External syslog** | Ingests logs from a real firewall/network device over syslog (`wazuh_syslog`) |
| **auditd** | execve telemetry on the host and the Linux targets (`auditd_rules`) |
| **Wazuh agents** | On the host itself and on every target (`wazuh_agent`, `wazuh_agent_linux`) |

### SOAR & automation (n8n)

| Component | Role |
|---|---|
| **n8n** | Workflow automation engine (`n8n`) |
| **Wazuh → n8n push** | Manager forwards alerts at level ≥7 to the mini-SOAR webhook (`wazuh_n8n`) |
| **Mini-SOAR** | Dispatcher routes by MITRE ATT&CK into playbooks: notification + Active Response (firewall drop, account disable) via API |
| **Active Response** | Reversible containment/quarantine on the host, triggered only from n8n (`wazuh_active_response`) |

### Adversary emulation (`pentest_lab`, isolated network)

| Component | Role |
|---|---|
| **Caldera** | C2 / adversary emulation framework (Sandcat agent on targets) (`caldera`) |
| **Atomic Red Team** | Individual TTPs on Windows and Linux (`atomic_red_team_*`) |
| **Kali Linux** | Attacker box, tools on demand (`kali`) |
| **Windows targets** | Sysmon + Wazuh agent, provisioned via QEMU/KVM (`windows_vm`, `sysmon`) |
| **Linux targets** | auditd + Wazuh agent (`linux_target`, `caldera_target`) |

### Edge / access

| Component | Role |
|---|---|
| **Authelia** | SSO (OIDC), a single password at the edge (`authelia`) |
| **Reverse proxy** | nginx with TLS and a Grafana white-label via `sub_filter` (`reverse_proxy`) |
| **Grafana** | Detection dashboards wired straight to the Wazuh indexer (`grafana`) |
| **dnsmasq** | Local DNS for the lab's internal services (`dns`) |

### Observability

`prometheus` + `node_exporter` + `smartctl_exporter` — host and disk
(S.M.A.R.T.) metrics for the machine running the lab.

---

## Inventory

The playbook defines three host groups (see `inventory/hosts.ini` and `site.yml`):

| Group | Machine | Role |
|---|---|---|
| `local` | Linux host | Core of the lab: Wazuh SIEM, n8n/SOAR, Caldera, edge (SSO + Grafana), VM hypervisor |
| `windows_vms` | Windows targets | Attack targets (Sysmon + Atomic Red Team) |
| `linux_targets` / `caldera_targets` | Debian VMs | Linux targets (auditd + Wazuh agent; Atomic Red Team or Caldera) |

---

## Architecture

```mermaid
graph TD
    FW["Firewall / network device<br/>(external syslog)"] -->|syslog UDP 514| WM

    subgraph HOST["Host — local machine"]
        subgraph SIEM["SIEM (Wazuh, Docker)"]
            WM["Wazuh Manager"] --> WI["Wazuh Indexer<br/>(OpenSearch)"]
            WI --> WD["Wazuh Dashboard"]
            WI --> GF["Grafana (via edge/SSO)"]
        end
        WM -->|alert level >=7| N8N["n8n<br/>(mini-SOAR)"]
        N8N -->|playbook| NOTIFY["Notification"]
        N8N -->|Active Response<br/>via API| WM
        HostAgent["Wazuh agent<br/>(host)"] --> WM
    end

    subgraph LAB["isolated network: pentest_lab"]
        CAL["Caldera (C2)"] -.Sandcat.-> Win1["Windows targets<br/>Sysmon"]
        CAL -.Sandcat.-> Deb["Linux targets<br/>auditd"]
        Kali["Kali<br/>(attacker)"] -.attacks.-> Win1
        Kali -.attacks.-> Deb
        Win1 --> WM
        Deb --> WM
    end
```

---

## Quick start

```bash
git clone git@github.com:bendesDev/soc-lab.git
cd soc-lab

# Secrets: every sensitive role ships a vars/main.yml.example. Copy and
# fill it in (the real vars/main.yml files are gitignored and never
# committed). Example:
cp roles/grafana/vars/main.yml.example roles/grafana/vars/main.yml

ansible-playbook site.yml -K
```

Every role carries a tag, so a subset can be applied on its own:

```bash
ansible-playbook site.yml -K --tags n8n    # just n8n
ansible-playbook site.yml -K --tags edge   # authelia + reverse_proxy
```

### Requirements

- A Linux host with Docker and `libvirt`/QEMU-KVM for the pentest-lab VMs.
- Ansible, and `sudo` access on the target host (`-K` prompts for it).

---

## Secrets

- Never committed: every `roles/*/vars/main.yml` is gitignored; only the
  `.example` file, with placeholders, is versioned.
- The n8n encryption key and every other role's secrets stay local to
  the machine running the lab.

---

## Roadmap

- [x] SIEM (Wazuh: manager + indexer + dashboard)
- [x] Wazuh agents (host + pentest-lab targets)
- [x] Detection dashboards (Grafana) with SSO at the edge (Authelia)
- [x] External syslog ingestion from a real network device
- [x] Attack-simulation infrastructure (Kali + Windows + Linux targets)
- [x] Adversary emulation with Caldera (C2) + Atomic Red Team
- [x] **SOAR** — alert routing by MITRE and severity (n8n + Active Response)
- [x] Lab observability (Prometheus + exporters)
- [ ] Threat intel (MISP, VirusTotal/GeoIP enrichment)
- [ ] DFIR (Velociraptor)

---

## Documentation

Exact commands, architecture decisions and troubleshooting for each
component live in [`docs/OPERATIONS.md`](docs/OPERATIONS.md), with the
decision history in [`docs/ROADMAP.md`](docs/ROADMAP.md). There is also
a detection case study in
[`docs/deteccao-discovery-caldera.md`](docs/deteccao-discovery-caldera.md).
Every role has its own `CHANGELOG.md` with that component's history.

## License

[MIT](LICENSE)
