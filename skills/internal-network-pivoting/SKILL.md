---
name: internal-network-pivoting
description: "Invoke this skill for authorized internal network discovery, subnet pivoting, SOCKS/port-forward tunneling, and disciplined lateral movement after gaining an initial foothold inside a private environment."
---

# Internal Network Discovery & Pivoting Workflow

Move laterally across authorized internal subnets systematically while keeping noise low, reusing established tunnels, and staying inside Engagement Charter boundaries.

## Boundaries

- **Charter subnet check:** before probing a newly discovered internal subnet or host, verify it is covered by `in_scope`, `allowed_subnets`, or `allow_internal_pivoting` and never listed in `out_of_scope` (such as egress proxies, WAF management interfaces, or monitoring servers).
- **One reusable access per host:** check `list_planted_artifacts` before uploading another web shell or opening a duplicate tunnel. Reuse existing shells, SSH sessions, or SOCKS proxies and record every new tunnel/shell via `record_planted_artifact`.
- **Low-noise scanning:** prefer targeted service checks over full 65535-port floods across whole `/16` ranges.

## Phase Checklists

### Phase 1: Foothold Triage & Local Context
- [ ] Gather local interfaces, routing tables, ARP cache, DNS resolvers, `/etc/hosts`, listening sockets, and active connections (`ip a`, `ip r`, `ss -tulpn`, `arp -a` / `ipconfig /all`, `route print`).
- [ ] Harvest local configuration files, environment variables, SSH keys, browser/app configs, and credential stores before scanning neighbors.
- [ ] Register discovered internal hosts and services via `insert_assets` and verified credentials via `save_task_credential`.

### Phase 2: Controlled Pivoting & Tunneling
- [ ] Establish a single reliable pivot channel (SSH dynamic `-D` SOCKS, chisel, ligolo, or existing remote execution handle) and record its handle and teardown command via `record_planted_artifact`.
- [ ] Validate reachability of core internal infrastructure ports first (SMB `445`, WinRM `5985/5986`, RDP `3389`, SSH `22`, LDAP/LDAPS `389/636`, Kerberos `88`, SQL `1433/5432/3306`, K8s `6443/10250`, HTTP/HTTPS `80/443/8080/8443`).

### Phase 3: Disciplined Lateral Movement
- [ ] Test discovered credentials selectively against relevant hosts (respecting anti-lockout limits) instead of spraying blindly.
- [ ] When moving across trust boundaries (web tier -> app/DB tier -> K8s/AD -> cloud control plane), record each pivot path and verified access via `record_fact` so the planner and sibling workers can build on it immediately.
