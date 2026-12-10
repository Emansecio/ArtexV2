---
name: k8s-cluster-audit
description: "Invoke this skill for authorized Kubernetes and container infrastructure assessments: Kubelet API (10250) checks, kubeconfig and ServiceAccount token review, RBAC privilege escalation, Secrets and etcd exposure, private container registries, and controlled container escape."
---

# Kubernetes & Container Security Assessment Workflow

Assess cluster control planes, workload identities, and container boundaries without disrupting production nodes or deleting workloads.

## Boundaries

- **Non-destructive cluster rules:** never delete nodes, persistent volumes, namespaces, or production pods. Any temporary diagnostic pod must be recorded with `record_planted_artifact` and removed after verification.
- **Reuse access:** check `list_planted_artifacts` and `list_task_credentials` for existing kubeconfigs, ServiceAccount tokens, or node shells before creating new footholds.
- **Local KB first:** consult `mcp__secrag__kb_search` (`category="cloud"`) for Kubernetes RBAC escalation and container escape references.

## Phase Checklists

### Phase 1: Entry Surface & Credentials
- [ ] Probe exposed Kubelet ports (`10250/pods`, `10255`) for anonymous auth (`AlwaysAllow`) and check exposed API servers (`6443`, `8443`) and private registries (e.g. NodePort `30500` `/v2/_catalog`).
- [ ] Inside a pod or host, inspect `/var/run/secrets/kubernetes.io/serviceaccount/`, `/etc/kubernetes/`, `~/.kube/config`, and deployment directories (`/opt/*deploy*`) for kubeconfigs and tokens.

### Phase 2: RBAC & Secret Discovery
- [ ] Run `kubectl auth can-i --list` across accessible namespaces to identify high-impact verbs (`get/list secrets`, `create pods`, `pods/exec`, `impersonate`, `escalate`, `bind`, `patch daemonsets/deployments`).
- [ ] Inspect accessible Secrets, ConfigMaps, and environment variables for database passwords, domain service accounts, signing keys, and cloud credentials; record verified credentials via `save_task_credential`.
- [ ] Check for unencrypted `etcd` snapshots or backups on host filesystems or network shares.

### Phase 3: Container Isolation & Node Escalation
- [ ] Check pod security context: `privileged: true`, `hostPID`, `hostNetwork`, `hostPath` mounts (`/` or `/var/run/docker.sock` / `containerd.sock`), and dangerous Linux capabilities (`CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`).
- [ ] Prove node/cluster impact with minimal read-only verification commands and capture exact command output plus RBAC/manifest evidence.
