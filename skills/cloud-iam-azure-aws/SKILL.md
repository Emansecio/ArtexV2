---
name: cloud-iam-azure-aws
description: "Invoke this skill for authorized Azure, Entra ID (M365), AWS, or GCP security assessments: IMDS/Managed Identity abuse, Key Vault and storage secrets, cloud control-plane execution (Azure Run Command / AWS SSM), IAM privilege escalation, and tenant-level auditing."
---

# Cloud IAM & Control Plane Assessment Workflow (Azure / Entra ID / AWS)

Map identity boundaries and cloud control-plane paths methodically while staying strictly inside authorized tenants, subscriptions, and accounts.

## Boundaries

- **Tenant & subscription isolation:** verify the active tenant ID, subscription ID, or AWS account ID before running any read/write cloud API call. Never touch out-of-scope security subscriptions, billing/licensing settings, or reserved break-glass identities.
- **No external web scraping:** consult `mcp__secrag__kb_search` (`category="cloud"`) for Azure/Entra/AWS API details and attack paths instead of querying external search engines when `web_search` is disabled.
- **Artifact tracking:** record any created app secret, federated credential, VM extension, or temporary key via `record_planted_artifact` with its exact rollback command.

## Phase Checklists

### Phase 1: Metadata & Workload Identity Discovery
- [ ] On compromised VMs/containers, inspect IMDS (`169.254.169.254` with `Metadata: true` for Azure, IMDSv1/v2 for AWS, `Metadata-Flavor: Google` for GCP) for managed identity tokens and instance metadata.
- [ ] Search app configs (`appsettings*.json`, `.env`, CI/CD files, kubeconfigs) for Service Principal secrets, Storage SAS tokens, IAM keys, or OIDC tokens.
- [ ] Decode obtained JWTs/tokens locally to identify audience (`management.azure.com`, `vault.azure.net`, `graph.microsoft.com`), scopes, and identity object IDs.

### Phase 2: Control-Plane & Secrets Enumeration
- [ ] **Azure:** list accessible subscriptions, resource groups, RBAC role assignments, Key Vault secrets/certificates, Storage Accounts, and VM contributor permissions.
- [ ] **VM Control Plane -> Host Escalation:** check for `Microsoft.Compute/virtualMachines/runCommand/action` or VM extension rights on high-value VMs (e.g., domain controllers or build servers) as a bridge from cloud IAM into on-prem AD.
- [ ] **AWS:** run `sts get-caller-identity`, inspect inline/attached IAM policies, Secrets Manager, S3 buckets, and `ssm:SendCommand` / `iam:PassRole` paths.

### Phase 3: Entra ID / Directory Escalation
- [ ] Enumerate directory roles, Enterprise Apps / App Registrations with overprivileged Graph permissions (`RoleManagement.ReadWrite.Directory`, `Application.ReadWrite.All`, `Mail.Read`), and hybrid sync identities (Entra Connect / Cloud Sync provisioning agents).
- [ ] Verify Conditional Access policies and avoid triggering account lockouts during sign-in verification.
- [ ] Record every verified credential/token origin via `save_task_credential` and prove impact with minimal non-destructive API reads.
