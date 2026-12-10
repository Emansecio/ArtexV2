package server

import (
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/skill"
)

const maxAutoInjectedSkills = 2

// resolveAutoSkills deterministically maps verified intent mode and surface
// keywords to up to 2 high-affinity built-in skills for zero-turn pre-injection.
func resolveAutoSkills(intentMode, query string) []string {
	var picks []string
	add := func(name string) {
		if len(picks) >= maxAutoInjectedSkills {
			return
		}
		for _, p := range picks {
			if p == name {
				return
			}
		}
		picks = append(picks, name)
	}

	mode := strings.ToLower(strings.TrimSpace(intentMode))
	if mode == agent.IntentModeStaticAnalysis {
		add("codeaudit")
	}

	low := strings.ToLower(strings.TrimSpace(query))
	if low == "" {
		return picks
	}
	containsAny := func(markers ...string) bool {
		for _, m := range markers {
			if strings.Contains(low, m) {
				return true
			}
		}
		return false
	}

	if containsAny("/api/", "graphql", "openapi", "swagger", "rest api", "bola", "bfla", "idor") {
		add("api-security")
	}
	if containsAny("kubernetes", "k8s", "kubelet", "kubectl", "serviceaccount", "helm") {
		add("k8s-cluster-audit")
	}
	if containsAny("aws", "azure", "gcp", "imds", "169.254.169.254", "iam role", "s3 bucket", "entra", "managed identity") {
		add("cloud-iam-azure-aws")
	}
	if containsAny("kerberos", "adcs", "active directory", "ntlm", "smb", "ldap", "bloodhound", "certipy", "domain controller") {
		add("ad-adcs-pentest")
	}
	if containsAny(".php", "php", "webshell", "file upload", "lfi", "rfi", "phar://") {
		add("php2shell")
	}
	if containsAny("patch diff", "patch-diff", "n-day", "commit diff", "source audit", "code review") {
		add("patch-diff")
	}
	if containsAny("pivot", "socks5", "chisel", "ligolo", "internal subnet", "lateral movement") {
		add("internal-network-pivoting")
	}
	return picks
}

// buildAutoSkillMessages loads up to maxAutoInjectedSkills from the agent's
// visible registry, fires reg.OnInvoke to unlock dependent MCPs, and wraps each
// skill in llm.SkillInvocationMessage (which survives compaction).
func buildAutoSkillMessages(reg *skill.Registry, names []string) []llm.Message {
	return buildAutoSkillMessagesWithMeter(reg, names, nil)
}

func buildAutoSkillMessagesWithMeter(reg *skill.Registry, names []string, onInvokeRecord func(skillName string)) []llm.Message {
	if reg == nil || len(names) == 0 {
		return nil
	}
	var out []llm.Message
	for _, name := range names {
		if len(out) >= maxAutoInjectedSkills {
			break
		}
		s, ok := reg.Get(name)
		if !ok {
			// Also allow matching by directory base name.
			for _, cand := range reg.List() {
				if cand.Dir != "" && filepath.Base(cand.Dir) == name {
					s, ok = cand, true
					break
				}
			}
		}
		if !ok {
			continue
		}
		body := strings.TrimSpace(s.Instructions)
		if body == "" {
			continue
		}
		if s.Dir != "" {
			body = strings.ReplaceAll(body, "${SKILL_DIR}", s.Dir)
		}
		if onInvokeRecord != nil {
			onInvokeRecord(s.Name)
		}
		if reg.OnInvoke != nil {
			if extra := reg.OnInvoke(s); extra != "" {
				body += "\n\n" + extra
			}
		}
		out = append(out, llm.SkillInvocationMessage(s.Name, s.Dir, body))
	}
	return out
}
