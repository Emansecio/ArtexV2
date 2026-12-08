package agent

import (
	"context"
	"encoding/json"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func (t *ToolSet) resolveCredTaskID(toolName string) (int64, *actool.Result) {
	if t.ts == nil {
		r := actool.Errorf(toolName + " is not enabled: task store is not initialized")
		return 0, &r
	}
	if t.taskID > 0 {
		return t.taskID, nil
	}
	if id, err := t.ts.TaskID(); err == nil && id > 0 {
		return id, nil
	}
	r := actool.Errorf(toolName + " is only available inside a task")
	return 0, &r
}

func (t *ToolSet) saveTaskCredential() actool.CoreTool {
	type in struct {
		Domain   string `json:"domain"`
		Username string `json:"username"`
		Password string `json:"password"`
		Note     string `json:"note"`
	}
	return writeTool(
		"save_task_credential",
		"Record (or update) a test account for this task's target. ALWAYS call this immediately after registering an account on the target, with the exact username and password you chose, so the account is not lost. Also use it to update a known account whose password changed. Same (domain, username) is overwritten in place, not duplicated.\n"+
			"Returns: {id, domain, username, source}.",
		obj(map[string]any{
			"domain":   str("domain or host the account belongs to (e.g. target.example.com)"),
			"username": str("login name / email used"),
			"password": str("the exact password that was set — required"),
			"note":     str("optional context, e.g. which registration flow created it"),
		}, "domain", "username", "password"),
		strictJSONTool("invalid input: ", func(_ context.Context, a in) (actool.Result, error) {
			taskID, errRes := t.resolveCredTaskID("save_task_credential")
			if errRes != nil {
				return *errRes, nil
			}
			c, err := t.ts.UpsertTaskCredential(taskID, db.TaskCredentialInput{
				Domain: a.Domain, Username: a.Username, Password: a.Password, Source: "agent", Note: a.Note,
			})
			if err != nil {
				return actool.Errorf("save_task_credential failed: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"id": c.ID, "domain": c.Domain, "username": c.Username, "source": c.Source})
		}))
}

func (t *ToolSet) listTaskCredentials() actool.CoreTool {
	return readTool(
		"list_task_credentials",
		"List this task's test accounts: user-declared accounts (e.g. program-provided aliases; a user-declared entry with an empty password means: register an account on that domain with a strong password, then record it via save_task_credential) plus accounts recorded by earlier runs. Check this BEFORE registering a new account, and use matching entries for authenticated testing.",
		obj(map[string]any{}),
		func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			taskID, errRes := t.resolveCredTaskID("list_task_credentials")
			if errRes != nil {
				return *errRes, nil
			}
			list, err := t.ts.TaskCredentials(taskID)
			if err != nil {
				return actool.Errorf("list_task_credentials failed: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"credentials": list})
		})
}

func (t *ToolSet) taskCredentialOverview() []map[string]any {
	if t.ts == nil || t.taskID <= 0 {
		return nil
	}
	list, err := t.ts.TaskCredentials(t.taskID)
	if err != nil || len(list) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(list))
	for _, c := range list {
		m := map[string]any{"domain": c.Domain, "username": c.Username, "source": c.Source}
		if c.Note != "" {
			m["note"] = c.Note
		}
		if c.Password != "" {
			m["password"] = c.Password
		}
		out = append(out, m)
	}
	return out
}
