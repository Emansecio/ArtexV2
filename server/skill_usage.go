package server

import (
	"context"
	"encoding/json"
	"log"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/norma/skill"
	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

const maxLedgerSkillName = 128

type meteredSkill struct {
	actool.CoreTool
	pg       skillUsageWriter
	reg      *skill.Registry
	allReg   *skill.Registry
	agentKey string
	ri       agent.RunInfo
}

type skillUsageWriter interface {
	InsertSkillUsage(*db.SkillUsage) error
}

func meterSkillTool(t actool.CoreTool, pg skillUsageWriter, reg, allReg *skill.Registry, agentKey string, ri agent.RunInfo) actool.CoreTool {
	if pg == nil {
		return t
	}
	return &meteredSkill{CoreTool: t, pg: pg, reg: reg, allReg: allReg, agentKey: agentKey, ri: ri}
}

func (m *meteredSkill) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	m.record(input)
	return m.CoreTool.Call(ctx, input, tc)
}

func (m *meteredSkill) record(input json.RawMessage) {
	var in struct {
		Name string `json:"name"`
		Args string `json:"args"`
	}
	if json.Unmarshal(input, &in) != nil {
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return
	}
	found := false
	missReason := ""
	if m.reg != nil {
		if s, ok := m.reg.Get(name); ok {
			found = true
			if s.Dir != "" {
				name = filepath.Base(s.Dir)
			}
		}
	}
	if !found {
		missReason = "not_found"
		if m.allReg != nil {
			if _, existsOnDisk := m.allReg.Get(name); existsOnDisk {
				missReason = "visibility_disabled"
			} else {
				for _, cand := range m.allReg.List() {
					if cand.Dir != "" && filepath.Base(cand.Dir) == name {
						missReason = "visibility_disabled"
						break
					}
				}
			}
		}
	}
	if len(name) > maxLedgerSkillName {
		name = name[:maxLedgerSkillName]
	}
	if err := m.pg.InsertSkillUsage(&db.SkillUsage{
		Skill: name, AgentKey: m.agentKey, TaskID: m.ri.TaskID, ExplorationID: m.ri.ExplorationID,
		IntentID: m.ri.IntentID, SessionID: m.ri.SessionID, ArgsLen: len(in.Args), Found: found, MissReason: missReason,
	}); err != nil {
		log.Printf("[skillusage] insert: %v", err)
	}
}
