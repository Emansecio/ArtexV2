package server

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcphttp"
	"github.com/Autumn-27/norma/mcp"
	actool "github.com/Autumn-27/norma/tool"
)

type mcpClient interface {
	Tools(context.Context) ([]actool.CoreTool, error)
	Close() error
}

func connectMCP(ctx context.Context, m *db.MCPServer, priv ExecPrivilege) (mcpClient, error) {
	switch m.Transport {
	case "stdio":
		if m.Command == "" {
			return nil, fmt.Errorf("stdio transport is missing a command")
		}
		command, args, err := execDropCommand(priv, m.Command, jsonStrSlice(m.Args))
		if err != nil {
			return nil, err
		}
		return mcp.NewStdioClient(ctx, m.Name, command, jsonStrMap(m.Env), args...)
	case "http":
		if m.URL == "" {
			return nil, fmt.Errorf("http transport is missing a URL")
		}
		return mcphttp.New(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure, m.TimeoutSeconds)
	case "sse":
		if m.URL == "" {
			return nil, fmt.Errorf("sse transport is missing a URL")
		}
		return mcphttp.NewSSE(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure)
	default:
		return nil, fmt.Errorf("unknown transport %q", m.Transport)
	}
}

func (s *Server) discoverAndCacheMCP(ctx context.Context, m *db.MCPServer) error {
	cl, err := connectMCP(ctx, m, s.execPriv)
	if err != nil {
		updateMCPHealthImmediate(s.m.pg, m.ID, false, err.Error())
		return err
	}
	defer cl.Close()
	ts, err := cl.Tools(ctx)
	if err != nil {
		updateMCPHealthImmediate(s.m.pg, m.ID, false, err.Error())
		return err
	}
	updateMCPHealthImmediate(s.m.pg, m.ID, true, "")
	if ip, ok := cl.(interface{ Instructions() string }); ok {
		if ins := ip.Instructions(); ins != "" {
			_ = s.m.pg.UpdateMCPInstructions(m.ID, ins)
		}
	}
	tools := extractDBMCPTools(ts)
	if err := s.m.pg.SaveMCPTools(m.ID, tools); err != nil {
		return err
	}
	log.Printf("[mcp] %s discovered %d tools and cached them", m.Name, len(tools))
	return nil
}

func (s *Server) discoverEmptyMCPsOnStartup(ctx context.Context) {
	if ctx != nil && ctx.Err() != nil {
		return
	}
	servers, err := s.m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] startup auto-discovery: failed to read the list: %v", err)
		return
	}
	for _, m := range servers {
		if ctx != nil && ctx.Err() != nil {
			return
		}
		if !m.Enabled || len(m.Tools) > 0 {
			continue
		}
		discCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
		if err := s.discoverAndCacheMCP(discCtx, m); err != nil {
			log.Printf("[mcp] startup auto-discovery of %s failed: %v", m.Name, err)
		}
		cancel()
	}
	if s.mcpPool != nil && (ctx == nil || ctx.Err() == nil) {
		s.mcpPool.PrewarmEnabled(ctx, servers, s.execPriv)
	}
}
