package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// RT4-02: ToolSet.GoalMet, Reason, and writes must be synchronized across
// concurrent tool executions and post-run GoalStatus / Writes readers.
func TestToolSetConcurrentGoalStatusAndWritesRace(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTask(fmt.Sprintf("rt4-02-race-%d", time.Now().UnixNano()), "verify concurrent toolset state", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	})

	ts := d.Exploration(task.ExplorationID)
	tsx := NewToolSet(ts, "worker-race")
	tsx.SetTaskID(task.ID)

	factTool := tsx.recordFact()
	findingTool := tsx.addFinding()
	goalTool := tsx.goalMet()

	var wg sync.WaitGroup
	// Concurrent readers simulating planner/worker reading after turn exit.
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 40; j++ {
				_, _ = tsx.GoalStatus()
				_ = tsx.Writes()
			}
		}()
	}

	// Concurrent writers mutating writes and GoalMet/Reason through real tools.
	for i := 0; i < 3; i++ {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			in, _ := json.Marshal(map[string]any{
				"summary":    fmt.Sprintf("concurrent fact %d", idx),
				"confidence": "observed",
				"source":     "tool_output",
			})
			_, _ = factTool.Call(context.Background(), in, nil)
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		in, _ := json.Marshal(map[string]any{
			"vulnclass": "xss",
			"severity":  "low",
			"summary":   "concurrent finding",
		})
		_, _ = findingTool.Call(context.Background(), in, nil)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		in, _ := json.Marshal(map[string]any{"reason": "concurrently met"})
		_, _ = goalTool.Call(context.Background(), in, nil)
	}()

	wg.Wait()

	met, reason := tsx.GoalStatus()
	if !met || reason != "concurrently met" {
		t.Fatalf("GoalStatus() = (%v, %q), want (true, %q)", met, reason, "concurrently met")
	}
	w := tsx.Writes()
	if w.Facts != 3 || w.Findings != 1 {
		t.Fatalf("Writes() = %+v, want Facts=3 Findings=1", w)
	}
}

type rt4CharterRaceProvider struct {
	mu    sync.Mutex
	calls int
}

func (p *rt4CharterRaceProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.mu.Lock()
	p.calls++
	n := p.calls
	p.mu.Unlock()

	return func(yield func(llm.StreamEvent, error) bool) {
		if n == 1 {
			if !yield(llm.StreamEvent{Type: llm.SEMessageStart}, nil) {
				return
			}
			// Emit two parallel set_engagement_charter calls in one turn to exercise concurrent callback writes.
			for idx, prog := range []string{"Alpha Program", "Beta Program"} {
				id := fmt.Sprintf("call_%d", idx)
				args := fmt.Sprintf(`{"program":%q,"in_scope":["app.example.test"]}`, prog)
				if !yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolIndex: idx, ToolID: id, ToolName: "set_engagement_charter"}, nil) {
					return
				}
				if !yield(llm.StreamEvent{Type: llm.SEToolInputJSON, ToolIndex: idx, ToolID: id, Text: args}, nil) {
					return
				}
				if !yield(llm.StreamEvent{Type: llm.SEToolUseStop, ToolIndex: idx, ToolID: id}, nil) {
					return
				}
			}
			if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use"}, nil) {
				return
			}
			yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "done"}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *rt4CharterRaceProvider) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
}

// RT4-02: DecomposeGoalsAndCharterWithRetry must synchronize reads/writes of the
// captured charter variable across parallel tool executions.
func TestDecomposeGoalsCharterSynchronized(t *testing.T) {
	prov := &rt4CharterRaceProvider{}
	_, charter := DecomposeGoalsAndCharterWithRetry(
		context.Background(), prov, t.TempDir(), "test app.example.test", "Program: Alpha",
		nil, nil, 0, false, 0, -1, 0, nil,
	)
	if charter.Program != "Alpha Program" && charter.Program != "Beta Program" {
		t.Fatalf("charter.Program = %q, want Alpha Program or Beta Program", charter.Program)
	}
	if len(charter.InScope) != 1 || charter.InScope[0] != "app.example.test" {
		t.Fatalf("charter.InScope = %v, want [app.example.test]", charter.InScope)
	}
}

// RT4-03: computeGraphOverviewData must omit task_credentials and
// task_credentials_note when the task has no credentials (avoiding typed-nil
// assigned to `any`).
func TestComputeGraphOverviewOmitsEmptyCredentials(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTask(fmt.Sprintf("rt4-03-creds-%d", time.Now().UnixNano()), "verify empty creds omitted", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	tsx := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	tsx.SetTaskID(task.ID)

	out := tsx.computeGraphOverviewData("", "")
	if v, exists := out["task_credentials"]; exists {
		t.Fatalf("task_credentials should be omitted when empty, got %#v", v)
	}
	if v, exists := out["task_credentials_note"]; exists {
		t.Fatalf("task_credentials_note should be omitted when empty, got %#v", v)
	}

	// Once a credential exists, both keys must appear. Insert directly with empty
	// password so the test does not initialize or mutate global secret-at-rest state.
	if _, err := d.Exec(`INSERT INTO task_credentials (task_id, domain, username, password, source, note) VALUES ($1, 'app.example.test', 'tester', '', 'user', '')`, task.ID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM task_credentials WHERE task_id = $1`, task.ID) })
	outWithCreds := tsx.computeGraphOverviewData("", "")
	creds, ok := outWithCreds["task_credentials"].([]map[string]any)
	if !ok || len(creds) != 1 {
		t.Fatalf("task_credentials = %#v, want 1-element []map[string]any", outWithCreds["task_credentials"])
	}
	if note, ok := outWithCreds["task_credentials_note"].(string); !ok || note == "" {
		t.Fatalf("task_credentials_note missing when credentials exist: %#v", outWithCreds["task_credentials_note"])
	}
}
