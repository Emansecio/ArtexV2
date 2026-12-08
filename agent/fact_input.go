package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// Match strings.TrimSpace, including Unicode whitespace, in the published schema.
const factWhitespace = "\t\n\v\f\r \u0085   -     　"

func factAssetIDSchema() map[string]any {
	return map[string]any{
		"type": []string{"integer", "string"}, "minimum": 1,
		"pattern": "^[" + factWhitespace + "]*\\+?0*[1-9][0-9]*[" + factWhitespace + "]*$",
	}
}

func factItemSchema() map[string]any {
	schema := obj(map[string]any{
		"summary":          str("Required: a non-empty one-sentence summary of this conclusion."),
		"intent_id":        idp("The intent that produced this fact. Omit it to link the fact to the intent this worker is running; a batch may name a different intent per item."),
		"detail":           str("Details of this fact, including all related observations."),
		"evidence":         str("One line of key evidence: the command and the most proving output lines. Put longer output in detail."),
		"confidence":       str("observed (seen directly in output) | inferred (inferred from phenomena). Label negative conclusions honestly."),
		"source":           enumStr("where the content came from: target_response | tool_output | third_party_intel | operator_input | inference (default when omitted)", factSources...),
		"asset_ids":        arr("Asset IDs explicitly involved in this fact. Use asset_ids as the canonical field; tested_asset_ids is accepted as an alias. If both are provided, they must name the same set. Do not infer IDs from the intent.", factAssetIDSchema()),
		"tested_asset_ids": arr("Compatibility alias for asset_ids, not an additional list. When both are provided their sets must match. Only include assets actually involved in this conclusion.", factAssetIDSchema()),
	}, "summary")
	summary := schema["properties"].(map[string]any)["summary"].(map[string]any)
	summary["minLength"], summary["pattern"] = 1, "[^"+factWhitespace+"]"
	schema["additionalProperties"] = false
	return schema
}

const (
	recordFactFactsDescription = "The facts to record, usually exactly one. Every item is a complete fact with its own summary. This is the only top-level property: never send summary, detail, evidence, confidence, source, intent_id or asset ids beside facts. Returned ids match item order; retry only failed indices."
	recordFactContractNote     = "\n★Call shape: exactly {\"facts\":[{...}]} with one item per distinct conclusion (usually one item). Each item carries its own summary, detail, evidence, confidence, source, asset_ids and, when it differs from the intent you are running, intent_id. Nothing else at the top level; a top-level fact field beside facts is refused and nothing is written."
)

func RecordFactContractNote() string { return recordFactContractNote }

func recordFactSchema() map[string]any {
	schema := obj(map[string]any{
		"facts": map[string]any{"type": "array", "minItems": 1, "items": factItemSchema(), "description": recordFactFactsDescription},
	}, "facts")
	schema["additionalProperties"] = false
	return schema
}

// RepairRecordFactSchema resets a stored record_fact schema to the facts-only contract while preserving annotations.
func RepairRecordFactSchema(stored map[string]any) map[string]any {
	out := recordFactSchema()
	facts := out["properties"].(map[string]any)["facts"].(map[string]any)
	storedProps, _ := stored["properties"].(map[string]any)
	storedFacts, _ := storedProps["facts"].(map[string]any)
	if storedFacts == nil {
		return out
	}
	if d, ok := storedFacts["description"].(string); ok && strings.TrimSpace(d) != "" {
		facts["description"] = d
	}
	storedItems, _ := storedFacts["items"].(map[string]any)
	storedItemProps, _ := storedItems["properties"].(map[string]any)
	itemProps := facts["items"].(map[string]any)["properties"].(map[string]any)
	for name, p := range itemProps {
		if sp, _ := storedItemProps[name].(map[string]any); sp != nil {
			prop := p.(map[string]any)
			for _, key := range []string{"description", "default"} {
				if v, ok := sp[key]; ok && v != nil {
					prop[key] = v
				}
			}
		}
	}
	return out
}

type recordFactInput struct {
	Facts []factItem `json:"facts"`
	factItem
}

func decodeRecordFactInput(in json.RawMessage) (recordFactInput, bool, error) {
	var out recordFactInput
	fields, err := exactFactFields(in, true)
	if err != nil {
		return out, false, err
	}
	_, batch := fields["facts"]
	if batch {
		var items []json.RawMessage
		if err := json.Unmarshal(fields["facts"], &items); err != nil {
			return out, true, fmt.Errorf("facts must be an array: %w", err)
		}
		if len(items) == 0 {
			return out, true, fmt.Errorf("facts must be a non-empty array of complete facts, each with its own summary")
		}
		itemFields := make([]map[string]json.RawMessage, len(items))
		for i, item := range items {
			f, err := exactFactFields(item, false)
			if err != nil {
				return out, true, fmt.Errorf("facts[%d]: %w", i, err)
			}
			itemFields[i] = f
		}
		if err := checkBatchTopLevel(fields, itemFields); err != nil {
			return out, true, err
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(in))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&out); err != nil {
		return out, batch, err
	}
	return out, batch, nil
}

func checkBatchTopLevel(fields map[string]json.RawMessage, items []map[string]json.RawMessage) error {
	var extra []string
	for name := range fields {
		if name != "intent_id" && name != "facts" {
			extra = append(extra, fmt.Sprintf("%q", name))
		}
	}
	if len(extra) == 0 {
		return nil
	}
	slices.Sort(extra)
	return fmt.Errorf("top-level field(s) %s are not allowed beside facts (%d item(s)): record_fact takes only {\"facts\":[...]}; put every field of a fact inside its facts item and send nothing else at the top level", strings.Join(extra, ", "), len(items))
}

func exactFactFields(in json.RawMessage, topLevel bool) (map[string]json.RawMessage, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(in, &fields); err != nil {
		return nil, err
	}
	if fields == nil {
		return nil, fmt.Errorf("record_fact input and each fact must be objects")
	}
	for name := range fields {
		switch name {
		case "summary", "detail", "evidence", "confidence", "source", "intent_id", "asset_ids", "tested_asset_ids":
		case "facts":
			if !topLevel {
				return nil, fmt.Errorf("unknown field %q", name)
			}
		default:
			return nil, fmt.Errorf("unknown field %q (field names are case-sensitive)", name)
		}
	}
	return fields, nil
}
