package server

import (
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/db"
)

const maxTaskAssetRequestBytes = 512 << 10

func writeTaskAssetError(w http.ResponseWriter, err error) {
	writeMappedErr(w, err, 500,
		errRule{db.ErrTaskAssetInvalid, 400, ""},
		errRule{db.ErrTaskAssetTaskNotFound, 404, ""},
		errRule{db.ErrTaskAssetAssetNotFound, 404, ""},
	)
}

func (s *Server) attachTaskAssets(w http.ResponseWriter, r *http.Request) {
	task, req, ok := taskDecode[struct {
		AssetIDs      []int64            `json:"asset_ids"`
		SourceSummary string             `json:"source_summary"`
		Scope         companyScopeInputs `json:"scope"`
	}](s, w, r, maxTaskAssetRequestBytes)
	if !ok || checkCond(w, 400, req.Scope != nil && len(req.AssetIDs) > 0, "scope and asset_ids cannot be submitted together") {
		return
	}
	taskID, _ := parseTaskID(task.ID)
	var mutation any
	var err error
	if req.Scope != nil {
		mutation, err = s.m.Assets().RegisterTaskAssetScopes(taskID, req.Scope)
	} else {
		mutation, err = s.m.Assets().AttachAssetsToTask(taskID, req.AssetIDs, strings.TrimSpace(req.SourceSummary))
	}
	if err != nil {
		writeTaskAssetError(w, err)
	} else {
		task.Notify()
		writeJSON(w, 200, mutation)
	}
}

func (s *Server) detachTaskAsset(w http.ResponseWriter, r *http.Request) {
	task, ok := s.requireTask(w, r)
	if !ok {
		return
	}
	if assetID, ok := pathInt(r, "assetID"); !checkCond(w, 400, !ok, "bad asset id") {
		taskID, _ := parseTaskID(task.ID)
		if detached, err := s.m.Assets().DetachAssetFromTask(taskID, assetID); err != nil {
			writeTaskAssetError(w, err)
		} else if !checkCond(w, 404, !detached, "asset is not associated with this task") {
			task.Notify()
			writeJSON(w, 200, map[string]any{"detached": assetID})
		}
	}
}

func (s *Server) taskIntentAssets(w http.ResponseWriter, r *http.Request) {
	if task, ok := s.requireTask(w, r); ok {
		taskID, _ := parseTaskID(task.ID)
		if assets, err := s.m.Assets().IntentAssets(taskID); err != nil {
			writeTaskAssetError(w, err)
		} else {
			writeJSON(w, 200, map[string]any{"assets": assets})
		}
	}
}
