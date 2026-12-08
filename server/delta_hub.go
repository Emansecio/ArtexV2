package server

type DeltaMsg struct {
	Event string `json:"event"`
	Data  any    `json:"data"`
}

type DeltaFrame struct {
	Worker   string `json:"worker,omitempty"`
	IntentID *int64 `json:"intent_id,omitempty"`
	MainSeg  *int   `json:"main_seg,omitempty"`
	Kind     string `json:"kind"`
	Text     string `json:"text,omitempty"`
	Reset    bool   `json:"reset,omitempty"`
}

type DeltaHub struct{ pubSubHub[DeltaMsg] }

func NewDeltaHub() *DeltaHub { return &DeltaHub{newPubSubHub[DeltaMsg]()} }

func (h *DeltaHub) Publish(channel string, msg DeltaMsg) {
	if h != nil {
		h.pubSubHub.Publish(channel, msg)
	}
}
