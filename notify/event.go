package notify

// Snapshot is the JSONB payload stored in notification_events.snapshot so
// notifications reflect finding state at event time without DB joins.
type Snapshot struct {
	Kind       string  `json:"kind"`
	FindingID  int64   `json:"finding_id"`
	TaskID     int64   `json:"task_id"`
	VulnClass  string  `json:"vulnclass"`
	Name       string  `json:"name"`
	Severity   string  `json:"severity"`
	Summary    string  `json:"summary"`
	AssetIDs   []int64 `json:"asset_ids"`
	FromStatus string  `json:"from_status,omitempty"`
	ToStatus   string  `json:"to_status,omitempty"`
}

// Item is a single vulnerability rendered by notification channels.
type Item struct {
	FindingID  int64
	Name       string
	VulnClass  string
	Severity   string
	Summary    string
	Assets     []string // resolved display names filled by caller
	DetailURL  string   // omitted when public_base_url is unset
	FromStatus string   // status-change events only
	ToStatus   string
}

// IsStatusChange reports whether this item is a status-change event.
func (i Item) IsStatusChange() bool { return i.FromStatus != "" || i.ToStatus != "" }

// Title returns the display title: Name, falling back to VulnClass or a placeholder.
func (i Item) Title() string {
	if i.Name != "" {
		return i.Name
	}
	if i.VulnClass != "" {
		return i.VulnClass
	}
	return "(unnamed vulnerability)"
}

// Message is the payload for one channel send (single push or digest batch).
type Message struct {
	Items         []Item  // must be non-empty
	Batch         bool    // true renders a digest message
	WindowMinutes int     // digest window in minutes (Batch=true)
	HomeURL       string  // platform dashboard link (optional)
	Limits        *Limits // nil uses defaults; zero fields disable truncation
}

// Limits configures render-time truncation (0 disables truncation).
type Limits struct {
	SummaryRunes int
	AssetsShown  int
}

func (m Message) limits() Limits {
	if m.Limits == nil {
		return Limits{SummaryRunes: DefaultMaxSummaryRunes, AssetsShown: DefaultMaxAssetsShown}
	}
	return *m.Limits
}
