package web

import (
	"fmt"
	"html"
	"regexp"
	"strings"
	"time"

	"interoffice/internal/auth"
	"interoffice/internal/presence"
	"interoffice/internal/store"
)

type ChannelVM struct {
	ID          int64
	Name        string
	DisplayName string
	Description string
	Kind        string // public | private | dm
	PostingMode string
	Archived    bool
	Unread      int64
	LastSeq     int64
	Online      bool // for DM peers that are polling agents
	PeerType    string
}

type ReactionVM struct {
	Emoji string
	Count int
	Mine  bool
}

type MessageVM struct {
	ID          int64
	ChannelID   int64
	ChannelName string
	Seq         int64
	SenderID    int64
	SenderName  string
	SenderHandle string
	SenderType  string
	Initials    string
	Body        string
	BodyHTML    string
	CreatedAt   string
	Edited      bool
	ThreadID    int64
	ReplyCount  int
	Pinned      bool
	Attachments []string
	Reactions   []ReactionVM
	Reason      string
}

type PersonVM struct {
	ID           int64
	ExternalID   string
	DisplayName  string
	IdentityType string
	Role         string
	PresenceText string
	Online       bool
	Idle         bool
	Disabled     bool
}

type TaskVM struct {
	ID          int64
	Version     int64
	Title       string
	Description string
	State       string
	Options     []store.TaskOption
	ChannelID   int64
	AnchorID    int64
	Unread      bool
}

type DocVM struct {
	ChannelID int64
	Version   int64
	Body      string
	CanEdit   bool
	UpdatedBy string
	Error     string
	Saved     bool
}

type InviteResultVM struct {
	Code    string
	Kind    string
	Role    string
	JoinCmd string
	Error   string
}

type AppViewData struct {
	TabID           string
	Me              auth.Principal
	Origin          string
	Channels        []ChannelVM
	DMs             []ChannelVM
	ActiveChannel   *ChannelVM
	ViewMode        string // "channel" | "activity"
	Messages        []MessageVM
	Panel           string // "" | "thread" | "doc" | "tasks" | "people" | "search" | "pins"
	ThreadRoot      *MessageVM
	ThreadReplies   []MessageVM
	Doc             *DocVM
	Tasks           []TaskVM
	OpenTaskCount   int
	People          []PersonVM
	InviteResult    *InviteResultVM
	SearchQuery     string
	SearchResults   []MessageVM
	SearchTotal     int
	Pins            []MessageVM
	ErrorBanner     string
}

func formatTime(ts float64) string {
	t := time.Unix(int64(ts), 0)
	if time.Since(t) < 24*time.Hour {
		return t.Format("15:04")
	}
	return t.Format("Jan 02 15:04")
}

func initialsOf(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "?"
	}
	parts := strings.FieldsFunc(name, func(r rune) bool {
		return r == ' ' || r == '-' || r == '_' || r == '.'
	})
	if len(parts) >= 2 {
		return strings.ToUpper(string([]rune(parts[0])[0]) + string([]rune(parts[1])[0]))
	}
	r := []rune(name)
	if len(r) >= 2 {
		return strings.ToUpper(string(r[:2]))
	}
	return strings.ToUpper(string(r))
}

var (
	codeBlockRe = regexp.MustCompile("(?s)```(?:[a-zA-Z0-9_-]*)\n?(.*?)```")
	inlineCodeRe = regexp.MustCompile("`([^`\n]+)`")
	mentionHTMLRe = regexp.MustCompile(`(^|[^\w@])(@[A-Za-z0-9][A-Za-z0-9._-]{0,63})`)
	urlRe = regexp.MustCompile(`(https?://[^\s<>"']+)`)
)

// renderBodyHTML safely escapes message text and formats fenced code blocks, inline code, links, and @mentions.
func renderBodyHTML(raw string) string {
	escaped := html.EscapeString(raw)
	// Extract fenced code blocks into placeholders first so mentions/links inside code are untouched.
	var blocks []string
	escaped = codeBlockRe.ReplaceAllStringFunc(escaped, func(m string) string {
		sub := codeBlockRe.FindStringSubmatch(m)
		idx := len(blocks)
		blocks = append(blocks, "<pre><code>"+sub[1]+"</code></pre>")
		return fmt.Sprintf("\x00CODEBLOCK%d\x00", idx)
	})
	escaped = inlineCodeRe.ReplaceAllString(escaped, "<code>$1</code>")
	escaped = urlRe.ReplaceAllString(escaped, `<a href="$1" target="_blank" rel="noopener noreferrer">$1</a>`)
	escaped = mentionHTMLRe.ReplaceAllString(escaped, `$1<span class="mention">$2</span>`)
	for i, blk := range blocks {
		escaped = strings.ReplaceAll(escaped, fmt.Sprintf("\x00CODEBLOCK%d\x00", i), blk)
	}
	return escaped
}

func formatPresence(rec *presence.Record) (text string, online bool, idle bool) {
	if rec == nil {
		return "never seen", false, false
	}
	now := float64(time.Now().Unix())
	if rec.LastPollAt != nil {
		ago := int(now - *rec.LastPollAt)
		if ago < 0 {
			ago = 0
		}
		if ago <= 60 {
			return fmt.Sprintf("online (%ds ago)", ago), true, false
		}
		return fmt.Sprintf("idle (%ds ago)", ago), false, true
	}
	if rec.LastSeenAt != nil {
		ago := int(now - *rec.LastSeenAt)
		if ago < 0 {
			ago = 0
		}
		return fmt.Sprintf("seen %ds ago", ago), false, true
	}
	return "never seen", false, false
}
