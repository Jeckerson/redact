package redact_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"testing"
	"testing/slogtest"
	"time"

	"github.com/Jeckerson/redact"
)

// line runs fn with a logger that masks, and returns the one line it wrote.
func line(t *testing.T, fn func(*slog.Logger)) (map[string]any, string) {
	t.Helper()
	var buf bytes.Buffer
	fn(slog.New(redact.New().Handler(slog.NewJSONHandler(&buf, nil))))
	var got map[string]any
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("not one JSON object: %v\n%s", err, buf.String())
	}
	return got, buf.String()
}

type lazySecret struct{}

func (lazySecret) LogValue() slog.Value { return slog.StringValue("password=hunter2") }

// hidden has a password where encoding/json does not look, and where the text handler
// would print it.
type hidden struct {
	User     string
	password string
	Token    string `json:"-"`
}

// Every way to get a secret into a line. "hunter2" must not come out of any.
func TestHandler_NothingGetsPast(t *testing.T) {
	for name, fn := range map[string]func(*slog.Logger){
		"message":                  func(l *slog.Logger) { l.Info("failed: password=hunter2") },
		"text":                     func(l *slog.Logger) { l.Info("x", "err", "password=hunter2") },
		"secret name":              func(l *slog.Logger) { l.Info("x", "db_password", "hunter2") },
		"error":                    func(l *slog.Logger) { l.Info("x", "err", fmt.Errorf("a: %w", errors.New("password=hunter2"))) },
		"slice":                    func(l *slog.Logger) { l.Info("x", "args", []string{"password=hunter2"}) },
		"map":                      func(l *slog.Logger) { l.Info("x", "cfg", map[string]string{"password": "hunter2"}) },
		"struct":                   func(l *slog.Logger) { l.Info("x", "cfg", login{"ann", "hunter2"}) },
		"pointer to a struct":      func(l *slog.Logger) { l.Info("x", "cfg", &login{"ann", "hunter2"}) },
		"what JSON does not show":  func(l *slog.Logger) { l.Info("x", "cfg", hidden{"ann", "hunter2", "hunter2"}) },
		"bytes":                    func(l *slog.Logger) { l.Info("x", "token", []byte("hunter2")) },
		"raw JSON":                 func(l *slog.Logger) { l.Info("x", "body", json.RawMessage(`{"password":"hunter2"}`)) },
		"group":                    func(l *slog.Logger) { l.Info("x", slog.Group("db", "password", "hunter2")) },
		"group with a secret name": func(l *slog.Logger) { l.Info("x", slog.Group("password", "value", "hunter2")) },
		"standing attribute":       func(l *slog.Logger) { l.With("api_key", "hunter2").Info("x") },
		"under WithGroup":          func(l *slog.Logger) { l.WithGroup("db").Info("x", "secret", "hunter2") },
		"WithGroup, a secret name": func(l *slog.Logger) { l.WithGroup("password").Info("x", "value", "hunter2") },
		"standing, in such a group": func(l *slog.Logger) {
			l.WithGroup("password").With("value", "hunter2").WithGroup("a").Info("x", "b", "hunter2")
		},
		"LogValuer":                  func(l *slog.Logger) { l.Info("x", "v", lazySecret{}) },
		"LogValuer in a group":       func(l *slog.Logger) { l.Info("x", slog.Group("g", "v", lazySecret{})) },
		"anything under a bad name":  func(l *slog.Logger) { l.Info("x", "token", struct{ V []string }{[]string{"hunter2"}}) },
		"a group in an odd position": func(l *slog.Logger) { l.Info("x", "", slog.GroupValue(slog.String("password", "hunter2"))) },
	} {
		t.Run(name, func(t *testing.T) {
			if _, out := line(t, fn); strings.Contains(out, "hunter2") || strings.Contains(out, "aHVudGVyM") {
				t.Errorf("JSON handler: %s", out)
			}
			var buf bytes.Buffer
			fn(slog.New(redact.New().Handler(slog.NewTextHandler(&buf, nil))))
			if strings.Contains(buf.String(), "hunter2") {
				t.Errorf("text handler: %s", buf.String())
			}
		})
	}
}

// A line without a secret has to look as it does without this handler. Otherwise
// people who search the logs find out about it the hard way.
func TestHandler_ALineWithoutASecretIsTheSame(t *testing.T) {
	log := func(h slog.Handler) {
		slog.New(h).With("app", "shop").WithGroup("req").Info("done", "err", errors.New("plain failure"), "n", 7, "u", uint64(7),
			"f", 2.5, "ok", true, "d", 250*time.Millisecond, "at", time.Unix(0, 0).UTC(), "list", []string{"a", "b"}, "who", login{User: "ann"},
			"nothing", nil, "raw", []byte{0, 1}, "level", slog.LevelWarn, slog.Group("g", "a", "<b> & c"), slog.Group("empty"))
	}
	noTime := &slog.HandlerOptions{ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
		if len(groups) == 0 && a.Key == slog.TimeKey {
			return slog.Attr{}
		}
		return a
	}}
	var plain, masked bytes.Buffer
	log(slog.NewJSONHandler(&plain, noTime))
	log(redact.New().Handler(slog.NewJSONHandler(&masked, noTime)))
	var a, b any
	if err := errors.Join(json.Unmarshal(plain.Bytes(), &a), json.Unmarshal(masked.Bytes(), &b)); err != nil {
		t.Fatal(err)
	}
	if x, y := fmt.Sprint(a), fmt.Sprint(b); x != y {
		t.Errorf("without: %s\n   with: %s", x, y)
	}
}

func TestHandler_KeepsTheSourceLine(t *testing.T) {
	var buf bytes.Buffer
	slog.New(redact.New().Handler(slog.NewJSONHandler(&buf, &slog.HandlerOptions{AddSource: true}))).Info("x")
	if !strings.Contains(buf.String(), "slog_test.go") {
		t.Errorf("the source is not this file: %s", buf.String())
	}
}

func TestHandler_TheLevelIsThatOfTheHandlerBelow(t *testing.T) {
	h := redact.New().Handler(slog.NewJSONHandler(&bytes.Buffer{}, &slog.HandlerOptions{Level: slog.LevelWarn}))
	if h.Enabled(context.Background(), slog.LevelInfo) || !h.Enabled(context.Background(), slog.LevelError) {
		t.Error("the level is not the one of the handler below")
	}
}

// Go's own check that a handler keeps the rules of slog.Handler.
func TestHandler_IsAHandler(t *testing.T) {
	var buf bytes.Buffer
	slogtest.Run(t, func(*testing.T) slog.Handler {
		buf.Reset()
		return redact.New().Handler(slog.NewJSONHandler(&buf, nil))
	}, func(t *testing.T) map[string]any {
		got := map[string]any{}
		if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		return maps.Clone(got)
	})
}
