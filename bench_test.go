package redact_test

import (
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/Jeckerson/redact"
)

// The line a web server writes for each request.
func benchmarkLine(b *testing.B, h slog.Handler) {
	log := slog.New(h)
	b.ReportAllocs()
	for b.Loop() {
		log.Info("http request", "method", "POST", "path", "/api/messages", "status", 200, "latency_ms", int64(412))
	}
}

func BenchmarkLine_Plain(b *testing.B) { benchmarkLine(b, slog.NewJSONHandler(io.Discard, nil)) }

func BenchmarkLine_Masked(b *testing.B) {
	benchmarkLine(b, redact.New().Handler(slog.NewJSONHandler(io.Discard, nil)))
}

// Four kilobytes of ordinary text, and the same with a secret in each paragraph.
func BenchmarkString(b *testing.B) {
	prose := strings.Repeat("The login page answers 500 since the last deploy, see https://tracker.example.com/browse/PROJ-1234 at 10:15. ", 38)
	r := redact.New()
	for name, text := range map[string]string{
		"prose":   prose,
		"secrets": strings.ReplaceAll(prose, "at 10:15", "password=hunter2"),
	} {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(text)))
			b.ReportAllocs()
			for b.Loop() {
				r.String(text)
			}
		})
	}
}
