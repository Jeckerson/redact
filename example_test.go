package redact_test

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"regexp"

	"github.com/Jeckerson/redact"
)

func Example() {
	r := redact.New()
	fmt.Println(r.String("login failed: DB_PASSWORD=hunter2 host=db.example.com"))
	fmt.Println(r.String("connect: postgres://app:hunter2@db.example.com/shop"))
	fmt.Println(r.String("card 4111 1111 1111 1111 was declined"))
	// Output:
	// login failed: DB_PASSWORD=«[REDACTED:secret]» host=db.example.com
	// connect: postgres://app:«[REDACTED:url]»@db.example.com/shop
	// card «[REDACTED:card]»1111 was declined
}

func ExampleRedactor_Handler() {
	noTime := func(_ []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey {
			return slog.Attr{}
		}
		return a
	}
	next := slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{ReplaceAttr: noTime})
	log := slog.New(redact.New().Handler(next))

	type config struct {
		Host     string
		Password string
	}
	log.Info("starting", "config", config{"db.example.com", "hunter2"})
	log.Error("sign-in failed", "err", fmt.Errorf("status 401 for token=%s", "abc123"))
	// Output:
	// {"level":"INFO","msg":"starting","config":{"Host":"db.example.com","Password":"«[REDACTED:secret]»"}}
	// {"level":"ERROR","msg":"sign-in failed","err":"status 401 for token=«[REDACTED:secret]»"}
}

func ExampleRedactor_JSON() {
	body := json.RawMessage(`{"user":"ann","password":"hunter2","note":"token=abc123"}`)
	fmt.Println(string(redact.New().JSON(body)))
	// Output:
	// {"note":"token=«[REDACTED:secret]»","password":"«[REDACTED:secret]»","user":"ann"}
}

func ExampleRedactor_Map() {
	details := map[string]any{
		"action": "invite",
		"header": map[string]string{"X-Api-Key": "abc123"},
	}
	fmt.Println(redact.New().Map(details))
	// Output:
	// map[action:invite header:map[X-Api-Key:«[REDACTED:secret]»]]
}

// A name counts in every spelling, and when a longer name ends in it.
func ExampleWithKeys() {
	r := redact.New(redact.WithKeys("badge code", "contraseña"))
	fmt.Println(r.String("STAFF_BADGE_CODE=4711 contraseña: hunter2"))
	// Output:
	// STAFF_BADGE_CODE=«[REDACTED:secret]» contraseña: «[REDACTED:secret]»
}

func ExampleWithPattern() {
	r := redact.New(redact.WithPattern("employee", regexp.MustCompile(`\bEMP-[0-9]{6}\b`)))
	fmt.Println(r.String("asked by EMP-123456"))
	// Output:
	// asked by «[REDACTED:employee]»
}
