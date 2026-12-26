package redact_test

import (
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Jeckerson/redact"
)

const secret = "«[REDACTED:secret]»"

type named string

type login struct {
	User     string `json:"user"`
	Password string `json:"password"`
}

type brokenError struct{ detail string }

func (e *brokenError) Error() string { return e.detail }

func TestJSON(t *testing.T) {
	r := redact.New()
	for _, tc := range []struct{ name, in, want string }{
		{"text in a value", `{"a":{"b":"Bearer abc123def"},"c":["password=x"]}`, `{"a":{"b":"Bearer «[REDACTED:bearer]»"},"c":["password=` + secret + `"]}`},
		{"secret name", `{"password":"hunter2"}`, `{"password":"` + secret + `"}`},
		{"longer secret name", `{"accessToken":"abc","db_password":"x"}`, `{"accessToken":"` + secret + `","db_password":"` + secret + `"}`},
		{"list under a secret name", `{"tokens":["a"],"token":["a","b"]}`, `{"token":["` + secret + `","` + secret + `"],"tokens":["a"]}`},
		{"object under a secret name", `{"password":{"value":"hunter2","set":true}}`, `{"password":{"set":true,"value":"` + secret + `"}}`},
		{"number under a secret name", `{"passcode":1234}`, `{"passcode":"` + secret + `"}`},
		{"nothing under a secret name", `{"password":null,"token":"","secret":false}`, `{"password":null,"secret":false,"token":""}`},
		{"sign-in state", `{"state":"` + fakeNonce + `"}`, `{"state":"«[REDACTED:oauth]»"}`},
		{"state of something else", `{"state":"open"}`, `{"state":"open"}`},
		{"secret as a name", `{"` + fakeGitHub + `":1}`, `{"«[REDACTED:github]»":1}`},
		{"JSON in a string", `{"body":"{\"password\":\"hunter2\"}"}`, `{"body":"{\"password\":\"` + secret + `\"}"}`},
		{"value that ends at a quote", `{"text":"password=hunter2","id":"act-1"}`, `{"id":"act-1","text":"password=` + secret + `"}`},
		{"large number", `{"id":1234567890123456789}`, `{"id":1234567890123456789}`},
		{"card as a number", `{"n":4111111111111111}`, `{"n":"«[REDACTED:card]»1111"}`},
		{"not an object", `"password=hunter2"`, `"password=` + secret + `"`},
		{"other values", `[1,2.50,true,null,"x"]`, `[1,2.50,true,null,"x"]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := r.JSON(json.RawMessage(tc.in))
			if string(got) != tc.want {
				t.Errorf("JSON(%s)\n got %s\nwant %s", tc.in, got, tc.want)
			}
			if !json.Valid(got) {
				t.Errorf("%s is not valid JSON", got)
			}
		})
	}
}

// What cannot be read cannot be searched, so it is dropped and not passed on.
func TestJSON_WhatIsNotJSONIsDropped(t *testing.T) {
	r := redact.New()
	for name, in := range map[string]string{
		"nothing":        "",
		"broken":         `{not json`,
		"two documents":  `{"a":1} {"password":"hunter2"}`,
		"text behind it": `{"a":1} password=hunter2`,
		// Masking this as text gives valid JSON, with the first password in it.
		"broken only where a secret is": "{\"password\":\"hunter2\",\"e\":\"token='a\nb'\"}",
	} {
		if got := r.JSON(json.RawMessage(in)); got != nil {
			t.Errorf("%s: JSON = %s, want nil", name, got)
		}
	}
}

func TestMap_LooksIntoEveryType(t *testing.T) {
	r := redact.New()
	text := "password=hunter2"
	for name, tc := range map[string]struct{ in, want any }{
		"string":            {text, "password=" + secret},
		"named string":      {named(text), "password=" + secret},
		"pointer to string": {&text, "password=" + secret},
		"[]string":          {[]string{text, "ok"}, []any{"password=" + secret, "ok"}},
		"map[string]string": {map[string]string{"password": "hunter2"}, map[string]any{"password": secret}},
		"[]map":             {[]map[string]any{{"password": "hunter2"}}, []any{map[string]any{"password": secret}}},
		"struct":            {login{"ann", "hunter2"}, map[string]any{"user": "ann", "password": secret}},
		"error":             {errors.New(text), "password=" + secret},
		"raw JSON":          {json.RawMessage(`{"password":"hunter2"}`), json.RawMessage(`{"password":"` + secret + `"}`)},
		"bytes":             {[]byte(text), "password=" + secret},
		"bytes, no secret":  {[]byte("ok"), []byte("ok")},
		"int":               {42, 42},
		"small int":         {int32(42), int32(42)},
		"unsigned":          {uint(42), uint(42)},
		"card as an int":    {int64(4111111111111111), "«[REDACTED:card]»1111"},
		"float":             {2.5, 2.5},
		"bool":              {true, true},
		"nil":               {nil, nil},
		"time":              {time.Unix(0, 0).UTC(), time.Unix(0, 0).UTC()},
		"duration":          {time.Second, time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			got := r.Map(map[string]any{"v": tc.in})["v"]
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %#v, want %#v", got, tc.want)
			}
		})
	}
}

// A value that cannot be searched is replaced. Passing it on would be a guess that
// there is no secret in it.
func TestMap_WhatCannotBeReadIsReplaced(t *testing.T) {
	r := redact.New()
	loop := map[string]any{}
	loop["self"], loop["again"], loop["and again"] = loop, loop, loop // two ways or more never end
	var missing *brokenError
	for name, in := range map[string]any{
		"channel":              make(chan int),
		"function":             func() {},
		"not a number":         []float64{math.NaN()},
		"map that has itself":  loop,
		"error that is absent": error(missing),
	} {
		t.Run(name, func(t *testing.T) {
			out, err := json.Marshal(r.Map(map[string]any{"v": in}))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(out), "«[REDACTED:unreadable]»") {
				t.Errorf("got %.200s", out)
			}
		})
	}
}

// Callers go on using the map they passed in.
func TestMap_LeavesItsArgumentAlone(t *testing.T) {
	list := []any{"password=hunter2"}
	in := map[string]any{"err": "password=hunter2", "list": list, "nested": map[string]any{"token": "abc"}}
	redact.New().Map(in)
	want := map[string]any{"err": "password=hunter2", "list": []any{"password=hunter2"}, "nested": map[string]any{"token": "abc"}}
	if !reflect.DeepEqual(in, want) {
		t.Errorf("the argument is now %v", in)
	}
}

func TestMap_NilStaysNil(t *testing.T) {
	if got := redact.New().Map(nil); got != nil {
		t.Errorf("Map(nil) = %v, want nil", got)
	}
}

func TestField(t *testing.T) {
	r := redact.New()
	for _, tc := range []struct{ name, value, want string }{
		{"token", "an-unremarkable-string", secret},
		{"Authorization", "Bearer xyz", secret},
		{"Set-Cookie", "a=b", secret},
		{"err", "call failed: password=hunter2", "call failed: password=" + secret},
		{"conv_id", "42", "42"},
		{"token_count", "1234", "1234"},
		{"issue_key", "PROJ-1", "PROJ-1"},
		{"password", "", ""},
	} {
		if got := r.Field(tc.name, tc.value); got != tc.want {
			t.Errorf("Field(%q, %q) = %q, want %q", tc.name, tc.value, got, tc.want)
		}
	}
}

// Text, JSON, Go values and single fields share one list of names. A name that only
// one of them knew would be a leak in the others.
func TestNames_CountEverywhere(t *testing.T) {
	r := redact.New(redact.WithKeys("badge code"))
	for name, isSecret := range map[string]bool{
		"password": true, "DB_PASSWORD": true, "dbPassword": true, "passwd": true, "pwd": true, "SMTP_PASS": true, "smtpPass": true,
		"passphrase": true, "client_secret": true, "clientSecret": true, "refresh_token": true, "id-token": true, "x-api-key": true,
		"apiKey": true, "APIKey": true, "private_key": true, "AWS_SECRET_ACCESS_KEY": true, "credentials": true, "cookie": true,
		"PASSWORD_2": true, "badge_code": true, "STAFF_BADGE_CODE": true, "badgeCode": true,
		"token_count": false, "tokens": false, "key": false, "issue_key": false, "bypass": false, "compass": false, "encompass": false,
		"password_hint": false, "secretary": false, "code": false, "error_code": false, "forbadge_code": false,
	} {
		want := "plain"
		if isSecret {
			want = secret
		}
		if got := r.Field(name, "plain"); got != want {
			t.Errorf("Field(%q) = %q, want %q", name, got, want)
		}
		if got := r.Map(map[string]any{name: "plain"})[name]; got != want {
			t.Errorf("Map with %q = %q, want %q", name, got, want)
		}
		if got := string(r.JSON(json.RawMessage(`{"` + name + `":"plain"}`))); got != `{"`+name+`":"`+want+`"}` {
			t.Errorf("JSON with %q = %s", name, got)
		}
		if name == "cookie" {
			continue // in text it is a header, and needs a name and a value in it
		}
		if got := r.String(name + "=plain"); got != name+"="+want {
			t.Errorf("String with %q = %q", name, got)
		}
	}
}

func TestWithPattern(t *testing.T) {
	r := redact.New(
		redact.WithPattern("badge", regexp.MustCompile(`\bBDG-[0-9]{6}\b`)),
		redact.WithPattern("pin", regexp.MustCompile(`pin is ([0-9]{4})`)),
		redact.WithPattern("nothing", regexp.MustCompile(`z*`)),
	)
	in := "badge BDG-123456, pin is 1234, password=x"
	want := "badge «[REDACTED:badge]», pin is «[REDACTED:pin]», password=" + secret
	if got := r.String(in); got != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// The built-in names are English. Others are added, also those of several words.
func TestWithKeys_InOtherLanguages(t *testing.T) {
	r := redact.New(redact.WithKeys("palavra-passe", "contraseña", "mot de passe"))
	in := "Palavra-passe: hunter2, contraseña=hunter2, le mot de passe: hunter2, une passe: 3"
	want := "Palavra-passe: " + secret + ", contraseña=" + secret + ", le mot de passe: " + secret + ", une passe: 3"
	if got := r.String(in); got != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
	if got := r.Field("contraseña", "hunter2"); got != secret {
		t.Errorf("Field = %q", got)
	}
}

func TestOptions_RefuseWhatCannotWork(t *testing.T) {
	for name, option := range map[string]func(){
		"a name without letters": func() { redact.WithKeys("ok", " _ ") },
		"a name of digits":       func() { redact.WithKeys("123") },
		"no pattern":             func() { redact.WithPattern("x", nil) },
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Error("no panic")
				}
			}()
			option()
		})
	}
}
