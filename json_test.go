package traefik_mtls_authz

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestPolicyJSONUnicode(t *testing.T) {
	base, err := json.Marshal((*validConfig())["policy"])
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, literal, app, wantError string
	}{
		{"invalid-utf8", "\"test\xff\"", "", "valid UTF-8"},
		{"lone-high-surrogate", `"\uD800"`, "", "unpaired Unicode surrogate"},
		{"lone-low-surrogate", `"\udfff"`, "", "unpaired Unicode surrogate"},
		{"high-before-nonsurrogate", `"\uD83D\u0061"`, "", "unpaired Unicode surrogate"},
		{"high-before-escaped-backslash", `"\uD83D\\uDE00"`, "", "unpaired Unicode surrogate"},
		{"surrogate-pair", `"\uD83d\ude00"`, "\U0001f600", ""},
		{"escaped-backslash", `"\\uD800"`, `\uD800`, ""},
		{"replacement-character", "\"\ufffd\"", "\ufffd", ""},
		{"escaped-replacement-character", `"\uFFFD"`, "\ufffd", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := strings.Replace(string(base), `"app":"test"`, `"app":`+tc.literal, 1)
			cfg := map[string]interface{}{"policyJSON": doc}
			h, err := New(context.Background(), http.NotFoundHandler(), &cfg, "test")
			if tc.wantError != "" {
				if h != nil || err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("New returned handler=%t error=%v, want %q error", h != nil, err, tc.wantError)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := h.(*Middleware).policy.App; got != tc.app {
				t.Fatalf("decoded app = %q, want %q", got, tc.app)
			}
		})
	}
}

func TestPolicyJSONNestingBound(t *testing.T) {
	for _, tc := range []struct {
		name, open, inner, close string
	}{
		{"object", `{"a":`, `{"a":1}`, "}"},
		{"empty-object", `{"a":`, "{}", "}"},
		{"array", "[", "[1]", "]"},
		{"empty-array", "[", "[]", "]"},
	} {
		for _, depth := range []int{31, 32} {
			t.Run(fmt.Sprintf("%s/%d", tc.name, depth), func(t *testing.T) {
				nested := strings.Repeat(tc.open, depth-1) + tc.inner + strings.Repeat(tc.close, depth-1)
				err := validateJSON([]byte(`{"a":` + nested + `}`))
				if depth == 31 && err != nil {
					t.Fatal(err)
				}
				if depth == 32 && (err == nil || !strings.Contains(err.Error(), "nesting exceeds 32")) {
					t.Fatalf("err=%v", err)
				}
			})
		}
	}
}
