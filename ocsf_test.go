package mcpguard

import (
	"bytes"
	"strings"
	"testing"
)

func TestRedactStringParityAndBoundaries(t *testing.T) {
	ak1 := "AK" + "IA" + "Q7W9X2M4K8P6V3N5"
	ak2 := "AS" + "IA" + "Z2B4C6D8E1F3G5H7"
	ghp := "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1"
	ghr := "gh" + "r_" + "Z9y8X7w6V5u4T3s2R1q0P9"
	glpat := "gl" + "pat-" + "abcDEF1234567890_-xy"
	skLive := "sk" + "_live_" + "0123456789abcdef01234567"
	rkTest := "rk" + "_test_" + "abcdef0123456789abcd"
	gsk := "gsk" + "_" + "A1B2C3D4E5F6G7H8I9J0K1"
	hf := "hf" + "_" + "M1N2O3P4Q5R6S7T8U9V0W1"
	npm := "npm" + "_" + "Q1W2E3R4T5Y6U7I8O9P0A1"
	pypi := "pypi" + "-" + "AgEIcHlwaS5vcmcCJDEyMzQ1Njc4"
	aiza := "AI" + "za" + "SyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q"
	sg := "SG" + "." + "aBcDeFgHiJkLmN" + "." + "0123456789abcdefXYZ"
	xox := "xo" + "xa-" + "1234567890-abcdef"
	bearer := "Bear" + "er " + "tok_" + "9876543210abcdef"
	jwt := "ey" + "JhbGciOiJIUzI1NiJ9" + "." + "cGF5bG9hZDEyMw" + "." + "c2lnMTIzNDU2Nzg"

	cases := []struct {
		name string
		in   string
		want string
	}{
		{"underscore_ghp", "drop_" + ghp + ".txt", "drop_[REDACTED].txt"},
		{"back_to_back_aws", ak1 + "," + ak2, "[REDACTED],[REDACTED]"},
		{"extended_prefixes", "k1_" + ghr + " k2_" + glpat + " k3_" + skLive + " k4_" + rkTest + " k5_" + gsk + " k6_" + hf + " k7_" + npm + " k8_" + pypi + " k9_" + aiza + " k10_" + sg + " k11_" + xox,
			"k1_[REDACTED] k2_[REDACTED] k3_[REDACTED] k4_[REDACTED] k5_[REDACTED] k6_[REDACTED] k7_[REDACTED] k8_[REDACTED] k9_[REDACTED] k10_[REDACTED] k11_[REDACTED]"},
		{"bearer_and_jwt", "hdr=" + bearer + " jwt_" + jwt, "hdr=[REDACTED] jwt_[REDACTED]"},
		{"benign_npm_vars", "npm_lifecycle_event_name_long_var npm_config_cache_dir_override", "npm_lifecycle_event_name_long_var npm_config_cache_dir_override"},
		{"attached_bearer_word", "fooBearer abcdef12345", "fooBearer abcdef12345"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := RedactString(tc.in); got != tc.want {
				t.Fatalf("RedactString(%q)\n got: %q\nwant: %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestEmitAuditEventRedactsNestedArgs(t *testing.T) {
	var buf bytes.Buffer
	secret := "gsk" + "_" + "A1B2C3D4E5F6G7H8I9J0K1"
	err := EmitAuditEvent(&buf, AuditEvent{
		ActivityName: "tools/call",
		Status:       "Blocked",
		Detail:       "leaked_" + secret,
		Args: map[string]any{
			"nested": []any{
				map[string]any{"note": "val_" + secret, "apiKey": "plain"},
				"item_" + secret,
			},
		},
	})
	if err != nil {
		t.Fatalf("EmitAuditEvent: %v", err)
	}
	out := buf.String()
	if strings.Contains(out, secret) || strings.Contains(out, `"plain"`) {
		t.Fatalf("unredacted secret in audit output: %s", out)
	}
}
