package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestTuneArgs(t *testing.T) {
	for _, args := range [][]string{{"--threads", "0"}, {"--context", "1025"}, {"--reset", "--threads", "3"}, {"bad"}} {
		var stderr bytes.Buffer
		if code := run(append([]string{"tune"}, args...), os.Stdin, &bytes.Buffer{}, &stderr, false, false); code != 2 {
			t.Fatalf("%v: %d %s", args, code, stderr.String())
		}
	}
	host, port, _, key := startMockXbox(t, nil)
	t.Setenv("RUBYBOX_KEY", key)
	var out, stderr bytes.Buffer
	if code := run([]string{"--host", host, "--port", port, "tune", "--json"}, os.Stdin, &out, &stderr, false, false); code != 0 || !strings.Contains(out.String(), `"threads":2,"context":1024`) {
		t.Fatalf("code=%d output=%s %s", code, out.String(), stderr.String())
	}
}
