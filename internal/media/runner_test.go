package media

import (
	"strings"
	"testing"
)

func TestStderrBuffer(t *testing.T) {
	var buf stderrBuffer
	for _, chunk := range []string{"start", strings.Repeat("x", 8192), "end"} {
		n, err := buf.Write([]byte(chunk))
		if err != nil || n != len(chunk) {
			t.Fatalf("short write: %d, %v", n, err)
		}
	}
	if buf.buf.String() != "start"+strings.Repeat("x", 8192-5) {
		t.Fatal("expected only the first 8 KiB")
	}
}

func TestStdoutLimit(t *testing.T) {
	var b stdoutBuffer
	chunk := make([]byte, maxStdout)
	if n, err := b.Write(chunk); n != len(chunk) || err != nil || b.overflow {
		t.Fatal("rejected an exact fit")
	}
	for range 3 {
		if n, err := b.Write(chunk); n != len(chunk) || err != nil || !b.overflow || b.buf.Len() != maxStdout {
			t.Fatal("excess output was not drained and discarded")
		}
	}
}
