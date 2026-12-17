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
