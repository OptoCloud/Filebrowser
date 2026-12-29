package files

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// stalled is an archive whose reading stands still until release is closed.
type stalled struct {
	started chan struct{}
	release chan struct{}
}

func (s stalled) ReadAt(p []byte, off int64) (int, error) {
	s.started <- struct{}{}
	<-s.release
	return 0, errors.New("gone")
}

// One user's slow archives take up that user's share of the readers, not
// everyone's: the user is refused at once, and others are still served.
func TestInspectArchivePerUser(t *testing.T) {
	ctx := context.Background()
	slow := stalled{make(chan struct{}, maxInspecting), make(chan struct{})}
	var wg sync.WaitGroup
	hold := func(user int64) {
		t.Helper()
		wg.Add(1)
		go func() {
			defer wg.Done()
			InspectArchive(ctx, user, slow, 1<<20, "application/x-tar", 10)
		}()
		select {
		case <-slow.started:
		case <-time.After(5 * time.Second):
			t.Fatalf("user %d was not given a reader", user)
		}
	}
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	tw.WriteHeader(&tar.Header{Name: "a.txt", Size: 1, Mode: 0o644})
	tw.Write([]byte("a"))
	tw.Close()
	read := func(ctx context.Context, user int64) error {
		_, err := InspectArchive(ctx, user, bytes.NewReader(tb.Bytes()), int64(tb.Len()), "application/x-tar", 10)
		return err
	}

	for range maxInspectingPerUser {
		hold(1)
	}
	if err := read(ctx, 1); !errors.Is(err, ErrArchiveBusy) {
		t.Fatalf("a user past their share: %v", err)
	}
	soon, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := read(soon, 2); err != nil {
		t.Fatalf("another user, while one holds their share: %v", err)
	}

	// In all, no more than maxInspecting are read at once, whoever asks.
	for user := int64(2); inspectingNow() < maxInspecting; user++ {
		hold(user)
	}
	brief, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if err := read(brief, 99); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("past the ceiling: %v", err)
	}

	close(slow.release)
	wg.Wait()
	if err := read(ctx, 1); err != nil {
		t.Fatalf("after the slow archives were let go: %v", err)
	}
	if n := inspectingNow(); n != 0 || len(inspecting.users) != 0 {
		t.Fatalf("readers still counted: %d, %v", n, inspecting.users)
	}
}

func inspectingNow() int { return len(inspecting.global) }
