package store_test

import (
	"context"
	"testing"

	"filebrowser/internal/store"
	"filebrowser/internal/store/storetest"
)

// Migration 0015 bounds how long a failing pull is tried. The attempts that
// a server from before it had counted, under a rule without end, must not
// end the uploads it finds waiting: they start afresh.
func TestR2UploadsStartAfreshAtTheUpgrade(t *testing.T) {
	st := storetest.New(t)
	ctx := context.Background()
	pool := st.Pool()
	u, err := st.CreateUser(ctx, "rosa", "hash", "user", 0)
	if err != nil {
		t.Fatal(err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	// The table as 0014 left it, with what a server of then left in it.
	exec(`ALTER TABLE r2_uploads DROP CONSTRAINT r2_uploads_state_check, DROP COLUMN progress_bytes,
		DROP COLUMN progress_at, DROP COLUMN exempt, DROP COLUMN failing_since, DROP COLUMN interrupted`)
	exec(`DROP INDEX r2_uploads_user_pending`)
	exec(`DELETE FROM schema_migrations WHERE version = 15`)
	for id, was := range map[string]struct {
		state    string
		attempts int
	}{
		"waiting": {store.R2Uploaded, 40}, "stopped": {store.R2Pulling, 12}, "over": {store.R2Failed, 10}, "sending": {store.R2Uploading, 0},
	} {
		exec(`INSERT INTO r2_uploads (id, owner, user_id, dest_dir, name, size, part_size, object_key, upload_id, state, attempts)
			VALUES ($1, 'u:1', $2, 'rosa', 'a.bin', 10, 5, 'uploads/' || $1, 'up', $3, $4)`, id, u.ID, was.state, was.attempts)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	row := func(id string) *store.R2Upload {
		t.Helper()
		up, err := st.R2Upload(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return up
	}
	for _, id := range []string{"waiting", "stopped"} {
		if up := row(id); up.Attempts != 0 || up.FailingSince != nil || up.Interrupted != 0 || up.Exempt {
			t.Errorf("%s: %d attempts, failing since %v, %d interrupted, exempt %v", id, up.Attempts, up.FailingSince, up.Interrupted, up.Exempt)
		}
	}
	if up := row("over"); up.Attempts != 10 || up.State != store.R2Failed {
		t.Errorf("an upload that had ended: %s, %d attempts", up.State, up.Attempts)
	}
	// It is in line at once, not an hour after an attempt of the old server.
	in, err := st.R2UploadsIn(ctx, store.R2Uploaded, 20)
	if err != nil || len(in) != 1 || in[0].ID != "waiting" {
		t.Fatalf("in line after the upgrade: %d uploads (%v)", len(in), err)
	}
	// And the pull that the old server was stopped in counts as one that
	// failed just now.
	if err := st.RequeueInterruptedPulls(ctx); err != nil {
		t.Fatal(err)
	}
	if up := row("stopped"); up.State != store.R2Uploaded || up.Attempts != 1 || up.Interrupted != 1 || up.FailingSince == nil {
		t.Errorf("the interrupted pull: %s, %d attempts, %d interrupted, failing since %v", up.State, up.Attempts, up.Interrupted, up.FailingSince)
	}
	// A pull that returns with an error ends the row of those that did not.
	if ok, err := st.MoveR2Upload(ctx, "stopped", store.R2Uploaded, store.R2Pulling); err != nil || !ok {
		t.Fatalf("setup: %v", err)
	}
	since := row("stopped").FailingSince
	if err := st.RetryR2Upload(ctx, "stopped", "to be tried again"); err != nil {
		t.Fatal(err)
	}
	if up := row("stopped"); up.Attempts != 2 || up.Interrupted != 0 || up.FailingSince == nil || !up.FailingSince.Equal(*since) {
		t.Errorf("after a pull that failed: %d attempts, %d interrupted, failing since %v (was %v)", up.Attempts, up.Interrupted, up.FailingSince, since)
	}
}

// What one user's pending uploads hold is counted apart for the user's own
// and for those through the user's drop links, and an administrator's own
// (exempt) not at all.
func TestR2PendingOf(t *testing.T) {
	st := storetest.New(t)
	ctx := context.Background()
	u, err := st.CreateUser(ctx, "rosa", "hash", "admin", 0)
	if err != nil {
		t.Fatal(err)
	}
	other, err := st.CreateUser(ctx, "sam", "hash", "user", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, up := range []store.R2Upload{
		{ID: "own", Owner: "u:1", UserID: u.ID, Size: 1},
		{ID: "own2", Owner: "u:1", UserID: u.ID, Size: 2},
		{ID: "session", Owner: "u:1", UserID: u.ID, Size: 4, Exempt: true},
		{ID: "link7", Owner: "s:7", UserID: u.ID, Size: 8},
		{ID: "link7b", Owner: "s:7", UserID: u.ID, Size: 16},
		{ID: "link8", Owner: "s:8", UserID: u.ID, Size: 32},
		{ID: "ended", Owner: "u:1", UserID: u.ID, Size: 64},
		{ID: "theirs", Owner: "u:2", UserID: other.ID, Size: 128},
	} {
		up.DestDir, up.Name, up.PartSize, up.ObjectKey, up.UploadID = "rosa", "a.bin", 5, "uploads/"+up.ID, "up"
		if err := st.CreateR2Upload(ctx, &up); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.FinishR2Upload(ctx, "ended", store.R2Uploading, store.R2Expired, "", "cancelled"); err != nil {
		t.Fatal(err)
	}
	// One that is past being sent still holds its bytes, but is not counted
	// among those being sent.
	if ok, err := st.BeginR2Completion(ctx, "link7b", []byte(`[]`)); err != nil || !ok {
		t.Fatalf("setup: %v", err)
	}
	for owner, want := range map[string]store.R2Held{
		"u:1": {OwnBytes: 3, LinkBytes: 56, Sending: 2},
		"s:7": {OwnBytes: 3, LinkBytes: 56, Sending: 1},
		"s:8": {OwnBytes: 3, LinkBytes: 56, Sending: 1},
		"s:9": {OwnBytes: 3, LinkBytes: 56, Sending: 0},
	} {
		if got, err := st.R2PendingOf(ctx, u.ID, owner); err != nil || got != want {
			t.Errorf("held for %s: %+v, want %+v (%v)", owner, got, want, err)
		}
	}
}
