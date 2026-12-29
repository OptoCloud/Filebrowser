// Package uploads integrates tus resumable uploads.
//
// Uploads are staged in a reserved directory on the destination's filesystem
// (see rootStore) and renamed into place when complete, so they never need to
// be copied.
package uploads

import (
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	tushandler "github.com/tus/tusd/v2/pkg/handler"
	"github.com/tus/tusd/v2/pkg/memorylocker"
	expslog "golang.org/x/exp/slog"

	"filebrowser/internal/audit"
	"filebrowser/internal/files"
	"filebrowser/internal/shares"
)

const (
	AppPrefix   = "/api/uploads/"
	SharePrefix = "/_upload/"
	// ShareHeader carries the share token on share-origin upload requests.
	ShareHeader = "X-Share-Token"

	// Where uploads started by older versions keep their server-side facts
	// (MetaData); new ones use Storage (see storageOwner).
	legacyOwner = "fb_owner"
	legacyDir   = "fb_dir"
	legacyName  = "fb_name"
)

type Uploads struct {
	files   *files.Service
	shares  *shares.Service
	audit   *audit.Logger
	store   rootStore
	maxSize int64
	// failedLookup rate-limits invalid share tokens per client IP, and
	// allowDrop the uploads a client starts through drop links.
	failedLookup func(ip string) bool
	allowDrop    func(ip string) bool

	App   http.Handler
	Share http.Handler

	// r2 is set when large uploads go through a bucket (see EnableR2).
	r2 *R2
}

// dropStale is how long an upload through a drop link may stand still.
const dropStale = 2 * time.Hour

type shareCtxKey struct{}

// failedLookup is called for each invalid share token, and allowDrop for each
// upload started through a drop link; returning false answers 429.
func New(fsvc *files.Service, sh *shares.Service, al *audit.Logger, appOrigin, shareOrigin string, maxSize int64,
	failedLookup, allowDrop func(ip string) bool) (*Uploads, error) {
	u := &Uploads{files: fsvc, shares: sh, audit: al, maxSize: maxSize, failedLookup: failedLookup, allowDrop: allowDrop}
	// What an upload holds is given back when its staged data is removed,
	// however that comes about (see rootUpload.Terminate).
	u.store = rootStore{fs: fsvc.FS, ended: u.release}
	u.restoreReservations()
	// One process serves all uploads, so in-memory locks suffice.
	locker := memorylocker.New()

	mk := func(base string, create func(tushandler.HookEvent) (tushandler.HTTPResponse, tushandler.FileInfoChanges, error),
		finish func(tushandler.HookEvent) (tushandler.HTTPResponse, error)) (*tushandler.Handler, error) {
		composer := tushandler.NewStoreComposer()
		u.store.UseIn(composer)
		locker.UseIn(composer)
		return tushandler.NewHandler(tushandler.Config{
			BasePath:             base,
			StoreComposer:        composer,
			MaxSize:              maxSize,
			DisableDownload:      true,
			DisableConcatenation: true,
			// Same-origin only: never emit CORS headers.
			Cors:                    &tushandler.CorsConfig{Disable: true},
			PreUploadCreateCallback: create,
			PreFinishResponseCallback: func(ev tushandler.HookEvent) (tushandler.HTTPResponse, error) {
				return u.finished(ev, finish)
			},
			// tusd logs every request at info level; keep only warnings.
			Logger: expslog.New(expslog.NewJSONHandler(os.Stderr, &expslog.HandlerOptions{Level: expslog.LevelWarn})).With("component", "tus"),
		})
	}
	app, err := mk(appOrigin+AppPrefix, u.appCreate, u.appFinish)
	if err != nil {
		return nil, err
	}
	share, err := mk(shareOrigin+SharePrefix, u.shareCreate, u.shareFinish)
	if err != nil {
		return nil, err
	}
	u.App = http.StripPrefix(strings.TrimSuffix(AppPrefix, "/"), u.guard(app, u.appOwner))
	u.Share = http.StripPrefix(strings.TrimSuffix(SharePrefix, "/"), u.withShare(u.guard(share, u.shareOwner)))
	return u, nil
}

// A transient failure keeps the staged data and its reservation until
// resume, cancellation or cleanup. GetUpload makes the next PATCH run the
// finish hook again. An empty POST has no bytes or resume URL to recover.
func (u *Uploads) finished(ev tushandler.HookEvent, finish func(tushandler.HookEvent) (tushandler.HTTPResponse, error)) (tushandler.HTTPResponse, error) {
	resp, err := finish(ev)
	if err != nil {
		if e, ok := errors.AsType[tushandler.Error](err); !ok || e.HTTPResponse.StatusCode < 500 || ev.Upload.Size == 0 {
			u.discard(ev.Context, ev.Upload)
		}
		return resp, err
	}
	// Placed: the file itself now counts against the quota.
	u.files.Release(ev.Upload.ID)
	return resp, nil
}

// moveIn moves the staged file into dir (made if need be) as name, or as the
// next free variant of it: nothing is ever overwritten.
func (u *Uploads) moveIn(staged, dir, name string) (string, error) {
	fsys := u.files.FS
	if err := fsys.MkdirAll(dir); err != nil {
		return "", err
	}
	// Another upload (or a new file) can take the free name between
	// UniquePath and Move; Move never overwrites, so try the next name.
	var final string
	var err error
	for range 5 {
		want := files.Join(dir, name)
		if len(name) > maxNameLen-len(" (9999)") {
			// A name this near the length limit leaves no room for a number
			// (and asking after a name that is too long is an error, not a
			// no): if it is taken, the variants are those of a shorter one.
			if _, err := fsys.Lstat(want); !errors.Is(err, files.ErrNotFound) {
				want = files.Join(dir, roomy(name))
			}
		}
		final, err = fsys.UniquePath(want)
		if errors.Is(err, files.ErrExists) {
			// Every numbered variant is taken. The file is stored all the
			// same: whether it is must not depend on what is there.
			final, err = files.Join(dir, tagged(name)), nil
		}
		if err != nil {
			break
		}
		if err = fsys.Move(staged, final); !errors.Is(err, files.ErrExists) {
			break
		}
	}
	return final, err
}
