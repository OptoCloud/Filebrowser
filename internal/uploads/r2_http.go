package uploads

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	tushandler "github.com/tus/tusd/v2/pkg/handler"

	"filebrowser/internal/auth"
	"filebrowser/internal/files"
	"filebrowser/internal/httpx"
	"filebrowser/internal/r2"
	"filebrowser/internal/shares"
	"filebrowser/internal/store"
)

func (r *R2) serve(w http.ResponseWriter, req *http.Request, a *r2Actor) {
	req.Body = http.MaxBytesReader(w, req.Body, 64<<10)
	op := req.URL.Path[strings.LastIndex(req.URL.Path, "/")+1:]
	switch {
	case req.Method == http.MethodPost && op == "begin":
		r.begin(w, req, a)
	case req.Method == http.MethodPost && op == "sign":
		r.sign(w, req, a)
	case req.Method == http.MethodPost && op == "complete":
		r.complete(w, req, a)
	case req.Method == http.MethodPost && op == "abort":
		r.abort(w, req, a)
	case req.Method == http.MethodGet && op == "status":
		r.status(w, req, a)
	default:
		httpx.Error(w, http.StatusNotFound, "not found")
	}
}

// partCount and partLen describe how a file of size is cut into parts.
func partCount(size, partSize int64) int { return int((size + partSize - 1) / partSize) }

func partLen(size, partSize int64, n int) int64 {
	if n == partCount(size, partSize) {
		return size - int64(n-1)*partSize
	}
	return partSize
}

// r2Begin is what a client says of the file it wants to send.
type r2Begin struct {
	Dir          string `json:"dir"`
	Name         string `json:"name"`
	RelativePath string `json:"relative_path"`
	Uploader     string `json:"uploader"`
	Size         int64  `json:"size"`
}

// r2ObjectPrefix is where uploads lie in the bucket, by upload id.
const r2ObjectPrefix = "uploads/"

// refuse answers with a rejection, saying when to try again where that helps.
func refuse(w http.ResponseWriter, err error) {
	status, msg := rejection(err)
	switch status {
	case http.StatusTooManyRequests:
		w.Header().Set("Retry-After", "60")
	case http.StatusServiceUnavailable:
		w.Header().Set("Retry-After", "600")
	}
	httpx.Error(w, status, msg)
}

// begin starts an upload: it decides where the file would go and whether it
// may, reserves what it will take, and opens the upload in the bucket.
func (r *R2) begin(w http.ResponseWriter, req *http.Request, a *r2Actor) {
	var in r2Begin
	if !httpx.Decode(w, req, &in) {
		return
	}
	ctx := req.Context()
	dir, name, lim, err := r.plan(ctx, a, in)
	if err != nil {
		refuse(w, err)
		return
	}
	if err := r.claimRoom(ctx, a, in.Size); err != nil {
		refuse(w, err)
		return
	}
	// Once open has recorded the upload, it counts among the pending ones.
	defer r.unclaimRoom(a, in.Size)
	id := auth.NewToken(16)
	undo, err := r.reserve(ctx, a, id, in.Size, lim)
	if err != nil {
		refuse(w, err)
		return
	}
	// Parts are all of one size but the last; a very large file gets larger parts.
	partSize := r.cfg.PartSize
	for partCount(in.Size, partSize) > r2MaxParts {
		partSize *= 2
	}
	up := &store.R2Upload{ID: id, Owner: a.owner, UserID: a.user.ID, DestDir: dir, Name: name, Size: in.Size,
		PartSize: partSize, ObjectKey: r2ObjectPrefix + id}
	if err := r.open(ctx, up); err != nil {
		undo()
		slog.Error("r2 begin", "err", err)
		httpx.Error(w, http.StatusBadGateway, "the upload could not be started")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"id": id, "part_size": partSize, "parts": partCount(in.Size, partSize)})
}

// plan decides where the file of in would be stored, and whether it may be:
// the size, the destination and, on a drop link, the link's own limits and
// rate. Errors are rejections.
func (r *R2) plan(ctx context.Context, a *r2Actor, in r2Begin) (dir, name string, lim shares.Limits, err error) {
	if in.Size <= 0 || in.Size > r.u.maxSize {
		return "", "", lim, reject(http.StatusRequestEntityTooLarge, "file too large")
	}
	meta := tushandler.MetaData{"filename": in.Name, "dir": in.Dir, "relativePath": in.RelativePath, metaUploader: in.Uploader}
	if a.share != nil {
		if r.u.allowDrop != nil && !r.u.allowDrop(httpx.LimitKey(ctx)) {
			return "", "", lim, reject(http.StatusTooManyRequests, "too many uploads, try again later")
		}
		return r.u.dropPlan(a.share, meta, in.Size)
	}
	dir, name, err = r.u.userTarget(a.access, meta)
	return dir, name, lim, err
}

// r2Claim is what the uploads one user is beginning will hold.
type r2Claim struct {
	bytes int64
	n     int
}

// limited reports whether a's uploads count against one user's share of the
// room. An administrator's own do not: they could change the limit anyway,
// and a server with one user is theirs to fill. What comes through a drop
// link always does, whoever made the link.
func (a *r2Actor) limited() bool { return a.share != nil || !a.user.IsAdmin() }

// userRoom is the share of the room that one user's uploads may hold.
func (r *R2) userRoom() int64 {
	if n := r.cfg.MaxPendingBytesPerUser; n > 0 {
		return min(n, r.cfg.MaxPendingBytes)
	}
	return r.cfg.MaxPendingBytes / 2
}

// claimRoom takes room in the bucket for an upload of size bytes that is
// being begun (what the bucket may hold at once is bounded, being what it can
// cost), until unclaimRoom. The room is shared, and holding it costs nothing
// until the upload is sent, so no one user may take all of it: the uploads
// counted against one user's quota (their own and those through their drop
// links) hold at most userRoom together, and r2MaxSending of them at most
// are being sent. Errors are rejections.
func (r *R2) claimRoom(ctx context.Context, a *r2Actor, size int64) error {
	busy := reject(http.StatusServiceUnavailable, "too many large uploads are in progress, try again later")
	r.roomMu.Lock()
	defer r.roomMu.Unlock()
	pending, err := r.store.R2PendingBytes(ctx)
	if err != nil {
		slog.Error("r2 pending", "err", err)
		return reject(http.StatusInternalServerError, "internal error")
	}
	if size > r.cfg.MaxPendingBytes-pending-r.opening {
		return busy
	}
	if a.limited() {
		room := r.userRoom()
		if size > room {
			// Waiting will not help.
			return reject(http.StatusRequestEntityTooLarge, "this file is larger than the upload buffer takes from one account")
		}
		held, sending, err := r.store.R2PendingOf(ctx, a.user.ID, a.user.IsAdmin())
		if err != nil {
			slog.Error("r2 pending", "err", err)
			return reject(http.StatusInternalServerError, "internal error")
		}
		mine := r.openingBy[a.user.ID]
		if size > room-held-mine.bytes || sending+mine.n >= r2MaxSending {
			return busy
		}
		r.openingBy[a.user.ID] = r2Claim{bytes: mine.bytes + size, n: mine.n + 1}
	}
	r.opening += size
	return nil
}

func (r *R2) unclaimRoom(a *r2Actor, size int64) {
	r.roomMu.Lock()
	defer r.roomMu.Unlock()
	r.opening -= size
	if a.limited() {
		if mine := r.openingBy[a.user.ID]; mine.n <= 1 {
			delete(r.openingBy, a.user.ID)
		} else {
			r.openingBy[a.user.ID] = r2Claim{bytes: mine.bytes - size, n: mine.n - 1}
		}
	}
}

// reserve takes what an upload of size bytes will need: the owner's quota
// and, on a drop link, the link's allowance. undo gives it all back. Errors
// are rejections.
func (r *R2) reserve(ctx context.Context, a *r2Actor, id string, size int64, lim shares.Limits) (undo func(), err error) {
	if !r.u.files.Reserve(ctx, id, a.user, size) {
		return nil, reject(http.StatusRequestEntityTooLarge, "quota exceeded")
	}
	if a.share == nil {
		return func() { r.u.files.Release(id) }, nil
	}
	if err := r.u.reserveDrop(ctx, a.share.Share.ID, size, lim); err != nil {
		r.u.files.Release(id)
		return nil, err
	}
	return func() {
		r.u.files.Release(id)
		r.u.releaseDrop(ctx, a.owner, size)
	}, nil
}

// open starts the multipart upload in the bucket and records it; an upload
// that could not be recorded is not left in the bucket.
func (r *R2) open(ctx context.Context, up *store.R2Upload) (err error) {
	if up.UploadID, err = r.client.CreateMultipartUpload(ctx, up.ObjectKey); err != nil {
		return err
	}
	if err = r.store.CreateR2Upload(ctx, up); err != nil {
		_ = r.client.AbortMultipartUpload(context.WithoutCancel(ctx), up.ObjectKey, up.UploadID)
	}
	return err
}

// own loads the upload id if it is the actor's and in state. The actor must
// also still be able to write where it goes: a token of the user's that may
// write only to one folder cannot touch the user's uploads to another.
func (r *R2) own(w http.ResponseWriter, req *http.Request, a *r2Actor, id, state string) *store.R2Upload {
	up, err := r.store.R2Upload(req.Context(), id)
	if err != nil || up.Owner != a.owner {
		httpx.Error(w, http.StatusNotFound, "not found")
		return nil
	}
	if !r.canWriteDestination(a.access, a.share, up.DestDir) {
		httpx.Error(w, http.StatusNotFound, "not found")
		return nil
	}
	if state != "" && up.State != state {
		httpx.ErrorCode(w, http.StatusConflict, "upload_"+up.State, "this upload is "+up.State)
		return nil
	}
	return up
}

func (r *R2) sign(w http.ResponseWriter, req *http.Request, a *r2Actor) {
	var in struct {
		ID    string `json:"id"`
		Parts []int  `json:"parts"`
	}
	if !httpx.Decode(w, req, &in) {
		return
	}
	up := r.own(w, req, a, in.ID, store.R2Uploading)
	if up == nil {
		return
	}
	total := partCount(up.Size, up.PartSize)
	if len(in.Parts) == 0 || len(in.Parts) > 32 {
		httpx.Error(w, http.StatusBadRequest, "ask for 1 to 32 parts")
		return
	}
	urls := map[string]string{}
	for _, n := range in.Parts {
		if n < 1 || n > total {
			httpx.Error(w, http.StatusBadRequest, "no such part")
			return
		}
		urls[strconv.Itoa(n)] = r.client.PresignPart(up.ObjectKey, up.UploadID, n, partLen(up.Size, up.PartSize, n), r2PresignTTL)
	}
	// Asking for addresses does not keep an upload alive: only what arrives
	// in the bucket does (see sweep).
	httpx.JSON(w, http.StatusOK, map[string]any{"urls": urls})
}

// have lists the parts the bucket holds at the size they must have.
func (r *R2) have(ctx context.Context, up *store.R2Upload) (good []r2.Part, missing []int, err error) {
	parts, err := r.client.ListParts(ctx, up.ObjectKey, up.UploadID)
	if err != nil {
		return nil, nil, err
	}
	byNumber := map[int]r2.Part{}
	for _, p := range parts {
		byNumber[p.Number] = p
	}
	for n := 1; n <= partCount(up.Size, up.PartSize); n++ {
		if p, ok := byNumber[n]; ok && p.Size == partLen(up.Size, up.PartSize, n) {
			good = append(good, p)
		} else {
			missing = append(missing, n)
		}
	}
	return good, missing, nil
}

// received is how many bytes of up the bucket holds in parts of the size
// they must have.
func (r *R2) received(ctx context.Context, up *store.R2Upload) (int64, error) {
	good, _, err := r.have(ctx, up)
	var n int64
	for _, p := range good {
		n += p.Size
	}
	return n, err
}

// isMD5 reports whether etag can be the MD5 sum of a part.
func isMD5(etag string) bool {
	sum, err := hex.DecodeString(etag)
	return err == nil && len(sum) == 16
}

// complete makes the object out of the parts. The upload first leaves
// uploading for completing, which only one request can make it do: a cancel
// or an expiry that comes at the same moment either wins, and nothing is
// completed, or finds the upload no longer its to end. Without that step an
// upload could be given up, and all it held given back, while its object was
// being made, to lie in the bucket with nothing knowing of it.
func (r *R2) complete(w http.ResponseWriter, req *http.Request, a *r2Actor) {
	var in struct {
		ID string `json:"id"`
	}
	if !httpx.Decode(w, req, &in) {
		return
	}
	up := r.own(w, req, a, in.ID, store.R2Uploading)
	if up == nil {
		return
	}
	ctx := req.Context()
	parts, missing, err := r.have(ctx, up)
	if err != nil {
		slog.Error("r2 list parts", "upload", up.ID, "err", err)
		httpx.Error(w, http.StatusBadGateway, "the upload could not be checked")
		return
	}
	if len(missing) > 0 {
		httpx.JSON(w, http.StatusConflict, map[string]any{"error": "parts are missing", "code": "parts_missing", "missing": missing})
		return
	}
	// From here the upload is the server's to finish, whatever the browser does.
	ctx = context.WithoutCancel(ctx)
	if r.cfg.VerifyMD5 {
		for _, p := range parts {
			if !isMD5(p.ETag) {
				// What cannot be checked when it is fetched is not fetched.
				slog.Error("r2 part has no MD5 checksum: set r2.verify_md5 = false if this store's part ETags are not MD5 sums",
					"upload", up.ID, "part", p.Number)
				r.expire(ctx, up, r2NotVerified)
				httpx.Error(w, http.StatusBadGateway, r2NotVerified)
				return
			}
		}
	}
	raw, _ := json.Marshal(parts)
	if ok, err := r.store.BeginR2Completion(ctx, up.ID, raw); err != nil {
		httpx.InternalError(w, req, err)
		return
	} else if !ok {
		httpx.ErrorCode(w, http.StatusConflict, "upload_ended", "this upload is no longer being sent")
		return
	}
	cerr := r.client.CompleteMultipartUpload(ctx, up.ObjectKey, up.UploadID, parts)
	if cerr != nil {
		slog.Error("r2 complete", "upload", up.ID, "err", cerr)
	}
	switch state, why := r.conclude(ctx, up, cerr); state {
	case store.R2Uploaded:
		r.wakeWorker()
		httpx.JSON(w, http.StatusOK, map[string]any{"state": store.R2Uploaded})
	case store.R2Failed:
		httpx.Error(w, http.StatusConflict, why)
	default:
		// Being sent again, to be completed once more or cancelled; or not
		// known, and the worker's to settle (see settle).
		httpx.Error(w, http.StatusBadGateway, r2NotComplete)
	}
}

// conclude decides what became of a completion, cerr being what the bucket
// answered when asked for it, and moves the upload on from completing: to be
// pulled if the object is there at its size, and to failed if it is there at
// another, or neither it nor the parts are there any more. The upload goes
// back to being sent only if the bucket said that it made nothing of it.
// After any other error the object may yet come to be (the answer may be all
// that was lost), so the upload stays as it is, where it cannot be cancelled
// and its room given back, until the bucket can be asked again. It returns
// the state the upload is left in and, for failed, why.
func (r *R2) conclude(ctx context.Context, up *store.R2Upload, cerr error) (state, why string) {
	n, err := r.client.Head(ctx, up.ObjectKey)
	switch {
	case err == nil && n == up.Size:
		if ok, err := r.store.MoveR2Upload(ctx, up.ID, store.R2Completing, store.R2Uploaded); err != nil || !ok {
			// Recorded by the worker, if it is not already.
			slog.Error("r2 completion not recorded", "upload", up.ID, "err", err)
		}
		return store.R2Uploaded, ""
	case err == nil:
		slog.Error("r2 completed object", "upload", up.ID, "size", n, "want", up.Size)
		why = "the upload does not have the announced size"
	case !errors.Is(err, r2.ErrNotFound):
		slog.Error("r2 completed object", "upload", up.ID, "err", err)
		return store.R2Completing, ""
	case errors.Is(cerr, r2.ErrNotFound):
		// Neither the object nor its parts: there is nothing to wait for.
		why = r2NotComplete
	case r2.Refused(cerr):
		if _, err := r.store.MoveR2Upload(ctx, up.ID, store.R2Completing, store.R2Uploading); err != nil {
			slog.Error("r2 completion not undone", "upload", up.ID, "err", err)
			return store.R2Completing, ""
		}
		return store.R2Uploading, ""
	default:
		return store.R2Completing, ""
	}
	r.fail(ctx, up, store.R2Completing, why)
	return store.R2Failed, why
}

// wakeWorker has Run look for uploads to pull now.
func (r *R2) wakeWorker() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

func (r *R2) status(w http.ResponseWriter, req *http.Request, a *r2Actor) {
	up := r.own(w, req, a, req.URL.Query().Get("id"), "")
	if up == nil {
		return
	}
	out := map[string]any{"state": up.State, "size": up.Size, "part_size": up.PartSize, "parts": partCount(up.Size, up.PartSize)}
	switch up.State {
	case store.R2Uploading:
		// What is already there, for an upload that is taken up again.
		good, _, err := r.have(req.Context(), up)
		if err != nil {
			httpx.Error(w, http.StatusBadGateway, "the upload could not be checked")
			return
		}
		have := make([]int, 0, len(good))
		for _, p := range good {
			have = append(have, p.Number)
		}
		out["have"] = have
	case store.R2Done:
		// A drop link's uploader learns nothing of what the folder holds:
		// not the path, and not the stored name, which differs from the one
		// they gave exactly when that was taken.
		out["name"] = up.Name
		if a.share == nil {
			out["name"], out["path"] = files.Base(up.FinalPath), up.FinalPath
		}
	case store.R2Failed, store.R2Expired:
		out["error"] = up.Error
	}
	httpx.JSON(w, http.StatusOK, out)
}

func (r *R2) abort(w http.ResponseWriter, req *http.Request, a *r2Actor) {
	var in struct {
		ID string `json:"id"`
	}
	if !httpx.Decode(w, req, &in) {
		return
	}
	up := r.own(w, req, a, in.ID, store.R2Uploading)
	if up == nil {
		return
	}
	if !r.expire(context.WithoutCancel(req.Context()), up, "cancelled") {
		// It was completed in the meantime: nothing was given back.
		httpx.ErrorCode(w, http.StatusConflict, "upload_ended", "this upload is no longer being sent")
		return
	}
	httpx.OK(w)
}
