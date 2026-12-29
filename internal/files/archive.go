package files

import (
	"archive/tar"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"time"
)

// Archive describes an archive file without extracting anything from it.
type Archive struct {
	// Format is zip, tar, tar.gz, tar.bz2, 7z, rar or unitypackage (whose
	// entries are the project paths of its assets).
	Format string `json:"format"`
	// Encrypted says whether a password is needed: "no", "entries" (the
	// index is readable, some or all contents are not), "headers" (not even
	// the index is readable) or "unknown".
	Encrypted string `json:"encrypted"`
	// Listable reports formats whose index can be read here.
	Listable bool `json:"listable"`
	// Count is the number of entries seen (all of them unless Truncated).
	Count     int            `json:"count"`
	Truncated bool           `json:"truncated,omitempty"`
	Entries   []ArchiveEntry `json:"entries,omitempty"`
}

type ArchiveEntry struct {
	Name      string    `json:"name"`
	Size      int64     `json:"size"`
	IsDir     bool      `json:"is_dir,omitempty"`
	ModTime   time.Time `json:"mtime"`
	Encrypted bool      `json:"encrypted,omitempty"`
}

// Limits on reading an untrusted archive's index.
const (
	maxZipDirectory = 64 << 20  // central directory bytes held in memory
	maxTarScan      = 512 << 20 // compressed bytes read looking for tar headers
	max7zHeader     = 1 << 20
)

// Reading an index may take maxZipDirectory of memory or a scan as long as
// the caller's deadline, so only maxInspecting are read at once, and for one
// user only maxInspectingPerUser of them: whoever keeps slow scans going
// uses up their own share and not everyone's.
const (
	maxInspecting        = 4
	maxInspectingPerUser = 2
)

// ErrArchiveBusy reports that the user is already having as many archives
// read as one user may.
var ErrArchiveBusy = errors.New("too many archives being read")

// inspectGate counts the archives being read, in all and for each user.
type inspectGate struct {
	global  chan struct{}
	perUser int

	mu    sync.Mutex
	users map[int64]int
}

func newInspectGate(global, perUser int) *inspectGate {
	return &inspectGate{global: make(chan struct{}, global), perUser: perUser, users: map[int64]int{}}
}

var inspecting = newInspectGate(maxInspecting, maxInspectingPerUser)

// acquire reserves a slot for userID. It fails at once when the user has
// their share already, so that their further requests do not queue up for
// the slots the others wait for; for one of those it waits until ctx is done.
func (g *inspectGate) acquire(ctx context.Context, userID int64) (func(), error) {
	g.mu.Lock()
	if g.users[userID] >= g.perUser {
		g.mu.Unlock()
		return nil, ErrArchiveBusy
	}
	g.users[userID]++
	g.mu.Unlock()
	release := func() {
		g.mu.Lock()
		if g.users[userID]--; g.users[userID] <= 0 {
			delete(g.users, userID)
		}
		g.mu.Unlock()
	}
	select {
	case g.global <- struct{}{}:
		return func() { <-g.global; release() }, nil
	case <-ctx.Done():
		release()
		return nil, ctx.Err()
	}
}

// IsArchive reports verified types InspectArchive understands.
func IsArchive(mime string) bool {
	switch mime {
	case "application/zip", "application/x-tar", "application/gzip", "application/x-bzip2",
		"application/x-7z-compressed", "application/vnd.rar":
		return true
	}
	return false
}

// InspectArchive reads, for the user userID, the index of the archive f
// (size bytes, of the verified type mime), returning up to limit entries;
// with limit 0 it only summarises, and does not walk formats that have no
// central index (tar). The archive is untrusted: nothing is decompressed
// into memory, and scans stop at ctx's deadline. It fails with
// ErrArchiveBusy when the user has too many being read already, and with
// ctx's error when no slot came free in time.
func InspectArchive(ctx context.Context, userID int64, f io.ReaderAt, size int64, mime string, limit int) (*Archive, error) {
	release, err := inspecting.acquire(ctx, userID)
	if err != nil {
		return nil, err
	}
	defer release()
	switch mime {
	case "application/zip":
		return inspectZip(f, size, limit)
	case "application/x-tar":
		return inspectTar(ctx, io.NewSectionReader(f, 0, size), "tar", limit)
	case "application/gzip":
		zr, err := gzip.NewReader(io.NewSectionReader(f, 0, min(size, maxTarScan)))
		if err != nil {
			return nil, ErrBadArchive
		}
		return inspectTar(ctx, zr, "tar.gz", limit)
	case "application/x-bzip2":
		return inspectTar(ctx, bzip2.NewReader(io.NewSectionReader(f, 0, min(size, maxTarScan))), "tar.bz2", limit)
	case "application/x-7z-compressed":
		return inspect7z(f, size)
	case "application/vnd.rar":
		return inspectRar(f)
	}
	return nil, ErrBadArchive
}

// ErrBadArchive reports a file that is not an archive that can be inspected.
var ErrBadArchive = errors.New("not a readable archive")

func inspectZip(f io.ReaderAt, size int64, limit int) (*Archive, error) {
	a := &Archive{Format: "zip", Encrypted: "no"}
	dir, ok := zipDirectory(f, size)
	if !ok {
		// Zip64, a directory larger than the cap, or a damaged trailer.
		a.Encrypted, a.Truncated = "unknown", true
		return a, nil
	}
	if len(dir) > 0 && !bytes.HasPrefix(dir, []byte("PK\x01\x02")) {
		return nil, ErrBadArchive
	}
	a.Listable = true
	// archive/zip is not used: it takes the directory's place and length
	// from fields the file controls and allocates for every header it then
	// finds. Here exactly the bytes checked above are walked.
	for len(dir) >= zipHeaderLen && bytes.HasPrefix(dir, []byte("PK\x01\x02")) {
		flags := binary.LittleEndian.Uint16(dir[8:])
		nameLen := int(binary.LittleEndian.Uint16(dir[28:]))
		extraLen := int(binary.LittleEndian.Uint16(dir[30:]))
		commentLen := int(binary.LittleEndian.Uint16(dir[32:]))
		if len(dir) < zipHeaderLen+nameLen+extraLen+commentLen {
			a.Truncated = true
			break
		}
		a.Count++
		if flags&0x2000 != 0 { // central directory encryption: names are masked
			a.Encrypted, a.Listable = "headers", false
			a.Entries = nil
			return a, nil
		}
		enc := flags&0x1 != 0
		if enc {
			a.Encrypted = "entries"
		}
		if len(a.Entries) < limit {
			name := string(dir[zipHeaderLen : zipHeaderLen+nameLen])
			usize := int64(binary.LittleEndian.Uint32(dir[24:]))
			if usize == 0xffffffff {
				usize = zip64Size(dir[zipHeaderLen+nameLen : zipHeaderLen+nameLen+extraLen])
			}
			a.Entries = append(a.Entries, ArchiveEntry{Name: strings.ToValidUTF8(name, "\ufffd"), Size: usize,
				IsDir:   strings.HasSuffix(name, "/"),
				ModTime: dosTime(binary.LittleEndian.Uint16(dir[14:]), binary.LittleEndian.Uint16(dir[12:])), Encrypted: enc})
		}
		dir = dir[zipHeaderLen+nameLen+extraLen+commentLen:]
	}
	a.Truncated = a.Truncated || (limit > 0 && a.Count > limit)
	return a, nil
}

const zipHeaderLen = 46 // fixed part of a central directory header

// zipDirectory finds the end-of-central-directory record and returns the
// central directory, read whole. It reports false for zip64 archives and
// for a directory that is larger than maxZipDirectory or does not lie where
// the record says: nothing is read on the word of an unchecked field.
func zipDirectory(f io.ReaderAt, size int64) ([]byte, bool) {
	const eocdLen, maxComment = 22, 65535
	n := min(size, eocdLen+maxComment)
	buf := make([]byte, n)
	if _, err := f.ReadAt(buf, size-n); err != nil && err != io.EOF {
		return nil, false
	}
	i := bytes.LastIndex(buf, []byte("PK\x05\x06"))
	if i < 0 || len(buf)-i < eocdLen {
		return nil, false
	}
	eocd := size - n + int64(i)
	count := binary.LittleEndian.Uint16(buf[i+10:])
	dirLen := int64(binary.LittleEndian.Uint32(buf[i+12:]))
	dirOff := int64(binary.LittleEndian.Uint32(buf[i+16:]))
	if count == 0xffff || dirLen == 0xffffffff || dirOff == 0xffffffff || dirLen > maxZipDirectory || dirLen > eocd {
		return nil, false
	}
	// The directory ends where the record begins; a file with data in front
	// of the archive (a self-extractor) has it later than dirOff says.
	if dirOff > eocd-dirLen {
		return nil, false
	}
	dir := make([]byte, dirLen)
	if _, err := f.ReadAt(dir, eocd-dirLen); err != nil && err != io.EOF {
		return nil, false
	}
	return dir, true
}

// zip64Size is the uncompressed size from a zip64 extra field, or 0.
func zip64Size(extra []byte) int64 {
	for len(extra) >= 4 {
		id, n := binary.LittleEndian.Uint16(extra), int(binary.LittleEndian.Uint16(extra[2:]))
		if len(extra) < 4+n {
			break
		}
		if id == 0x0001 && n >= 8 {
			return int64(min(binary.LittleEndian.Uint64(extra[4:]), 1<<62)) // #nosec G115 -- bounded
		}
		extra = extra[4+n:]
	}
	return 0
}

// dosTime converts an MS-DOS date and time, which carry no zone, as UTC.
func dosTime(date, tm uint16) time.Time {
	return time.Date(int(date>>9)+1980, time.Month(date>>5&0xf), int(date&0x1f),
		int(tm>>11), int(tm>>5&0x3f), int(tm&0x1f)*2, 0, time.UTC)
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

func inspectTar(ctx context.Context, r io.Reader, format string, limit int) (*Archive, error) {
	a := &Archive{Format: format, Encrypted: "no", Listable: true}
	tr := tar.NewReader(ctxReader{ctx, r})
	if limit == 0 {
		// Summary only: confirm it is a tar, without walking it.
		h, err := tr.Next()
		for err == nil && tarName(h) == "" {
			h, err = tr.Next()
		}
		if err != nil && err != io.EOF {
			return nil, ErrBadArchive
		}
		if err == nil {
			if _, _, ok := unityMember(tarName(h)); ok {
				a.Format = unityFormat
			}
		}
		a.Truncated = true
		return a, nil
	}
	// A Unity package is a tar.gz of one directory per asset, named by the
	// asset's GUID; it is recognised by that shape and indexed by the paths
	// its assets have in a project, not by GUID. While every member fits
	// the shape, the walk goes on past limit members: an asset is several.
	unity := unityAssets{}
	for {
		h, err := tr.Next()
		if err != nil {
			if err != io.EOF {
				if a.Count == 0 && ctx.Err() == nil {
					return nil, ErrBadArchive // e.g. a .gz that holds something else
				}
				a.Truncated = true // deadline, scan limit, or a damaged archive
			}
			break
		}
		name := tarName(h)
		if name == "" {
			continue
		}
		a.Count++
		if unity != nil {
			if guid, member, ok := unityMember(name); !ok {
				unity = nil
			} else if a.Count > 6*limit {
				a.Truncated = true
				break
			} else {
				unity.add(guid, member, h, tr)
			}
		}
		if len(a.Entries) < limit {
			a.Entries = append(a.Entries, ArchiveEntry{Name: strings.ToValidUTF8(name, "\ufffd"), Size: h.Size,
				IsDir: h.Typeflag == tar.TypeDir, ModTime: h.ModTime.UTC()})
		} else if unity == nil {
			a.Truncated = true
			break
		}
	}
	if entries := unity.entries(); len(entries) > 0 {
		a.Format, a.Count = unityFormat, len(entries)
		if len(entries) > limit {
			entries, a.Truncated = entries[:limit], true
		}
		a.Entries = entries
	} else if len(a.Entries) < a.Count {
		a.Truncated = true
	}
	return a, nil
}

// tarName is a member's name without the "./" some writers put in front;
// the archive's own root directory is "".
func tarName(h *tar.Header) string {
	return strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(h.Name, "./"), "/"), "/")
}

const unityFormat = "unitypackage"

// A Unity package holds, for each asset, a directory named by its GUID with:
//
//	pathname    the asset's path in the project ("Assets/Models/ship.fbx")
//	asset       its content; absent for a folder
//	asset.meta  its import settings
//	preview.png an optional thumbnail
type unityAsset struct {
	path    string
	size    int64
	mtime   time.Time
	content bool
}

type unityAssets map[string]*unityAsset

// unityMember splits "<guid>" or "<guid>/<member>" and reports whether name
// has the shape of a Unity package member.
func unityMember(name string) (guid, member string, ok bool) {
	guid, member, _ = strings.Cut(name, "/")
	if len(guid) != 32 || strings.Trim(guid, "0123456789abcdef") != "" {
		return "", "", false
	}
	switch member {
	case "", "asset", "asset.meta", "pathname", "preview.png", "metaData":
		return guid, member, true
	}
	return "", "", false
}

func (u unityAssets) add(guid, member string, h *tar.Header, content io.Reader) {
	as := u[guid]
	if as == nil {
		as = &unityAsset{}
		u[guid] = as
	}
	switch member {
	case "asset":
		as.content, as.size, as.mtime = true, h.Size, h.ModTime.UTC()
	case "pathname":
		// The path is the first line; some versions add a second.
		buf := make([]byte, 4096)
		n, _ := io.ReadFull(content, buf)
		line, _, _ := strings.Cut(string(buf[:n]), "\n")
		as.path = strings.ToValidUTF8(strings.TrimSpace(line), "\ufffd")
		if as.mtime.IsZero() {
			as.mtime = h.ModTime.UTC()
		}
	}
}

// entries lists the assets by project path; it is empty unless u looks like
// a package (nil when a member did not fit).
func (u unityAssets) entries() []ArchiveEntry {
	var out []ArchiveEntry
	for _, as := range u {
		if as.path != "" {
			out = append(out, ArchiveEntry{Name: as.path, Size: as.size, IsDir: !as.content, ModTime: as.mtime})
		}
	}
	slices.SortFunc(out, func(a, b ArchiveEntry) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// aesCoder is the 7z coder id of AES-256 + SHA-256, which marks the streams
// it is applied to as password protected.
var aesCoder = []byte{0x06, 0xf1, 0x07, 0x01}

// inspect7z reads the 7z end header. Listing would need its (usually LZMA
// compressed) index decoded; what can be told without that is whether the
// index itself is encrypted.
func inspect7z(f io.ReaderAt, size int64) (*Archive, error) {
	a := &Archive{Format: "7z", Encrypted: "unknown"}
	var sig [32]byte
	if _, err := f.ReadAt(sig[:], 0); err != nil {
		return nil, ErrBadArchive
	}
	off, n := binary.LittleEndian.Uint64(sig[12:]), binary.LittleEndian.Uint64(sig[20:])
	if n == 0 || n > max7zHeader || off > uint64(size) { // #nosec G115 -- size is non-negative
		return a, nil
	}
	hdr := make([]byte, n)
	if _, err := f.ReadAt(hdr, 32+int64(off)); err != nil { // #nosec G115 -- off <= size
		return a, nil
	}
	const kHeader, kEncodedHeader = 0x01, 0x17
	aes := bytes.Contains(hdr, aesCoder)
	switch hdr[0] {
	case kHeader: // plain index: it names the coders of every stream
		a.Encrypted = "no"
		if aes {
			a.Encrypted = "entries"
		}
	case kEncodedHeader: // the index is packed; only its own coders are visible
		if aes {
			a.Encrypted = "headers"
		}
	}
	return a, nil
}

// inspectRar reads the first headers of a RAR archive to see whether a
// password is needed.
func inspectRar(f io.ReaderAt) (*Archive, error) {
	a := &Archive{Format: "rar", Encrypted: "unknown"}
	buf := make([]byte, 64)
	n, _ := f.ReadAt(buf, 0)
	buf = buf[:n]
	switch {
	case bytes.HasPrefix(buf, []byte("Rar!\x1a\x07\x01\x00")) && len(buf) > 16:
		// RAR5 block: CRC32, then size and type as variable-length integers.
		// Type 4 is the archive encryption header: everything after it,
		// file names included, is encrypted.
		p := buf[8+4:]
		_, sz := binary.Uvarint(p)
		if sz <= 0 || sz >= len(p) {
			return a, nil
		}
		if typ, _ := binary.Uvarint(p[sz:]); typ == 4 {
			a.Encrypted = "headers"
		}
	case bytes.HasPrefix(buf, []byte("Rar!\x1a\x07\x00")) && len(buf) >= 14:
		// RAR4 main header: CRC16, type 0x73, flags, size.
		main := buf[7:]
		if main[2] != 0x73 {
			return a, nil
		}
		if binary.LittleEndian.Uint16(main[3:])&0x0080 != 0 {
			a.Encrypted = "headers"
			return a, nil
		}
		// The first file header says whether that file is encrypted.
		var fh [7]byte
		at := 7 + int64(binary.LittleEndian.Uint16(main[5:]))
		if _, err := f.ReadAt(fh[:], at); err == nil && fh[2] == 0x74 {
			a.Encrypted = "no"
			if binary.LittleEndian.Uint16(fh[3:])&0x0004 != 0 {
				a.Encrypted = "entries"
			}
		}
	default:
		return nil, ErrBadArchive
	}
	return a, nil
}
