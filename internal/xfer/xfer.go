// Package xfer moves files and directories over a link stream.
//
// A transfer is a header naming the root, then a stream of entries, then an
// acknowledgement from the receiver. Directories are walked and streamed as
// they are read, so a large tree starts moving immediately and needs no
// memory proportional to its size.
package xfer

import (
	"bufio"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/cachy/link/internal/proto"
)

// Config controls what the receiving side permits.
type Config struct {
	// NoWrite rejects incoming transfers.
	NoWrite bool
	// NoRead rejects outgoing requests.
	NoRead bool
	// Progress, when set, is called as bytes move.
	Progress func(name string, done, total int64)
}

// Progress reports movement of one entry.
type Progress func(name string, done, total int64)

// maxEntries bounds a single transfer, so a hostile or looping peer cannot
// make the receiver create files forever.
const maxEntries = 200000

// copyBuffer is the chunk size used in both directions. io.Copy's default of
// 32 KB means more syscalls and more QUIC stream writes than a bulk transfer
// needs. One buffer is allocated per transfer and reused for every entry;
// allocating it per file made a directory of small files spend its time in
// the garbage collector.
const copyBuffer = 256 << 10

// --- sending ----------------------------------------------------------------

// Push sends a file or directory to the peer, placing it in dest on that
// machine, and waits for confirmation that it was written.
func Push(stream io.ReadWriteCloser, root, dest string, progress Progress, ask Resolver) error {
	defer stream.Close()

	root = filepath.Clean(root)
	info, err := os.Stat(root)
	if err != nil {
		return err
	}

	hdr := proto.TransferHeader{Root: filepath.Base(root), Dir: info.IsDir(), Dest: dest}
	if hdr.Root == "." || hdr.Root == string(filepath.Separator) {
		return fmt.Errorf("cannot work out a name for %q", root)
	}
	// Ask the receiver what is already there, so the person driving this
	// can decide before anything is written.
	if ask != nil {
		if hdr.Ask, err = relPaths(root, info.IsDir()); err != nil {
			return err
		}
	}
	if err := proto.WriteMessage(stream, hdr); err != nil {
		return err
	}
	var reply proto.Reply
	if err := proto.ReadMessage(stream, &reply); err != nil {
		return err
	}
	if err := reply.Err(); err != nil {
		return err
	}

	skip := map[string]bool{}
	if len(reply.Existing) > 0 {
		overwrite, skipped, cancelled := resolveAll(reply.Existing, ask)
		if cancelled {
			return ErrCancelled
		}
		skip = skipped
		if err := proto.WriteMessage(stream, proto.Decisions{Overwrite: keys(overwrite)}); err != nil {
			return err
		}
	} else if ask != nil {
		if err := proto.WriteMessage(stream, proto.Decisions{}); err != nil {
			return err
		}
	}

	// Buffer the body of the transfer. Each entry is otherwise three small
	// writes to the stream (a length, a JSON header, then the contents),
	// which packetises badly: a directory of small files spends its time in
	// per-write overhead rather than moving bytes.
	w := bufio.NewWriterSize(stream, copyBuffer)
	buf := make([]byte, copyBuffer)
	if info.IsDir() {
		err = pushTree(w, root, progress, buf, skip)
	} else if !skip[filepath.Base(root)] {
		err = pushEntry(w, root, info.Name(), info, progress, buf)
	}
	if err != nil {
		return err
	}
	if err := proto.WriteMessage(w, proto.EntryHeader{End: true}); err != nil {
		return err
	}
	if err := w.Flush(); err != nil {
		return err
	}

	// Half-close, then wait for the receiver to confirm everything landed.
	// Without this the sender could finish and tear the link down while the
	// receiver was still writing.
	if err := stream.Close(); err != nil {
		return err
	}
	var done proto.Reply
	if err := proto.ReadMessage(stream, &done); err != nil {
		return fmt.Errorf("peer never confirmed receiving %q: %w", hdr.Root, err)
	}
	return done.Err()
}

// pushTree walks root and sends every directory and regular file under it.
func pushTree(stream io.Writer, root string, progress Progress, buf []byte, skip map[string]bool) error {
	sent := 0
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil // the root itself is named by the transfer header
		}
		// Symbolic links are skipped rather than followed: following them
		// can leave the tree entirely, and copying them as links would let
		// a sender plant a link pointing anywhere on the receiver.
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		slash := filepath.ToSlash(rel)
		if skip[slash] {
			return nil
		}
		if sent++; sent > maxEntries {
			return errTooManyEntries
		}
		return pushEntry(stream, p, slash, info, progress, buf)
	})
}

// pushEntry sends one directory or regular file.
func pushEntry(stream io.Writer, fullPath, rel string, info fs.FileInfo, progress Progress, buf []byte) error {
	if info.IsDir() {
		return proto.WriteMessage(stream, proto.EntryHeader{
			Path: rel,
			Mode: uint32(info.Mode().Perm()),
			Dir:  true,
		})
	}
	if !info.Mode().IsRegular() {
		return nil // sockets, devices and the like have no meaning on the far side
	}

	f, err := os.Open(fullPath)
	if err != nil {
		return err
	}
	defer f.Close()

	size := info.Size()
	if err := proto.WriteMessage(stream, proto.EntryHeader{
		Path: rel,
		Mode: uint32(info.Mode().Perm()),
		Size: size,
	}); err != nil {
		return err
	}
	written, err := io.CopyBuffer(stream, withProgress(f, rel, size, progress), buf)
	if err != nil {
		return err
	}
	if written != size {
		// The file shrank while being read. The receiver is expecting
		// exactly Size bytes, so pad rather than desynchronise the stream.
		if _, err := io.CopyN(stream, zeroReader{}, size-written); err != nil {
			return err
		}
		return fmt.Errorf("%s changed size while being sent", rel)
	}
	return nil
}

// zeroReader pads a truncated file so the stream stays in step.
type zeroReader struct{}

func (zeroReader) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = 0
	}
	return len(b), nil
}

// --- receiving --------------------------------------------------------------

// Receive handles an incoming push, writing to the directory the sender
// named. It returns the path of the root that was created.
func Receive(stream io.ReadWriteCloser, cfg Config) (string, error) {
	defer stream.Close()

	var hdr proto.TransferHeader
	if err := proto.ReadMessage(stream, &hdr); err != nil {
		return "", err
	}
	if cfg.NoWrite {
		_ = proto.WriteMessage(stream, proto.Reply{Error: "peer does not accept incoming files"})
		return "", fmt.Errorf("rejected incoming %q: receiving is disabled", hdr.Root)
	}

	// When the sender is going to ask about conflicts, merge into the
	// destination rather than sidestepping it with a free name: renaming
	// the root would mean there were no conflicts left to ask about.
	dest, err := prepareRoot(hdr.Dest, hdr, len(hdr.Ask) > 0)
	if err != nil {
		_ = proto.WriteMessage(stream, proto.Reply{Error: err.Error()})
		return "", err
	}
	if err := proto.WriteMessage(stream, proto.Reply{OK: true, Existing: existing(dest, hdr.Ask)}); err != nil {
		return "", err
	}

	overwrite := map[string]bool{}
	if len(hdr.Ask) > 0 {
		var decisions proto.Decisions
		if err := proto.ReadMessage(stream, &decisions); err != nil {
			return "", err
		}
		for _, p := range decisions.Overwrite {
			overwrite[slashPath(p)] = true
		}
	}

	onConflict := func(rel string) Action {
		if overwrite[rel] {
			return Overwrite
		}
		return Rename
	}
	if err := readEntries(stream, dest, hdr, cfg.Progress, onConflict); err != nil {
		_ = proto.WriteMessage(stream, proto.Reply{Error: err.Error()})
		return dest, err
	}
	if err := proto.WriteMessage(stream, proto.Reply{OK: true}); err != nil {
		return dest, err
	}
	return dest, nil
}

// prepareRoot creates the destination, never overwriting an existing one.
func prepareRoot(dir string, hdr proto.TransferHeader, merge bool) (string, error) {
	if dir == "" {
		dir = "."
	}
	dir = expandHome(dir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("cannot create %s", dir)
	}
	name, err := safeName(hdr.Root)
	if err != nil {
		return "", err
	}
	target := filepath.Join(dir, name)
	if merge {
		return target, nil
	}
	return freeName(target, hdr.Dir)
}

// readEntries writes the streamed entries beneath root. onConflict decides
// what to do about a path that is already there; nil means rename, which
// never loses anything.
func readEntries(stream io.ReadWriteCloser, root string, hdr proto.TransferHeader, progress Progress, onConflict func(rel string) Action) error {
	buf := make([]byte, copyBuffer)
	count := 0
	for {
		var entry proto.EntryHeader
		if err := proto.ReadMessage(stream, &entry); err != nil {
			return err
		}
		if entry.End {
			return nil
		}
		if count++; count > maxEntries {
			return fmt.Errorf("transfer contains more than %d entries", maxEntries)
		}

		// A single file arrives as one entry whose path is its own name;
		// everything it carries belongs at the root itself.
		target := root
		if hdr.Dir {
			rel, err := safeRelative(entry.Path)
			if err != nil {
				return err
			}
			target = filepath.Join(root, rel)
		}

		if entry.Dir {
			if err := os.MkdirAll(target, os.FileMode(entry.Mode).Perm()|0o700); err != nil {
				return err
			}
			continue
		}
		if entry.Size < 0 {
			return fmt.Errorf("entry %q has a negative size", entry.Path)
		}
		action := Rename
		if _, err := os.Stat(target); err == nil && onConflict != nil {
			action = onConflict(slashPath(entry.Path))
		}
		if action == Cancel {
			return ErrCancelled
		}
		if err := writeFile(stream, target, entry, progress, buf, action); err != nil {
			return err
		}
	}
}

// writeFile creates one file and copies exactly its declared size.
func writeFile(stream io.Reader, target string, entry proto.EntryHeader, progress Progress, buf []byte, action Action) error {
	if action == Skip {
		// The bytes are already on their way, so they still have to be
		// read off the stream or every entry after this one is garbage.
		_, err := io.CopyBuffer(io.Discard, io.LimitReader(stream, entry.Size), buf)
		return err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return err
	}
	if action != Overwrite {
		// Never clobber by accident: a name already in use gets a free one
		// unless the person driving the transfer said otherwise.
		free, err := freeName(target, false)
		if err != nil {
			return err
		}
		target = free
	}
	f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(entry.Mode).Perm()|0o600)
	if err != nil {
		return err
	}
	defer f.Close() // no-op after the explicit Close below, harmless on error paths

	name := entry.Path
	if name == "" {
		name = filepath.Base(target)
	}
	n, err := io.CopyBuffer(f, withProgress(io.LimitReader(stream, entry.Size), name, entry.Size, progress), buf)
	if err != nil && !proto.IsClosed(err) {
		return err
	}
	if n != entry.Size {
		return fmt.Errorf("truncated transfer of %q: got %d of %d bytes", name, n, entry.Size)
	}
	// ponytail: no fsync. Flushing every file to the platter cost 70x on a
	// real disk (143 files/sec against 10,000+), and buys only survival of a
	// power cut mid-transfer. Closing hands the data to the kernel, so it
	// survives link or the peer dying, which is the failure worth covering.
	// scp and rsync make the same trade.
	return f.Close()
}

// --- pulling ----------------------------------------------------------------

// Pull requests remotePath from the peer and writes it under destDir,
// returning the local path created.
func Pull(stream io.ReadWriteCloser, remotePath, destDir string, progress Progress, ask Resolver) (string, error) {
	defer stream.Close()

	if err := proto.WriteMessage(stream, proto.PullRequest{Path: remotePath}); err != nil {
		return "", err
	}
	var reply proto.Reply
	if err := proto.ReadMessage(stream, &reply); err != nil {
		return "", err
	}
	if err := reply.Err(); err != nil {
		return "", err
	}

	var hdr proto.TransferHeader
	if err := proto.ReadMessage(stream, &hdr); err != nil {
		return "", err
	}
	dest, err := prepareRoot(destDir, hdr, ask != nil)
	if err != nil {
		return "", err
	}
	var onConflict func(string) Action
	if ask != nil {
		onConflict = func(rel string) Action { return ask(filepath.Join(dest, rel)) }
	}
	if err := readEntries(stream, dest, hdr, progress, onConflict); err != nil {
		return dest, err
	}
	return dest, nil
}

// ServePull answers an incoming pull request.
func ServePull(stream io.ReadWriteCloser, cfg Config) error {
	defer stream.Close()

	var req proto.PullRequest
	if err := proto.ReadMessage(stream, &req); err != nil {
		return err
	}
	if cfg.NoRead {
		_ = proto.WriteMessage(stream, proto.Reply{Error: "peer does not allow reading files"})
		return fmt.Errorf("rejected request for %q: reading is disabled", req.Path)
	}

	full := expandHome(req.Path)
	info, err := os.Stat(full)
	if err != nil {
		_ = proto.WriteMessage(stream, proto.Reply{Error: fmt.Sprintf("cannot open %q", req.Path)})
		return err
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		_ = proto.WriteMessage(stream, proto.Reply{Error: fmt.Sprintf("%q is not a file or directory", req.Path)})
		return fmt.Errorf("%q is not a file or directory", req.Path)
	}
	if err := proto.WriteMessage(stream, proto.Reply{OK: true}); err != nil {
		return err
	}

	full = filepath.Clean(full)
	hdr := proto.TransferHeader{Root: filepath.Base(full), Dir: info.IsDir()}
	w := bufio.NewWriterSize(stream, copyBuffer)
	if err := proto.WriteMessage(w, hdr); err != nil {
		return err
	}
	buf := make([]byte, copyBuffer)
	if info.IsDir() {
		if err := pushTree(w, full, cfg.Progress, buf, nil); err != nil {
			return err
		}
	} else if err := pushEntry(w, full, info.Name(), info, cfg.Progress, buf); err != nil {
		return err
	}
	if err := proto.WriteMessage(w, proto.EntryHeader{End: true}); err != nil {
		return err
	}
	return w.Flush()
}

// --- paths ------------------------------------------------------------------

// safeName reduces a peer-supplied root to a single path element, so a
// hostile peer cannot escape the download directory.
func safeName(name string) (string, error) {
	name = filepath.Base(filepath.Clean("/" + strings.ReplaceAll(name, "\\", "/")))
	if name == "." || name == "/" || name == "" || name == string(filepath.Separator) {
		return "", fmt.Errorf("peer sent an unusable name")
	}
	return name, nil
}

// safeRelative confines a peer-supplied entry path inside the transfer root.
// Absolute paths, "..", and Windows drive letters are all rejected rather
// than sanitised, because a transfer containing them is not one worth
// completing.
func safeRelative(p string) (string, error) {
	if p == "" {
		return "", fmt.Errorf("peer sent an entry with no path")
	}
	clean := path.Clean(strings.ReplaceAll(p, "\\", "/"))
	if path.IsAbs(clean) || strings.HasPrefix(clean, "../") || clean == ".." || clean == "." {
		return "", fmt.Errorf("peer sent an unsafe path %q", p)
	}
	for _, part := range strings.Split(clean, "/") {
		if part == ".." || strings.Contains(part, ":") {
			return "", fmt.Errorf("peer sent an unsafe path %q", p)
		}
	}
	return filepath.FromSlash(clean), nil
}

// freeName returns a destination that does not already exist, counting up
// until it finds one. Nothing is ever overwritten.
func freeName(path string, dir bool) (string, error) {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return path, nil
	}
	base := path
	ext := ""
	if !dir {
		ext = filepath.Ext(path)
		base = strings.TrimSuffix(path, ext)
	}
	for i := 1; i < 1000; i++ {
		candidate := fmt.Sprintf("%s-%d%s", base, i, ext)
		if _, err := os.Stat(candidate); os.IsNotExist(err) {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("too many files already named like %q", filepath.Base(path))
}

// expandHome resolves a leading ~ so a peer can ask for "~/notes".
func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, strings.TrimPrefix(strings.TrimPrefix(p, "~"), "/"))
		}
	}
	return p
}

// --- progress ---------------------------------------------------------------

type progressReader struct {
	r     io.Reader
	name  string
	total int64
	done  int64
	fn    Progress
}

func withProgress(r io.Reader, name string, total int64, fn Progress) io.Reader {
	if fn == nil {
		return r
	}
	return &progressReader{r: r, name: name, total: total, fn: fn}
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 {
		p.done += int64(n)
		p.fn(p.name, p.done, p.total)
	}
	return n, err
}

// errTooManyEntries stops a walk that has gone on unreasonably long.
var errTooManyEntries = fmt.Errorf("refusing to transfer more than %d entries", maxEntries)
