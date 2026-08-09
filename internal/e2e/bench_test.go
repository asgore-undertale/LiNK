package e2e

import (
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cachy/link/internal/agent"
	"github.com/cachy/link/internal/proto"
	"github.com/cachy/link/internal/xfer"
)

// TestTransferSpeed reports throughput so changes can be judged rather than
// guessed at. Run with: go test ./internal/e2e -run TestTransferSpeed -v
func TestTransferSpeed(t *testing.T) {
	// Opt-in, and only against a real filesystem: the default temporary
	// directory is usually tmpfs, where writes never reach a disk and the
	// numbers say nothing about what a user sees. Measuring there is how
	// the per-file fsync stayed invisible for so long.
	if os.Getenv("LINK_BENCH_DIR") == "" {
		t.Skip("set LINK_BENCH_DIR to a path on a real disk to measure")
	}
	ctx := testCtx(t)

	t.Run("one big file", func(t *testing.T) {
		host, client := pair(t, ctx)
		dir := benchDir(t)
		serveHost(t, ctx, host, agent.Policy{Files: true})

		const size = 256 << 20
		src := filepath.Join(benchDir(t), "big.bin")
		writeRandom(t, src, size)

		stream, err := client.Open(ctx, proto.KindPush)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		if err := xfer.Push(stream, src, dir, nil, nil); err != nil {
			t.Fatal(err)
		}
		report(t, "256 MB single file", size, time.Since(start))
	})

	t.Run("many small files", func(t *testing.T) {
		host, client := pair(t, ctx)
		dir := benchDir(t)
		serveHost(t, ctx, host, agent.Policy{Files: true})

		const count, each = 2000, 4 << 10
		src := filepath.Join(benchDir(t), "many")
		for i := 0; i < count; i++ {
			p := filepath.Join(src, fmt.Sprintf("sub%02d", i%20), fmt.Sprintf("f%04d.bin", i))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			writeRandom(t, p, each)
		}

		stream, err := client.Open(ctx, proto.KindPush)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		if err := xfer.Push(stream, src, dir, nil, nil); err != nil {
			t.Fatal(err)
		}
		elapsed := time.Since(start)
		report(t, fmt.Sprintf("%d files x %d KB", count, each>>10), int64(count*each), elapsed)
		t.Logf("    %.1f files/sec", float64(count)/elapsed.Seconds())
	})
}

// benchDir puts test data on a real filesystem when asked. The default
// temporary directory is often tmpfs, where a write never reaches a disk and
// the numbers say nothing about what a user sees.
func benchDir(t *testing.T) string {
	t.Helper()
	base := os.Getenv("LINK_BENCH_DIR")
	if base == "" {
		return t.TempDir()
	}
	dir, err := os.MkdirTemp(base, "bench")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func writeRandom(t *testing.T, path string, size int) {
	t.Helper()
	buf := make([]byte, size)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf, 0o644); err != nil {
		t.Fatal(err)
	}
}

func report(t *testing.T, what string, bytes int64, d time.Duration) {
	t.Helper()
	t.Logf("%-24s %6.2f s   %6.1f MB/s", what, d.Seconds(), float64(bytes)/(1<<20)/d.Seconds())
}

// TestTransferCeiling separates the cost of the link from the cost of the
// disk. Without this it is impossible to say whether transferring in parallel
// could help: if a plain stream is no faster than a file transfer, the
// transport is the limit and more streams only interleave the same bytes.
func TestTransferCeiling(t *testing.T) {
	if os.Getenv("LINK_BENCH_DIR") == "" {
		t.Skip("set LINK_BENCH_DIR to a path on a real disk to measure")
	}
	ctx := testCtx(t)
	const size = 256 << 20

	// 1. Raw stream: no files, no protocol, just bytes through QUIC.
	t.Run("raw stream", func(t *testing.T) {
		host, client := pair(t, ctx)
		done := make(chan int64, 1)
		go func() {
			stream, err := host.Accept(ctx)
			if err != nil {
				done <- 0
				return
			}
			n, _ := io.Copy(io.Discard, stream)
			done <- n
		}()

		stream, err := client.Open(ctx, proto.KindPush)
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 256<<10)
		start := time.Now()
		for sent := 0; sent < size; sent += len(buf) {
			if _, err := stream.Write(buf); err != nil {
				t.Fatal(err)
			}
		}
		stream.Close()
		<-done
		report(t, "raw QUIC stream", size, time.Since(start))
	})

	// 2. The same volume as a file, so the difference is the disk and the
	//    per-entry protocol.
	t.Run("as a file", func(t *testing.T) {
		host, client := pair(t, ctx)
		dir := benchDir(t)
		serveHost(t, ctx, host, agent.Policy{Files: true})

		src := filepath.Join(benchDir(t), "big.bin")
		writeRandom(t, src, size)

		stream, err := client.Open(ctx, proto.KindPush)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		if err := xfer.Push(stream, src, dir, nil, nil); err != nil {
			t.Fatal(err)
		}
		report(t, "push of a file", size, time.Since(start))
	})
}
