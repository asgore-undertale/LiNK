package proto

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"sync"
)

// FrameType tags a frame on a multiplexed stream (used by KindShell, where
// terminal data and out-of-band events share one ordered stream).
type FrameType byte

const (
	// FrameData carries raw terminal bytes.
	FrameData FrameType = 0x00
	// FrameResize carries a Winsize; client to host.
	FrameResize FrameType = 0x01
	// FrameExit carries an ExitStatus; host to client, last frame.
	FrameExit FrameType = 0x02
)

// maxFrame bounds a single frame payload.
const maxFrame = 1 << 20

// Winsize is a terminal size in character cells.
type Winsize struct {
	Cols uint16 `json:"cols"`
	Rows uint16 `json:"rows"`
}

// ExitStatus reports how the remote command finished.
type ExitStatus struct {
	Code int `json:"code"`
}

// FrameWriter serializes frames onto a stream. It is safe for concurrent use,
// which matters because terminal output and resize events originate from
// different goroutines.
type FrameWriter struct {
	mu sync.Mutex
	w  io.Writer
}

// NewFrameWriter wraps w.
func NewFrameWriter(w io.Writer) *FrameWriter { return &FrameWriter{w: w} }

// WriteFrame writes one frame with the given type and payload.
func (fw *FrameWriter) WriteFrame(t FrameType, payload []byte) error {
	if len(payload) > maxFrame {
		return fmt.Errorf("frame too large: %d bytes", len(payload))
	}
	var hdr [5]byte
	hdr[0] = byte(t)
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(payload)))
	fw.mu.Lock()
	defer fw.mu.Unlock()
	if _, err := fw.w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) == 0 {
		return nil
	}
	_, err := fw.w.Write(payload)
	return err
}

// WriteData writes a FrameData frame.
func (fw *FrameWriter) WriteData(b []byte) error { return fw.WriteFrame(FrameData, b) }

// WriteJSON writes a frame whose payload is JSON.
func (fw *FrameWriter) WriteJSON(t FrameType, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return fw.WriteFrame(t, b)
}

// Write implements io.Writer, emitting FrameData frames. This lets a PTY be
// copied straight into the stream with io.Copy.
func (fw *FrameWriter) Write(b []byte) (int, error) {
	if err := fw.WriteData(b); err != nil {
		return 0, err
	}
	return len(b), nil
}

// FrameReader deserializes frames from a stream.
type FrameReader struct {
	r   io.Reader
	buf []byte
}

// NewFrameReader wraps r.
func NewFrameReader(r io.Reader) *FrameReader { return &FrameReader{r: r} }

// ReadFrame returns the next frame. The payload is only valid until the next
// call to ReadFrame.
func (fr *FrameReader) ReadFrame() (FrameType, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(fr.r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[1:])
	if n > maxFrame {
		return 0, nil, fmt.Errorf("frame too large: %d bytes", n)
	}
	if cap(fr.buf) < int(n) {
		fr.buf = make([]byte, n)
	}
	payload := fr.buf[:n]
	if _, err := io.ReadFull(fr.r, payload); err != nil {
		return 0, nil, err
	}
	return FrameType(hdr[0]), payload, nil
}
