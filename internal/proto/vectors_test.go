package proto

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// TestExecFrameVectors pins the layout of exec frames, tag byte included.
// guestd's exec_frame_vectors test reads the same file.
func TestExecFrameVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/exec_frames.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Name          string
		Stream        uint32
		Flags, Op     uint8
		Payload, Wire string
	}
	if err := json.Unmarshal(raw, &vectors); err != nil || len(vectors) == 0 {
		t.Fatalf("vectors: %v", err)
	}
	for _, v := range vectors {
		wire, _ := hex.DecodeString(v.Wire)
		f, err := ReadFrame(bytes.NewReader(wire))
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		if f.StreamID != v.Stream || f.Flags != v.Flags || f.Op != v.Op || hex.EncodeToString(f.Payload) != v.Payload {
			t.Errorf("%s: decoded %+v", v.Name, f)
		}
		var out bytes.Buffer
		if err := WriteFrame(&out, f); err != nil || !bytes.Equal(out.Bytes(), wire) {
			t.Errorf("%s: encoded %x (%v), want %s", v.Name, out.Bytes(), err, v.Wire)
		}
	}
	// The encoder itself, not only the round trip.
	if got := string(Encode(ExecDataMeta{ExecID: "e1", FD: "in", Bytes: 4096})); got != `{"exec_id":"e1","fd":"in","bytes":4096}` {
		t.Errorf("stdin report encodes as %s", got)
	}
}
