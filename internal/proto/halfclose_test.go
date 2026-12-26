package proto

import (
	"errors"
	"io"
	"testing"
	"time"
)

func openPair(t *testing.T) (host, guest *Stream, hm, gm *Mux) {
	t.Helper()
	hm, gm = pipeMuxes(t)
	host, err := hm.Open(OpExecReq, nil)
	if err != nil {
		t.Fatal(err)
	}
	if guest, err = gm.Accept(); err != nil {
		t.Fatal(err)
	}
	if _, err := guest.Recv(); err != nil {
		t.Fatal(err)
	}
	return host, guest, hm, gm
}

// TestControlFramesSurviveHalfClose: the peer forgot a stream on its FIN, so a
// KILL sent after stdin was closed was dropped while Signal reported success.
func TestControlFramesSurviveHalfClose(t *testing.T) {
	host, guest, _, gm := openPair(t)
	if err := host.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if f, err := guest.Recv(); err != nil || !f.has(FlagFin) {
		t.Fatalf("want the FIN frame, got %+v, %v", f, err)
	}
	if _, err := guest.Recv(); err != io.EOF {
		t.Fatalf("Recv after FIN: %v, want EOF", err)
	}
	if err := host.Send(OpExecSignal, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if f, err := guest.RecvControl(); err != nil || f.Op != OpExecSignal {
		t.Fatalf("signal after half-close: %+v, %v", f, err)
	}

	if err := guest.SendFin(OpExecExit, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := guest.RecvControl(); err != io.EOF {
		t.Fatalf("RecvControl after both FINs: %v, want EOF", err)
	}
	gm.mu.Lock()
	n := len(gm.streams)
	gm.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d streams left after both sides finished", n)
	}
}

func TestSendOnFinishedStreamFails(t *testing.T) {
	host, guest, hm, _ := openPair(t)
	guest.SendFin(OpExecExit, nil)
	host.Recv()
	host.Close()
	if err := host.Send(OpExecSignal, nil); !errors.Is(err, ErrStreamClosed) {
		t.Fatalf("send on a finished stream: %v, want ErrStreamClosed", err)
	}
	hm.Close()
	if err := host.Send(OpExecSignal, nil); !errors.Is(err, ErrMuxClosed) {
		t.Fatalf("send on a dead mux: %v, want ErrMuxClosed", err)
	}
}

// TestOversizedFrameKeepsTheMux: a refused frame puts nothing on the wire, but
// it used to take the connection down, and every exec of the sandbox with it.
func TestOversizedFrameKeepsTheMux(t *testing.T) {
	host, guest, hm, _ := openPair(t)
	big := make([]byte, MaxFrameSize+1)
	if err := host.SendBinary(OpExecData, big); err != ErrFrameTooLarge {
		t.Fatalf("send: %v", err)
	}
	if err := host.SendFin(OpExecData, big); err != ErrFrameTooLarge {
		t.Fatalf("fin: %v", err)
	}
	select {
	case <-hm.Done():
		t.Fatal("the mux died")
	default:
	}
	host.Close() // the refused FIN must not have used up the real one
	done := make(chan error, 1)
	go func() { _, err := guest.Recv(); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("want the FIN frame, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the FIN never arrived")
	}
}
