package main

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/api"
	"github.com/substrate-sh/substrate/internal/cell"
	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/logging"
	"github.com/substrate-sh/substrate/internal/store"
)

// One address that opens connections and sends nothing meets no rate limit. It
// used to be able to take every connection of the cell, and so of the fleet.
func TestPublicListenersLimitOneAddress(t *testing.T) {
	loopback := []string{"127.0.0.0/8"}
	for _, tc := range []struct {
		name, server string
		proxies      []string
		opened       int
		refused      bool
	}{
		{"previews", "gateway", nil, maxPreviewConnsPerAddr, true},
		{"previews behind a proxy", "gateway", loopback, maxPreviewConnsPerAddr, false},
		// Nodes report here, many of them perhaps from one address.
		{"api has room for nodes and streams", "api", nil, 4 * maxPreviewConnsPerAddr, false},
		{"api", "api", nil, maxAPIConnsPerAddr, true},
		{"api behind a proxy", "api", loopback, maxAPIConnsPerAddr, false},
		{"api in all", "api", loopback, maxConns, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "cell.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			log, cfg := logging.New("error"), config.Defaults()
			cfg.Cell.NodeSecret, cfg.Cell.AllowPlaintextDev = strings.Repeat("n", 32), true
			cfg.Cell.ListenHTTP, cfg.API.MetricsListen, cfg.API.TrustedProxies = "127.0.0.1:0", "", tc.proxies
			cfg.Gateway.Enabled, cfg.Gateway.Listen = true, "127.0.0.1:0"
			srv, err := cell.NewServer(cfg, log, st, nil, nil, http.NotFoundHandler())
			if err != nil {
				t.Fatal(err)
			}
			servers, err := listen(cfg, log, srv, api.NewServer(cfg, log, st, nil), http.NotFoundHandler(), nil)
			if err != nil {
				t.Fatal(err)
			}
			var ln net.Listener
			for _, s := range servers {
				defer s.ln.Close()
				if s.name == tc.server {
					ln = s.ln
				}
			}
			accepted := make(chan net.Conn)
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					accepted <- c
				}
			}()
			dial := func() net.Conn {
				c, err := net.Dial("tcp", ln.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				return c
			}
			served := func() net.Conn {
				select {
				case c := <-accepted:
					return c
				case <-time.After(5 * time.Second):
					t.Fatal("a connection below the limits was refused")
					return nil
				}
			}
			for range tc.opened {
				defer dial().Close()
				defer served().Close()
			}
			extra := dial()
			defer extra.Close()
			if !tc.refused {
				defer served().Close()
				return
			}
			extra.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := extra.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("one more connection was not closed: %v", err)
			}
		})
	}
}

func TestConsoleOnTheCell(t *testing.T) {
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "cell.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	log, cfg := logging.New("error"), config.Defaults()
	cfg.API.AdminKey = adminKey
	cfg.Cell.NodeSecret, cfg.Cell.AllowPlaintextDev = strings.Repeat("n", 32), true
	cfg.Cell.ListenHTTP, cfg.API.MetricsListen, cfg.API.ConsoleListen, cfg.Gateway.Enabled = "127.0.0.1:0", "", "127.0.0.1:0", false
	records := api.NewServer(cfg, log, st, nil)
	srv, err := cell.NewServer(cfg, log, st, nil, nil, records.Routes())
	if err != nil {
		t.Fatal(err)
	}
	servers, err := listen(cfg, log, srv, records, records.Routes(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range servers {
		defer s.ln.Close()
		if s.name != "console" {
			continue
		}
		for path, want := range map[string]int{"/": 200, "/v1/admin/overview": 200, "/v1/sandboxes": 404} {
			req := httptest.NewRequest("GET", path, nil)
			req.Header.Set("Authorization", "Bearer "+adminKey)
			rec := httptest.NewRecorder()
			s.http.Handler.ServeHTTP(rec, req)
			if rec.Code != want {
				t.Errorf("%s: %d, want %d: %.100s", path, rec.Code, want, rec.Body)
			}
		}
		return
	}
	t.Fatal("no listener for the console")
}
