package docker

import (
	"context"
	"net"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestWatcherRetainsLastKnownGoodOnTransientDockerError(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "docker.sock")

	var failContainers atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/networks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"Name":"dokploy-network","Internal":false}]`))
	})
	mux.HandleFunc("/containers/json", func(w http.ResponseWriter, _ *http.Request) {
		if failContainers.Load() {
			http.Error(w, "daemon restarting", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{
			"Id": "abc123456789",
			"Names": ["/demo-app"],
			"State": "running",
			"Status": "Up 1 minute",
			"Labels": {
				"traefik.enable": "true",
				"traefik.http.routers.demo.rule": "Host(` + "`demo.test`" + `)",
				"traefik.http.services.demo.loadbalancer.server.port": "8080"
			},
			"NetworkSettings": {
				"Networks": {
					"dokploy-network": {"IPAddress": "10.0.1.5"}
				}
			}
		}]`))
	})

	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	w := NewWatcher(Options{
		SocketPath:     sock,
		DefaultNetwork: "dokploy-network",
		EnableDocker:   true,
	})

	dyn1, errs1 := w.Discover(context.Background())
	if len(errs1) != 0 {
		t.Fatalf("unexpected initial errors: %v", errs1)
	}
	if _, ok := dyn1.HTTP.Routers["demo@docker"]; !ok {
		t.Fatalf("expected demo@docker router on initial discovery, got %+v", dyn1.HTTP.Routers)
	}

	// Simulate transient Docker HTTP 500 error: MUST preserve demo@docker and report warning!
	failContainers.Store(true)
	dyn2, errs2 := w.Discover(context.Background())
	if len(errs2) == 0 {
		t.Fatalf("expected warning when Docker daemon returns 500")
	}
	if _, ok := dyn2.HTTP.Routers["demo@docker"]; !ok {
		t.Fatalf("expected demo@docker retained during transient Docker 500, got %+v", dyn2.HTTP.Routers)
	}
}
