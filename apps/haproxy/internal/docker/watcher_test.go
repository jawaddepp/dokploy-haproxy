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

func TestWatcherRejectsInvalidServerSchemeAndBracketsIPv6(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "docker.sock")

	mux := http.NewServeMux()
	mux.HandleFunc("/networks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"Name":"dokploy-network","Internal":false}]`))
	})
	mux.HandleFunc("/containers/json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{
				"Id": "bad111111111",
				"Names": ["/bad-scheme"],
				"State": "running",
				"Status": "Up 1 minute",
				"Labels": {
					"traefik.enable": "true",
					"traefik.http.routers.bad.rule": "Host(` + "`bad.test`" + `)",
					"traefik.http.services.bad.loadbalancer.server.scheme": "http://127.0.0.1:9402#",
					"traefik.http.services.bad.loadbalancer.server.port": "8080"
				},
				"NetworkSettings": {"Networks": {"dokploy-network": {"IPAddress": "10.0.1.9"}}}
			},
			{
				"Id": "good22222222",
				"Names": ["/good-h2c"],
				"State": "running",
				"Status": "Up 1 minute",
				"Labels": {
					"traefik.enable": "true",
					"traefik.http.routers.good.rule": "Host(` + "`good.test`" + `)",
					"traefik.http.services.good.loadbalancer.server.scheme": "H2C",
					"traefik.http.services.good.loadbalancer.server.port": "9000",
					"traefik.tcp.routers.goodtcp.rule": "HostSNI(` + "`tcp.test`" + `)",
					"traefik.tcp.services.goodtcp.loadbalancer.server.port": "5432"
				},
				"NetworkSettings": {"Networks": {"dokploy-network": {"GlobalIPv6Address": "fd00::10"}}}
			}
		]`))
	})
	mux.HandleFunc("/services", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{
				"ID": "svc-internal",
				"Spec": {
					"Name": "secret-db",
					"Labels": {
						"traefik.enable": "true",
						"traefik.http.routers.secret.rule": "Host(` + "`secret.test`" + `)"
					},
					"TaskTemplate": {"Networks": [{"Target": "net-int-id"}]}
				}
			},
			{
				"ID": "svc-public",
				"Spec": {
					"Name": "public-api",
					"Labels": {
						"traefik.enable": "true",
						"traefik.http.routers.pub.rule": "Host(` + "`pub.test`" + `)"
					},
					"TaskTemplate": {"Networks": [{"Target": "net-pub-id"}]}
				}
			}
		]`))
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
		EnableSwarm:    true,
	})
	// Serve both public and internal networks from /networks
	mux2 := http.NewServeMux()
	mux2.HandleFunc("/networks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{"Id":"net-pub-id","Name":"dokploy-network","Internal":false},
			{"Id":"net-int-id","Name":"db-internal","Internal":true}
		]`))
	})
	mux2.HandleFunc("/containers/json", mux.ServeHTTP)
	mux2.HandleFunc("/services", mux.ServeHTTP)
	srv.Handler = mux2

	dyn, errs := w.Discover(context.Background())
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	if badSvc := dyn.HTTP.Services["bad@docker"]; badSvc != nil && badSvc.LoadBalancer != nil && len(badSvc.LoadBalancer.Servers) > 0 {
		t.Fatalf("injected server.scheme must not populate backend servers, got %+v", badSvc.LoadBalancer.Servers)
	}
	goodSvc := dyn.HTTP.Services["good@docker"]
	if goodSvc == nil || goodSvc.LoadBalancer == nil || len(goodSvc.LoadBalancer.Servers) != 1 {
		t.Fatalf("expected good@docker service with 1 server, got %+v", goodSvc)
	}
	if got := goodSvc.LoadBalancer.Servers[0].URL; got != "h2c://[fd00::10]:9000" {
		t.Fatalf("expected h2c://[fd00::10]:9000, got %q", got)
	}
	goodTCP := dyn.TCP.Services["goodtcp@docker"]
	if goodTCP == nil || goodTCP.LoadBalancer == nil || len(goodTCP.LoadBalancer.Servers) != 1 || goodTCP.LoadBalancer.Servers[0].Address != "[fd00::10]:5432" {
		t.Fatalf("expected bracketed IPv6 TCP server [fd00::10]:5432, got %+v", goodTCP)
	}
	if _, leaked := dyn.HTTP.Routers["secret@swarm"]; leaked {
		t.Fatalf("Swarm service on internal:true network must never be exposed")
	}
	if _, ok := dyn.HTTP.Routers["pub@swarm"]; !ok {
		t.Fatalf("expected Swarm service on dokploy-network to be discovered")
	}

	// System networks (ingress, docker_gwbridge, host, none) must NEVER be routable.
	for _, sysNet := range []string{"ingress", "docker_gwbridge", "host", "none"} {
		if !isSystemNonRoutableNetwork(sysNet) {
			t.Fatalf("expected %q to be classified as non-routable system network", sysNet)
		}
	}
	if isSystemNonRoutableNetwork("dokploy-network") {
		t.Fatalf("dokploy-network must remain routable")
	}
}
