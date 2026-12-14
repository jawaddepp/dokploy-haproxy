package docker

import (
	"testing"
)

func TestParseDokployComposeLabels(t *testing.T) {
	labels := map[string]string{
		"traefik.enable":                                                    "true",
		"traefik.docker.network":                                            "dokploy-network",
		"traefik.http.routers.myapp-1-web.rule":                             "Host(`app.example.com`) && PathPrefix(`/api`)",
		"traefik.http.routers.myapp-1-web.entrypoints":                      "web",
		"traefik.http.routers.myapp-1-web.service":                          "myapp-1-web",
		"traefik.http.routers.myapp-1-web.middlewares":                      "redirect-to-https@file",
		"traefik.http.services.myapp-1-web.loadbalancer.server.port":        "8080",
		"traefik.http.routers.myapp-1-websecure.rule":                       "Host(`app.example.com`) && PathPrefix(`/api`)",
		"traefik.http.routers.myapp-1-websecure.entrypoints":                "websecure",
		"traefik.http.routers.myapp-1-websecure.service":                    "myapp-1-websecure",
		"traefik.http.routers.myapp-1-websecure.tls.certresolver":           "letsencrypt",
		"traefik.http.routers.myapp-1-websecure.middlewares":                "stripprefix-myapp-1,addprefix-myapp-1",
		"traefik.http.services.myapp-1-websecure.loadbalancer.server.port":  "8080",
		"traefik.http.middlewares.stripprefix-myapp-1.stripprefix.prefixes": "/api",
		"traefik.http.middlewares.addprefix-myapp-1.addprefix.prefix":       "/v2",
		"haproxy.balance":                                                   "roundrobin",
		"haproxy.maxconn":                                                   "500",
	}

	doc := ParseLabels("myapp", "172.20.0.15", 80, labels, "docker", "")

	if len(doc.HTTP.Routers) != 2 {
		t.Fatalf("expected 2 routers, got %d", len(doc.HTTP.Routers))
	}
	ws := doc.HTTP.Routers["myapp-1-websecure"]
	if ws == nil || ws.TLS == nil || ws.TLS.CertResolver != "letsencrypt" {
		t.Fatalf("websecure TLS certresolver not parsed: %+v", ws)
	}
	if len(ws.Middlewares) != 2 || ws.Middlewares[0] != "stripprefix-myapp-1" {
		t.Fatalf("unexpected middlewares: %+v", ws.Middlewares)
	}
	svc := doc.HTTP.Services["myapp-1-websecure"]
	if svc == nil || len(svc.LoadBalancer.Servers) != 1 || svc.LoadBalancer.Servers[0].URL != "http://172.20.0.15:8080" {
		t.Fatalf("unexpected service: %+v", svc)
	}
	if svc.HAProxy == nil || svc.HAProxy.Balance != "roundrobin" || svc.HAProxy.MaxConn != 500 {
		t.Fatalf("native haproxy.* labels not applied: %+v", svc.HAProxy)
	}
	mwStrip := doc.HTTP.Middlewares["stripprefix-myapp-1"]
	if mwStrip == nil || mwStrip.StripPrefix == nil || len(mwStrip.StripPrefix.Prefixes) != 1 || mwStrip.StripPrefix.Prefixes[0] != "/api" {
		t.Fatalf("stripprefix middleware not parsed: %+v", mwStrip)
	}
}

func TestStrictNetworkIsolationAndExposedByDefault(t *testing.T) {
	// exposedByDefault=false must reject containers without explicit traefik.enable=true
	if isEnabled(map[string]string{}, false) {
		t.Fatalf("container without labels must not be exposed when exposedByDefault=false")
	}
	if isEnabled(map[string]string{"traefik.enable": "false"}, false) {
		t.Fatalf("container with traefik.enable=false must not be exposed")
	}
	if !isEnabled(map[string]string{"traefik.enable": "true"}, false) {
		t.Fatalf("container with traefik.enable=true must be exposed")
	}

	internalNets := map[string]bool{"crypto-internal": true, "ledger-internal": true}
	proxyNets := map[string]bool{"dokploy-network": true, "isolated-compose-net": true}

	makeContainer := func(nets map[string]string) dockerContainer {
		var c dockerContainer
		c.NetworkSettings.Networks = make(map[string]struct {
			IPAddress string `json:"IPAddress"`
		})
		for k, ip := range nets {
			c.NetworkSettings.Networks[k] = struct {
				IPAddress string `json:"IPAddress"`
			}{IPAddress: ip}
		}
		return c
	}

	// 1. Isolated backend (e.g. signer / postgres-cpp / rabbitmq / LedgerCore / TigerBeetle) ONLY on internal:true network -> MUST return ""
	signer := makeContainer(map[string]string{"crypto-internal": "10.99.0.5"})
	if ip := pickContainerIP(signer, "dokploy-network", false, internalNets, proxyNets); ip != "" {
		t.Fatalf("internal-only container must never be routed, got IP %q", ip)
	}
	// Even if explicitly mis-labeled with an internal network -> still refused!
	if ip := pickContainerIP(signer, "crypto-internal", true, internalNets, proxyNets); ip != "" {
		t.Fatalf("internal:true network must never be selected even if explicitly named, got IP %q", ip)
	}

	// 2. Multi-network edge service (dashboard:4211 / api:4210) on BOTH internal and dokploy-network -> MUST pick dokploy-network IP only
	api := makeContainer(map[string]string{
		"crypto-internal": "10.99.0.10",
		"dokploy-network": "172.18.0.20",
	})
	if ip := pickContainerIP(api, "dokploy-network", true, internalNets, proxyNets); ip != "172.18.0.20" {
		t.Fatalf("expected dokploy-network IP 172.18.0.20, got %q", ip)
	}

	// 3. Container pinned to traefik.docker.network=dokploy-network but NOT attached to it -> MUST NOT fall back to another network
	unattached := makeContainer(map[string]string{"isolated-compose-net": "172.22.0.5"})
	if ip := pickContainerIP(unattached, "dokploy-network", true, internalNets, proxyNets); ip != "" {
		t.Fatalf("explicit network pin must not fall back to another network, got %q", ip)
	}

	// 4. Dokploy isolatedDeployment container on shared non-internal network without explicit pin -> allowed
	if ip := pickContainerIP(unattached, "dokploy-network", false, internalNets, proxyNets); ip != "172.22.0.5" {
		t.Fatalf("shared non-internal isolated deployment network should resolve, got %q", ip)
	}
}
