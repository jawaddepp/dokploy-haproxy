package docker

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dokploy/dokploy-haproxy/internal/config"
)

var (
	validLabelNameRe  = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	containerIDHexRe  = regexp.MustCompile(`[0-9a-f]{64}`)
)

type Watcher struct {
	mu                     sync.Mutex
	socketPath             string
	defaultNetwork         string
	dockerNetwork          string
	swarmNetwork           string
	exposedByDefault       bool
	dockerExposedByDefault bool
	swarmExposedByDefault  bool
	enableDocker           bool
	enableSwarm            bool
	defaultRule            string
	lastInternalNets       map[string]bool
	hasInternalNets        bool
	lastProxyNets          map[string]bool
	selfIDs                []string
	lastDockerDyn          *config.DynamicConfig
	hasDockerSnapshot      bool
	lastSwarmDyn           *config.DynamicConfig
	hasSwarmSnapshot       bool
	client                 *http.Client
	streamClient           *http.Client
}

type Options struct {
	SocketPath             string
	DefaultNetwork         string
	DockerNetwork          string
	SwarmNetwork           string
	ExposedByDefault       bool
	DockerExposedByDefault bool
	SwarmExposedByDefault  bool
	EnableDocker           bool
	EnableSwarm            bool
	DefaultRule            string
}

func (w *Watcher) Options() Options {
	return Options{
		SocketPath:             w.socketPath,
		DefaultNetwork:         w.defaultNetwork,
		DockerNetwork:          w.dockerNetwork,
		SwarmNetwork:           w.swarmNetwork,
		ExposedByDefault:       w.exposedByDefault,
		DockerExposedByDefault: w.dockerExposedByDefault,
		SwarmExposedByDefault:  w.swarmExposedByDefault,
		EnableDocker:           w.enableDocker,
		EnableSwarm:            w.enableSwarm,
		DefaultRule:            w.defaultRule,
	}
}

func NewWatcher(opts Options) *Watcher {
	sock := opts.SocketPath
	if sock == "" {
		sock = "/var/run/docker.sock"
	}
	sock = strings.TrimPrefix(sock, "unix://")
	if opts.DefaultNetwork == "" {
		opts.DefaultNetwork = "dokploy-network"
	}
	dockerNet := opts.DockerNetwork
	if dockerNet == "" {
		dockerNet = opts.DefaultNetwork
	}
	swarmNet := opts.SwarmNetwork
	if swarmNet == "" {
		swarmNet = opts.DefaultNetwork
	}
	dockerExposed := opts.DockerExposedByDefault || (!opts.SwarmExposedByDefault && opts.ExposedByDefault)
	swarmExposed := opts.SwarmExposedByDefault || (!opts.DockerExposedByDefault && opts.ExposedByDefault)

	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		d := net.Dialer{Timeout: 5 * time.Second}
		return d.DialContext(ctx, "unix", sock)
	}

	return &Watcher{
		socketPath:             sock,
		defaultNetwork:         opts.DefaultNetwork,
		dockerNetwork:          dockerNet,
		swarmNetwork:           swarmNet,
		exposedByDefault:       opts.ExposedByDefault,
		dockerExposedByDefault: dockerExposed,
		swarmExposedByDefault:  swarmExposed,
		enableDocker:           opts.EnableDocker,
		enableSwarm:            opts.EnableSwarm,
		defaultRule:            opts.DefaultRule,
		selfIDs:                selfContainerIDCandidates(),
		client: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				DialContext:         dial,
				IdleConnTimeout:     30 * time.Second,
				MaxIdleConnsPerHost: 4,
			},
		},
		streamClient: &http.Client{
			Transport: &http.Transport{
				DialContext:           dial,
				ResponseHeaderTimeout: 10 * time.Second,
				IdleConnTimeout:       30 * time.Second,
			},
		},
	}
}

type dockerContainerNetwork struct {
	IPAddress         string `json:"IPAddress"`
	GlobalIPv6Address string `json:"GlobalIPv6Address"`
}

type dockerContainer struct {
	ID              string            `json:"Id"`
	Names           []string          `json:"Names"`
	State           string            `json:"State"`
	Status          string            `json:"Status"`
	Labels          map[string]string `json:"Labels"`
	Ports           []dockerPort      `json:"Ports"`
	NetworkSettings struct {
		Networks map[string]dockerContainerNetwork `json:"Networks"`
	} `json:"NetworkSettings"`
}

type dockerNetwork struct {
	ID       string `json:"Id"`
	Name     string `json:"Name"`
	Internal bool   `json:"Internal"`
}

type networkInventory struct {
	internalByName map[string]bool
	internalByID   map[string]bool
	nameByID       map[string]string
}

type dockerPort struct {
	PrivatePort int    `json:"PrivatePort"`
	Type        string `json:"Type"`
}

type swarmService struct {
	ID   string `json:"ID"`
	Spec struct {
		Name     string            `json:"Name"`
		Labels   map[string]string `json:"Labels"`
		Networks []struct {
			Target string `json:"Target"`
		} `json:"Networks"`
		TaskTemplate struct {
			Networks []struct {
				Target string `json:"Target"`
			} `json:"Networks"`
		} `json:"TaskTemplate"`
	} `json:"Spec"`
	Endpoint struct {
		VirtualIPs []struct {
			NetworkID string `json:"NetworkID"`
			Addr      string `json:"Addr"`
		} `json:"VirtualIPs"`
	} `json:"Endpoint"`
}

// Watch streams Docker container/service/network events and invokes onChange (debounced).
func (w *Watcher) Watch(ctx context.Context, onChange func()) {
	if !w.enableDocker && !w.enableSwarm {
		return
	}

	filters := url.QueryEscape(`{"type":["container","service","network"]}`)
	endpoint := "http://docker/events?filters=" + filters
	backoff := time.Second

	needsResync := false
	var lastLogAt time.Time
	for {
		if ctx.Err() != nil {
			return
		}
		started := time.Now()
		connected, streamErr := w.streamEvents(ctx, endpoint, onChange, needsResync)
		if ctx.Err() != nil {
			return
		}
		if streamErr != nil && time.Since(lastLogAt) >= 30*time.Second {
			log.Printf("[docker] event stream error (will retry): %v", streamErr)
			lastLogAt = time.Now()
		}
		// Any failed connect or dropped stream requires an immediate resync on the next successful connection
		// (including recovering from a Docker outage at controller startup).
		needsResync = true
		if connected && time.Since(started) > 30*time.Second {
			backoff = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
			if backoff < 15*time.Second {
				backoff *= 2
			}
		}
	}
}

func (w *Watcher) streamEvents(ctx context.Context, endpoint string, onChange func(), isReconnect bool) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return false, err
	}
	resp, err := w.streamClient.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("docker events status %d", resp.StatusCode)
	}
	if isReconnect {
		// Reconcile immediately after reconnecting so events missed while disconnected are never delayed.
		onChange()
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 16*1024), 256*1024)
	for scanner.Scan() {
		var evt struct {
			Type   string `json:"Type"`
			Action string `json:"Action"`
			Actor  struct {
				Attributes map[string]string `json:"Attributes"`
			} `json:"Actor"`
		}
		if json.Unmarshal(scanner.Bytes(), &evt) != nil {
			continue
		}
		// Match Docker's "health_status: healthy" / "health_status: unhealthy" prefix as well as core lifecycle events.
		relevant := strings.HasPrefix(evt.Action, "health_status")
		if !relevant {
			switch evt.Action {
			case "create", "start", "stop", "die", "destroy", "pause", "unpause",
				"update", "remove", "connect", "disconnect":
				relevant = true
			}
		}
		if !relevant {
			continue
		}
		// Skip container events for unlabeled containers when exposedByDefault=false to avoid churn during builds/crons.
		if evt.Type == "container" && !w.dockerExposedByDefault && len(evt.Actor.Attributes) > 0 {
			if !isEnabled(evt.Actor.Attributes, false) {
				continue
			}
		}
		// Skip network connect/disconnect/create/destroy events on unrelated networks (e.g. ephemeral build networks)
		// while still reacting to any network attached to the proxy, configured default networks,
		// or any connect/disconnect involving the proxy container itself.
		if evt.Type == "network" {
			netName := strings.TrimSpace(evt.Actor.Attributes["name"])
			containerID := strings.TrimSpace(evt.Actor.Attributes["container"])
			if !w.isSelfContainerID(containerID) && netName != "" && !w.isRelevantNetworkEvent(netName) {
				continue
			}
		}
		onChange()
	}
	return true, scanner.Err()
}

func (w *Watcher) isSelfContainerID(id string) bool {
	if id == "" {
		return false
	}
	for _, cand := range w.selfIDs {
		if len(cand) >= 12 && (id == cand || strings.HasPrefix(id, cand) || strings.HasPrefix(cand, id)) {
			return true
		}
	}
	return false
}

func (w *Watcher) isRelevantNetworkEvent(name string) bool {
	if name == w.defaultNetwork || name == w.dockerNetwork || name == w.swarmNetwork {
		return true
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.lastProxyNets) == 0 {
		return true
	}
	return w.lastProxyNets[name]
}

// Discover fetches current Docker containers & Swarm services and converts their labels into DynamicConfig.
func (w *Watcher) Discover(ctx context.Context) (*config.DynamicConfig, []string) {
	out := config.NewDynamicConfig()
	var errs []string

	var netInv networkInventory
	var netErr error
	if w.enableDocker || w.enableSwarm {
		netInv, netErr = w.listNetworkInventory(ctx)
		if netErr != nil {
			errs = append(errs, fmt.Sprintf("docker list networks: %v", netErr))
		} else {
			w.mu.Lock()
			w.lastInternalNets = netInv.internalByName
			w.hasInternalNets = true
			w.mu.Unlock()
		}
	}

	var proxyNets map[string]bool
	proxySelfFound := false
	if w.enableDocker {
		if netErr != nil {
			// Retain complete last-known-good Docker snapshot on network inventory failure instead of
			// evaluating newly discovered containers against stale internal-network metadata.
			w.mu.Lock()
			if w.hasDockerSnapshot && w.lastDockerDyn != nil {
				config.MergeDynamic(out, w.lastDockerDyn, "docker")
			}
			w.mu.Unlock()
			goto discoverSwarm
		}

		containers, err := w.listContainers(ctx)
		if err != nil {
			errs = append(errs, fmt.Sprintf("docker list containers: %v", err))
			w.mu.Lock()
			if w.hasDockerSnapshot && w.lastDockerDyn != nil {
				config.MergeDynamic(out, w.lastDockerDyn, "docker")
			}
			if len(w.lastProxyNets) > 0 {
				proxyNets = w.lastProxyNets
			}
			w.mu.Unlock()
		} else {
			dockerDoc := config.NewDynamicConfig()
			proxyNets, proxySelfFound = detectProxyNetworksWithMatch(containers, w.dockerNetwork)
			sort.Slice(containers, func(i, j int) bool { return containers[i].ID < containers[j].ID })
			for _, c := range containers {
				if strings.ToLower(c.State) != "running" {
					continue
				}
				// Skip containers failing or still booting their Docker HEALTHCHECK so unready/failing replicas don't receive traffic.
				lowStatus := strings.ToLower(c.Status)
				if strings.Contains(lowStatus, "(unhealthy)") || strings.Contains(lowStatus, "(health: starting)") {
					continue
				}
				if !isEnabled(c.Labels, w.dockerExposedByDefault) {
					continue
				}
				targetNet, explicitNet := w.resolveNetworkName(c.Labels, w.dockerNetwork, "traefik.docker.network")
				ip := pickContainerIP(c, targetNet, explicitNet, netInv.internalByName, proxyNets)
				if ip == "" {
					continue
				}
				defaultPort := pickDefaultPort(c.Ports)
				name := cleanContainerName(c.Names, c.ID)
				doc := ParseLabels(name, ip, defaultPort, c.Labels, "docker", w.defaultRule)
				config.MergeDynamic(dockerDoc, doc, "docker")
			}
			w.mu.Lock()
			w.lastDockerDyn = dockerDoc
			w.hasDockerSnapshot = true
			if len(proxyNets) > 0 {
				w.lastProxyNets = proxyNets
			}
			w.mu.Unlock()
			config.MergeDynamic(out, dockerDoc, "docker")
		}
	}

discoverSwarm:
	if w.enableSwarm {
		if netErr != nil {
			w.mu.Lock()
			if w.hasSwarmSnapshot && w.lastSwarmDyn != nil {
				config.MergeDynamic(out, w.lastSwarmDyn, "swarm")
			}
			w.mu.Unlock()
			return out, errs
		}
		// In Swarm-only mode (enableDocker == false), still discover the proxy's actual attached networks
		// so secondary shared overlay networks work and non-routable system networks are excluded.
		if len(proxyNets) == 0 {
			if containers, cErr := w.listContainers(ctx); cErr == nil {
				proxyNets, proxySelfFound = detectProxyNetworksWithMatch(containers, w.swarmNetwork)
				if len(proxyNets) > 0 {
					w.mu.Lock()
					w.lastProxyNets = proxyNets
					w.mu.Unlock()
				}
			} else {
				w.mu.Lock()
				if len(w.lastProxyNets) > 0 {
					proxyNets = w.lastProxyNets
				}
				w.mu.Unlock()
			}
		}
		if (!proxySelfFound || len(proxyNets) == 0) && w.swarmNetwork != "" && !isSystemNonRoutableNetwork(w.swarmNetwork) {
			cloned := make(map[string]bool, len(proxyNets)+1)
			for k, v := range proxyNets {
				cloned[k] = v
			}
			cloned[w.swarmNetwork] = true
			proxyNets = cloned
		}
		services, err := w.listSwarmServices(ctx)
		if err != nil {
			if !strings.Contains(err.Error(), "status 503") {
				errs = append(errs, fmt.Sprintf("docker list swarm services: %v", err))
			}
			w.mu.Lock()
			if w.hasSwarmSnapshot && w.lastSwarmDyn != nil {
				config.MergeDynamic(out, w.lastSwarmDyn, "swarm")
			}
			w.mu.Unlock()
		} else {
			swarmDoc := config.NewDynamicConfig()
			sort.Slice(services, func(i, j int) bool { return services[i].ID < services[j].ID })
			for _, svc := range services {
				if !isEnabled(svc.Spec.Labels, w.swarmExposedByDefault) {
					continue
				}
				// In Docker Swarm, service name resolves via Docker embedded DNS (127.0.0.11) on overlay networks.
				host := svc.Spec.Name
				if host == "" {
					continue
				}
				targetNet, explicitNet := w.resolveNetworkName(svc.Spec.Labels, w.swarmNetwork, "traefik.swarm.network", "traefik.docker.network")
				if !swarmServiceHasAllowedNetwork(svc, targetNet, explicitNet, netInv, proxyNets) {
					continue
				}
				doc := ParseLabels(host, host, 80, svc.Spec.Labels, "swarm", w.defaultRule)
				config.MergeDynamic(swarmDoc, doc, "swarm")
			}
			w.mu.Lock()
			w.lastSwarmDyn = swarmDoc
			w.hasSwarmSnapshot = true
			w.mu.Unlock()
			config.MergeDynamic(out, swarmDoc, "swarm")
		}
	}

	return out, errs
}

func (w *Watcher) listContainers(ctx context.Context) ([]dockerContainer, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/containers/json", nil)
	if err != nil {
		return nil, err
	}
	resp, err := w.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var list []dockerContainer
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&list); err != nil {
		return nil, err
	}
	return list, nil
}

func (w *Watcher) listSwarmServices(ctx context.Context) ([]swarmService, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/services", nil)
	if err != nil {
		return nil, err
	}
	resp, err := w.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("swarm unavailable (status %d)", resp.StatusCode)
	}
	var list []swarmService
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&list); err != nil {
		return nil, err
	}
	return list, nil
}

func isEnabled(labels map[string]string, exposedByDefault bool) bool {
	if v, ok := labels["haproxy.enable"]; ok {
		return strings.EqualFold(strings.TrimSpace(v), "true")
	}
	if v, ok := labels["traefik.enable"]; ok {
		return strings.EqualFold(strings.TrimSpace(v), "true")
	}
	return exposedByDefault
}

func (w *Watcher) listNetworkInventory(ctx context.Context) (networkInventory, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/networks", nil)
	if err != nil {
		return networkInventory{}, err
	}
	resp, err := w.client.Do(req)
	if err != nil {
		return networkInventory{}, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		return networkInventory{}, fmt.Errorf("status %d", resp.StatusCode)
	}
	var nets []dockerNetwork
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&nets); err != nil {
		return networkInventory{}, err
	}
	inv := networkInventory{
		internalByName: make(map[string]bool),
		internalByID:   make(map[string]bool),
		nameByID:       make(map[string]string, len(nets)),
	}
	for _, n := range nets {
		if n.ID != "" && n.Name != "" {
			inv.nameByID[n.ID] = n.Name
		}
		if n.Internal {
			if n.Name != "" {
				inv.internalByName[n.Name] = true
			}
			if n.ID != "" {
				inv.internalByID[n.ID] = true
			}
		}
	}
	return inv, nil
}

// isSystemNonRoutableNetwork excludes Docker/Swarm control networks (ingress routing mesh,
// docker_gwbridge, host, none) that never provide service-to-service proxy routing and must never
// bypass internal-network isolation.
func isSystemNonRoutableNetwork(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "ingress", "docker_gwbridge", "host", "none":
		return true
	default:
		return false
	}
}

// swarmServiceHasAllowedNetwork verifies that a Swarm service (VIP or DNSRR) is attached to
// at least one non-internal, routable network shared with the proxy (honoring explicit network labels).
func swarmServiceHasAllowedNetwork(svc swarmService, preferredNet string, explicitNet bool, inv networkInventory, proxyNets map[string]bool) bool {
	var attached []string
	seen := make(map[string]bool)
	addRef := func(ref string) {
		ref = strings.TrimSpace(ref)
		if ref == "" || seen[ref] {
			return
		}
		seen[ref] = true
		attached = append(attached, ref)
	}
	for _, vip := range svc.Endpoint.VirtualIPs {
		addRef(vip.NetworkID)
	}
	for _, na := range svc.Spec.TaskTemplate.Networks {
		addRef(na.Target)
	}
	for _, na := range svc.Spec.Networks {
		addRef(na.Target)
	}
	if len(attached) == 0 || len(proxyNets) == 0 {
		// Fail closed if Swarm returned no network attachments or proxy networks are unknown.
		return false
	}
	for _, ref := range attached {
		name := ref
		if mapped, ok := inv.nameByID[ref]; ok {
			name = mapped
		}
		if isSystemNonRoutableNetwork(name) || inv.internalByID[ref] || inv.internalByName[name] {
			continue
		}
		if explicitNet {
			if name == preferredNet || ref == preferredNet {
				if proxyNets[name] {
					return true
				}
			}
			continue
		}
		if proxyNets[name] {
			return true
		}
	}
	return false
}

// detectProxyNetworks discovers the routable Docker networks attached to this proxy container so we never
// route to containers on isolated networks that HAProxy cannot (and must not) reach.
// Fails closed to defaultNetwork when self-identity cannot be resolved.
func detectProxyNetworks(containers []dockerContainer, defaultNetwork string) map[string]bool {
	nets, _ := detectProxyNetworksWithMatch(containers, defaultNetwork)
	return nets
}

func detectProxyNetworksWithMatch(containers []dockerContainer, defaultNetwork string) (map[string]bool, bool) {
	extractRoutable := func(c dockerContainer) map[string]bool {
		nets := make(map[string]bool, len(c.NetworkSettings.Networks))
		for name := range c.NetworkSettings.Networks {
			if !isSystemNonRoutableNetwork(name) {
				nets[name] = true
			}
		}
		return nets
	}
	candidates := selfContainerIDCandidates()
	// First pass: prefer exact 64-char container ID matches (never ambiguous).
	for _, id := range candidates {
		if len(id) < 64 {
			continue
		}
		for _, c := range containers {
			if c.ID == id {
				if nets := extractRoutable(c); len(nets) > 0 {
					return nets, true
				}
			}
		}
	}
	// Second pass: prefix match only on >=12-char IDs so short custom hostnames never collide.
	for _, id := range candidates {
		if len(id) < 12 {
			continue
		}
		for _, c := range containers {
			if strings.HasPrefix(c.ID, id) {
				if nets := extractRoutable(c); len(nets) > 0 {
					return nets, true
				}
			}
		}
	}
	if defaultNetwork != "" && !isSystemNonRoutableNetwork(defaultNetwork) {
		return map[string]bool{defaultNetwork: true}, false
	}
	return nil, false
}

func selfContainerIDCandidates() []string {
	seen := make(map[string]bool)
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	// Prefer full 64-char IDs from procfs before shorter hostname aliases.
	for _, procPath := range []string{"/proc/self/mountinfo", "/proc/self/cgroup"} {
		if b, err := os.ReadFile(procPath); err == nil {
			for _, m := range containerIDHexRe.FindAllString(string(b), -1) {
				add(m)
			}
		}
	}
	if host, err := os.Hostname(); err == nil {
		add(host)
	}
	return out
}

func (w *Watcher) resolveNetworkName(labels map[string]string, fallbackNet string, labelKeys ...string) (string, bool) {
	if v := strings.TrimSpace(labels["haproxy.network"]); v != "" {
		return v, true
	}
	for _, labelKey := range labelKeys {
		if v := strings.TrimSpace(labels[labelKey]); v != "" {
			return v, true
		}
	}
	if fallbackNet != "" {
		return fallbackNet, false
	}
	return w.defaultNetwork, false
}

// pickContainerIP enforces strict network isolation:
// 1. Never selects an IP from any Docker network marked `internal: true` or non-routable system networks.
// 2. If the container explicitly pinned `traefik.docker.network` / `haproxy.network`, strictly requires that network.
// 3. Otherwise prefers defaultNetwork (`dokploy-network`), and falls back ONLY to non-internal networks
//    shared with the proxy container (preserving Dokploy `isolatedDeployment` networks while isolating internal-only containers).
func pickContainerIP(c dockerContainer, preferredNetwork string, explicitNetwork bool, internalNets, proxyNets map[string]bool) string {
	// Fail closed if proxy network membership is empty/unknown.
	if len(proxyNets) == 0 {
		return ""
	}
	isAllowedNet := func(name string) bool {
		if isSystemNonRoutableNetwork(name) || internalNets[name] {
			return false
		}
		return proxyNets[name]
	}

	netAddr := func(name string) string {
		if !isAllowedNet(name) {
			return ""
		}
		n, ok := c.NetworkSettings.Networks[name]
		if !ok {
			return ""
		}
		if n.IPAddress != "" {
			return n.IPAddress
		}
		return n.GlobalIPv6Address
	}

	if preferredNetwork != "" {
		if ip := netAddr(preferredNetwork); ip != "" {
			return ip
		}
		// If the container explicitly pinned a network, never fall back to a different network.
		if explicitNetwork {
			return ""
		}
	}
	if ip := netAddr("dokploy-network"); ip != "" {
		return ip
	}

	keys := make([]string, 0, len(c.NetworkSettings.Networks))
	for k := range c.NetworkSettings.Networks {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if ip := netAddr(k); ip != "" {
			return ip
		}
	}
	return ""
}

func pickDefaultPort(ports []dockerPort) int {
	minPort := 0
	for _, p := range ports {
		if p.Type == "" || p.Type == "tcp" {
			if p.PrivatePort > 0 && p.PrivatePort <= 65535 {
				if minPort == 0 || p.PrivatePort < minPort {
					minPort = p.PrivatePort
				}
			}
		}
	}
	if minPort > 0 {
		return minPort
	}
	return 80
}

func cleanContainerName(names []string, id string) string {
	if len(names) > 0 && names[0] != "" {
		return strings.TrimPrefix(names[0], "/")
	}
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// ParseLabels translates Traefik v2/v3 Docker/Swarm labels AND native haproxy.* tuning labels into DynamicConfig.
func ParseLabels(resourceName, targetHost string, defaultPort int, labels map[string]string, provider, defaultRule string) *config.DynamicConfig {
	doc := config.NewDynamicConfig()
	if defaultPort <= 0 {
		defaultPort = 80
	}

	// Normalize label keys (preserve original value casing)
	svcPorts := make(map[string]int)
	svcInvalidPorts := make(map[string]string)
	svcSchemes := make(map[string]string)
	svcPassHost := make(map[string]bool)
	svcSetPassHost := make(map[string]bool)
	tcpSvcInvalidPorts := make(map[string]string)
	svcTune := &config.ServiceTune{}
	routerTune := &config.RouterTune{}

	// Native haproxy.* tuning overrides
	if v := strings.TrimSpace(labels["haproxy.balance"]); v != "" {
		svcTune.Balance = v
	}
	if v := strings.TrimSpace(labels["haproxy.maxconn"]); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			svcTune.MaxConn = n
		}
	}
	if v := strings.TrimSpace(labels["haproxy.backend.proto"]); v != "" {
		svcTune.Proto = v
	}
	if v := strings.TrimSpace(labels["haproxy.timeout.server"]); v != "" {
		svcTune.TimeoutServer = v
	}
	if v := strings.TrimSpace(labels["haproxy.timeout.tunnel"]); v != "" {
		svcTune.TimeoutTunnel = v
	}
	if v := strings.TrimSpace(labels["haproxy.ratelimit.rate"]); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			routerTune.RateLimitRate = n
		}
	}
	if v := strings.TrimSpace(labels["haproxy.ratelimit.period"]); v != "" {
		routerTune.RateLimitPeriod = v
	}

	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, rawKey := range keys {
		val := strings.TrimSpace(labels[rawKey])
		lowerKey := strings.ToLower(rawKey)
		if !strings.HasPrefix(lowerKey, "traefik.") {
			continue
		}
		parts := strings.Split(rawKey, ".")
		if len(parts) < 4 {
			continue
		}
		section := strings.ToLower(parts[1])
		kind := strings.ToLower(parts[2])
		name := parts[3]
		if !validLabelNameRe.MatchString(name) {
			continue
		}

		switch section {
		case "http":
			switch kind {
			case "routers":
				r := doc.HTTP.Routers[name]
				if r == nil {
					r = &config.HTTPRouter{Provider: provider}
					doc.HTTP.Routers[name] = r
				}
				rest := strings.ToLower(strings.Join(parts[4:], "."))
				switch rest {
				case "rule":
					r.Rule = val
				case "entrypoints":
					r.EntryPoints = splitCSV(val)
				case "service":
					r.Service = val
				case "middlewares":
					r.Middlewares = splitCSV(val)
				case "priority":
					if p, err := strconv.Atoi(val); err == nil {
						r.Priority = p
					}
				case "tls":
					if strings.EqualFold(val, "true") && r.TLS == nil {
						r.TLS = &config.RouterTLS{}
					}
				case "tls.certresolver":
					if r.TLS == nil {
						r.TLS = &config.RouterTLS{}
					}
					r.TLS.CertResolver = val
				case "tls.options":
					if r.TLS == nil {
						r.TLS = &config.RouterTLS{}
					}
					r.TLS.Options = val
				default:
					if strings.HasPrefix(rest, "tls.domains[") {
						applyRouterTLSDomainLabel(r, rest, val)
					}
				}
			case "services":
				rest := strings.ToLower(strings.Join(parts[4:], "."))
				svc := doc.HTTP.Services[name]
				if svc == nil {
					svc = &config.HTTPService{
						Provider:     provider,
						LoadBalancer: &config.HTTPLoadBalancer{},
					}
					doc.HTTP.Services[name] = svc
				}
				switch rest {
				case "loadbalancer.server.port":
					if p, err := strconv.Atoi(val); err == nil && p > 0 && p <= 65535 {
						svcPorts[name] = p
					} else if val != "" {
						svcInvalidPorts[name] = val
					}
				case "loadbalancer.server.scheme":
					lowScheme := strings.ToLower(strings.TrimSpace(val))
					if lowScheme == "http" || lowScheme == "https" || lowScheme == "h2c" {
						svcSchemes[name] = lowScheme
					} else if lowScheme != "" {
						// Reject invalid/injected schemes so container labels can never rewrite URL authority/SSRF.
						svcSchemes[name] = "__INVALID__:" + lowScheme
					}
				case "loadbalancer.passhostheader":
					svcPassHost[name] = strings.EqualFold(val, "true")
					svcSetPassHost[name] = true
				case "loadbalancer.sticky.cookie":
					if strings.EqualFold(val, "true") {
						ensureSticky(svc)
					}
				case "loadbalancer.sticky.cookie.name":
					ensureSticky(svc).Cookie.Name = val
				case "loadbalancer.sticky.cookie.secure":
					ensureSticky(svc).Cookie.Secure = strings.EqualFold(val, "true")
				case "loadbalancer.sticky.cookie.httponly":
					ensureSticky(svc).Cookie.HTTPOnly = strings.EqualFold(val, "true")
				case "loadbalancer.sticky.cookie.samesite":
					ensureSticky(svc).Cookie.SameSite = val
				case "loadbalancer.healthcheck.path":
					ensureHC(svc).Path = val
				case "loadbalancer.healthcheck.interval":
					ensureHC(svc).Interval = val
				case "loadbalancer.healthcheck.timeout":
					ensureHC(svc).Timeout = val
				case "loadbalancer.healthcheck.method":
					ensureHC(svc).Method = val
				case "loadbalancer.healthcheck.hostname":
					ensureHC(svc).Hostname = val
				case "loadbalancer.healthcheck.port":
					if p, err := strconv.Atoi(val); err == nil && p > 0 && p <= 65535 {
						ensureHC(svc).Port = p
					}
				default:
					if strings.HasPrefix(rest, "loadbalancer.healthcheck.headers.") && len(parts) >= 8 {
						hdrName := strings.Join(parts[7:], ".")
						if hdrName != "" {
							hc := ensureHC(svc)
							if hc.Headers == nil {
								hc.Headers = make(map[string]string)
							}
							hc.Headers[hdrName] = val
						}
					}
				}
			case "middlewares":
				applyMiddlewareLabel(doc, name, parts[4:], val, provider)
			}
		case "tcp":
			switch kind {
			case "routers":
				r := doc.TCP.Routers[name]
				if r == nil {
					r = &config.TCPRouter{Provider: provider}
					doc.TCP.Routers[name] = r
				}
				rest := strings.ToLower(strings.Join(parts[4:], "."))
				switch rest {
				case "rule":
					r.Rule = val
				case "entrypoints":
					r.EntryPoints = splitCSV(val)
				case "service":
					r.Service = val
				case "priority":
					if p, err := strconv.Atoi(val); err == nil {
						r.Priority = p
					}
				case "tls":
					if strings.EqualFold(val, "true") && r.TLS == nil {
						r.TLS = &config.TCPRouterTLS{}
					}
				case "tls.passthrough":
					if r.TLS == nil {
						r.TLS = &config.TCPRouterTLS{}
					}
					r.TLS.Passthrough = strings.EqualFold(val, "true")
				case "tls.certresolver":
					if r.TLS == nil {
						r.TLS = &config.TCPRouterTLS{}
					}
					r.TLS.CertResolver = val
				default:
					if strings.HasPrefix(rest, "tls.domains[") {
						applyTCPRouterTLSDomainLabel(r, rest, val)
					}
				}
			case "services":
				rest := strings.ToLower(strings.Join(parts[4:], "."))
				svc := doc.TCP.Services[name]
				if svc == nil {
					svc = &config.TCPService{
						Provider:     provider,
						LoadBalancer: &config.TCPLoadBalancer{},
					}
					doc.TCP.Services[name] = svc
				}
				if rest == "loadbalancer.server.port" {
					if p, err := strconv.Atoi(val); err == nil && p > 0 && p <= 65535 {
						svc.LoadBalancer.Servers = []config.TCPServer{{
							Address: net.JoinHostPort(targetHost, strconv.Itoa(p)),
						}}
					} else if val != "" {
						tcpSvcInvalidPorts[name] = val
					}
				}
			}
		}
	}

	// If no explicit router was declared but container is enabled and defaultRule is configured
	if len(doc.HTTP.Routers) == 0 && len(doc.TCP.Routers) == 0 && defaultRule != "" {
		ruleVal := strings.ReplaceAll(defaultRule, "{{ trimPrefix `/` .Name }}", resourceName)
		ruleVal = strings.ReplaceAll(ruleVal, "{{ normalize .Name }}", resourceName)
		doc.HTTP.Routers[resourceName] = &config.HTTPRouter{
			Rule:     ruleVal,
			Service:  resourceName,
			Provider: provider,
		}
	}

	// Ensure default service exists if routers omit explicit service or reference container service.
	// For scaled Docker Compose replicas (`com.docker.compose.project` + `com.docker.compose.service`),
	// share a stable service name so all replicas merge into one HAProxy load-balanced backend.
	defaultSvcName := resourceName
	if proj, svc := strings.TrimSpace(labels["com.docker.compose.project"]), strings.TrimSpace(labels["com.docker.compose.service"]); proj != "" && svc != "" {
		if candidate := sanitizeLabelServiceName(proj + "-" + svc); candidate != "" {
			defaultSvcName = candidate
		}
	}
	if len(doc.HTTP.Services) == 0 && len(doc.HTTP.Routers) > 0 {
		doc.HTTP.Services[defaultSvcName] = &config.HTTPService{
			Provider:     provider,
			LoadBalancer: &config.HTTPLoadBalancer{},
		}
	}

	// Populate server URLs and apply tuning for all discovered HTTP services
	for svcName, svc := range doc.HTTP.Services {
		if svc.LoadBalancer == nil {
			svc.LoadBalancer = &config.HTTPLoadBalancer{}
		}
		port := defaultPort
		invalidPort := false
		if badPort, bad := svcInvalidPorts[svcName]; bad {
			log.Printf("[docker] ignoring invalid loadbalancer.server.port %q on %s/%s", badPort, resourceName, svcName)
			invalidPort = true
		} else if p, ok := svcPorts[svcName]; ok {
			port = p
		}
		scheme := "http"
		invalidScheme := false
		if s, ok := svcSchemes[svcName]; ok && s != "" {
			if strings.HasPrefix(s, "__INVALID__:") {
				log.Printf("[docker] ignoring unsupported loadbalancer.server.scheme %q on %s/%s", strings.TrimPrefix(s, "__INVALID__:"), resourceName, svcName)
				invalidScheme = true
			} else {
				scheme = s
			}
		}
		if len(svc.LoadBalancer.Servers) == 0 && !invalidScheme && !invalidPort {
			svc.LoadBalancer.Servers = []config.HTTPServer{{
				URL: fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(targetHost, strconv.Itoa(port))),
			}}
		}
		if svcSetPassHost[svcName] {
			ph := svcPassHost[svcName]
			svc.LoadBalancer.PassHostHeader = &ph
		}
		if svcTune.Balance != "" || svcTune.MaxConn > 0 || svcTune.Proto != "" || svcTune.TimeoutServer != "" || svcTune.TimeoutTunnel != "" {
			cp := *svcTune
			svc.HAProxy = &cp
		}
	}

	// Link routers without explicit service name to the container's single/default service
	var singleSvc string
	if len(doc.HTTP.Services) == 1 {
		for k := range doc.HTTP.Services {
			singleSvc = k
		}
	} else {
		singleSvc = defaultSvcName
	}

	for _, r := range doc.HTTP.Routers {
		if r.Service == "" {
			r.Service = singleSvc
		}
		if routerTune.RateLimitRate > 0 {
			cp := *routerTune
			r.HAProxy = &cp
		}
	}

	// Ensure default TCP service exists if TCP routers omit explicit service (parity with HTTP routers).
	if len(doc.TCP.Services) == 0 && len(doc.TCP.Routers) > 0 {
		doc.TCP.Services[defaultSvcName] = &config.TCPService{
			Provider:     provider,
			LoadBalancer: &config.TCPLoadBalancer{},
		}
	}
	for tcpSvcName, badPort := range tcpSvcInvalidPorts {
		log.Printf("[docker] ignoring invalid tcp loadbalancer.server.port %q on %s/%s", badPort, resourceName, tcpSvcName)
	}
	for tcpSvcName, tcpSvc := range doc.TCP.Services {
		if tcpSvc.LoadBalancer == nil {
			tcpSvc.LoadBalancer = &config.TCPLoadBalancer{}
		}
		if len(tcpSvc.LoadBalancer.Servers) == 0 && tcpSvcInvalidPorts[tcpSvcName] == "" {
			tcpSvc.LoadBalancer.Servers = []config.TCPServer{{
				Address: net.JoinHostPort(targetHost, strconv.Itoa(defaultPort)),
			}}
		}
	}
	// Link TCP routers without explicit service name to the container's single/default TCP service.
	var singleTCPSvc string
	if len(doc.TCP.Services) == 1 {
		for k := range doc.TCP.Services {
			singleTCPSvc = k
		}
	} else {
		singleTCPSvc = defaultSvcName
	}
	for _, tr := range doc.TCP.Routers {
		if tr.Service == "" {
			tr.Service = singleTCPSvc
		}
	}

	return doc
}

func ensureSticky(svc *config.HTTPService) *config.StickyConfig {
	if svc.LoadBalancer.Sticky == nil {
		svc.LoadBalancer.Sticky = &config.StickyConfig{Cookie: &config.StickyCookie{}}
	}
	if svc.LoadBalancer.Sticky.Cookie == nil {
		svc.LoadBalancer.Sticky.Cookie = &config.StickyCookie{}
	}
	return svc.LoadBalancer.Sticky
}

func ensureHC(svc *config.HTTPService) *config.HealthCheckCfg {
	if svc.LoadBalancer.HealthCheck == nil {
		svc.LoadBalancer.HealthCheck = &config.HealthCheckCfg{}
	}
	return svc.LoadBalancer.HealthCheck
}

func applyRouterTLSDomainLabel(r *config.HTTPRouter, rest, val string) {
	// rest looks like tls.domains[0].main or tls.domains[0].sans
	start := strings.IndexByte(rest, '[')
	end := strings.IndexByte(rest, ']')
	if start < 0 || end <= start {
		return
	}
	idx, err := strconv.Atoi(rest[start+1 : end])
	if err != nil || idx < 0 || idx > 32 {
		return
	}
	if r.TLS == nil {
		r.TLS = &config.RouterTLS{}
	}
	for len(r.TLS.Domains) <= idx {
		r.TLS.Domains = append(r.TLS.Domains, config.TLSDomain{})
	}
	field := strings.TrimPrefix(rest[end+1:], ".")
	switch field {
	case "main":
		r.TLS.Domains[idx].Main = val
	case "sans":
		r.TLS.Domains[idx].SANs = splitCSV(val)
	}
}

func applyTCPRouterTLSDomainLabel(r *config.TCPRouter, rest, val string) {
	start := strings.IndexByte(rest, '[')
	end := strings.IndexByte(rest, ']')
	if start < 0 || end <= start {
		return
	}
	idx, err := strconv.Atoi(rest[start+1 : end])
	if err != nil || idx < 0 || idx > 32 {
		return
	}
	if r.TLS == nil {
		r.TLS = &config.TCPRouterTLS{}
	}
	for len(r.TLS.Domains) <= idx {
		r.TLS.Domains = append(r.TLS.Domains, config.TLSDomain{})
	}
	field := strings.TrimPrefix(rest[end+1:], ".")
	switch field {
	case "main":
		r.TLS.Domains[idx].Main = val
	case "sans":
		r.TLS.Domains[idx].SANs = splitCSV(val)
	}
}

func applyMiddlewareLabel(doc *config.DynamicConfig, name string, restParts []string, val, provider string) {
	if len(restParts) < 2 {
		return
	}
	mw := doc.HTTP.Middlewares[name]
	if mw == nil {
		mw = &config.HTTPMiddleware{Provider: provider}
		doc.HTTP.Middlewares[name] = mw
	}
	mwType := strings.ToLower(restParts[0])
	rawField := strings.ToLower(restParts[1])
	field, fieldIdx, hasIdx := parseIndexedField(rawField)
	extra := ""
	if len(restParts) >= 3 {
		extra = strings.Join(restParts[2:], ".")
	}

	switch mwType {
	case "stripprefix":
		if mw.StripPrefix == nil {
			mw.StripPrefix = &config.StripPrefixMW{}
		}
		if field == "prefixes" {
			if hasIdx {
				setIndexedSlice(&mw.StripPrefix.Prefixes, fieldIdx, val)
			} else {
				mw.StripPrefix.Prefixes = splitCSV(val)
			}
		}
	case "stripprefixregex":
		if mw.StripPrefixRegex == nil {
			mw.StripPrefixRegex = &config.StripPrefixRegexMW{}
		}
		if field == "regex" {
			if hasIdx {
				setIndexedSlice(&mw.StripPrefixRegex.Regex, fieldIdx, val)
			} else {
				mw.StripPrefixRegex.Regex = splitRegexList(val)
			}
		}
	case "addprefix":
		if mw.AddPrefix == nil {
			mw.AddPrefix = &config.AddPrefixMW{}
		}
		if field == "prefix" {
			mw.AddPrefix.Prefix = val
		}
	case "replacepath":
		if mw.ReplacePath == nil {
			mw.ReplacePath = &config.ReplacePathMW{}
		}
		if field == "path" {
			mw.ReplacePath.Path = val
		}
	case "replacepathregex":
		if mw.ReplacePathRegex == nil {
			mw.ReplacePathRegex = &config.ReplacePathRegexMW{}
		}
		switch field {
		case "regex":
			mw.ReplacePathRegex.Regex = val
		case "replacement":
			mw.ReplacePathRegex.Replacement = val
		}
	case "redirectscheme":
		if mw.RedirectScheme == nil {
			mw.RedirectScheme = &config.RedirectSchemeMW{}
		}
		switch field {
		case "scheme":
			mw.RedirectScheme.Scheme = val
		case "port":
			mw.RedirectScheme.Port = val
		case "permanent":
			mw.RedirectScheme.Permanent = strings.EqualFold(val, "true")
		}
	case "redirectregex":
		if mw.RedirectRegex == nil {
			mw.RedirectRegex = &config.RedirectRegexMW{}
		}
		switch field {
		case "regex":
			mw.RedirectRegex.Regex = val
		case "replacement":
			mw.RedirectRegex.Replacement = val
		case "permanent":
			mw.RedirectRegex.Permanent = strings.EqualFold(val, "true")
		}
	case "basicauth":
		if mw.BasicAuth == nil {
			mw.BasicAuth = &config.BasicAuthMW{}
		}
		switch field {
		case "users":
			if hasIdx {
				setIndexedSlice(&mw.BasicAuth.Users, fieldIdx, val)
			} else {
				mw.BasicAuth.Users = splitUsersList(val)
			}
		case "usersfile":
			// Untrusted container/swarm labels must never point basicAuth at arbitrary host files.
			if provider != "docker" && provider != "swarm" {
				mw.BasicAuth.UsersFile = val
			}
		case "realm":
			mw.BasicAuth.Realm = val
		case "headerfield":
			mw.BasicAuth.HeaderField = val
		case "removeheader":
			mw.BasicAuth.RemoveHeader = strings.EqualFold(val, "true")
		}
	case "forwardauth":
		if mw.ForwardAuth == nil {
			mw.ForwardAuth = &config.ForwardAuthMW{}
		}
		switch field {
		case "address":
			mw.ForwardAuth.Address = val
		case "trustforwardheader":
			mw.ForwardAuth.TrustForwardHeader = strings.EqualFold(val, "true")
		case "authresponseheaders":
			mw.ForwardAuth.AuthResponseHeaders = splitCSV(val)
		case "authresponseheadersregex":
			mw.ForwardAuth.AuthResponseHeadersRegex = val
		case "authrequestheaders":
			mw.ForwardAuth.AuthRequestHeaders = splitCSV(val)
		case "tls":
			if strings.EqualFold(extra, "insecureskipverify") {
				if mw.ForwardAuth.TLS == nil {
					mw.ForwardAuth.TLS = &config.ForwardAuthTLS{}
				}
				mw.ForwardAuth.TLS.InsecureSkipVerify = strings.EqualFold(val, "true")
			}
		}
	case "headers":
		if mw.Headers == nil {
			mw.Headers = &config.HeadersMW{}
		}
		switch field {
		case "customrequestheaders":
			if extra != "" {
				if mw.Headers.CustomRequestHeaders == nil {
					mw.Headers.CustomRequestHeaders = make(map[string]string)
				}
				mw.Headers.CustomRequestHeaders[extra] = val
			}
		case "customresponseheaders":
			if extra != "" {
				if mw.Headers.CustomResponseHeaders == nil {
					mw.Headers.CustomResponseHeaders = make(map[string]string)
				}
				mw.Headers.CustomResponseHeaders[extra] = val
			}
		case "sslredirect":
			mw.Headers.SSLRedirect = strings.EqualFold(val, "true")
		case "ssltemporaryredirect":
			mw.Headers.SSLTemporaryRedirect = strings.EqualFold(val, "true")
		case "sslhost":
			mw.Headers.SSLHost = val
		case "stsseconds":
			if n, err := strconv.Atoi(val); err == nil {
				mw.Headers.STSSeconds = n
			}
		case "stsincludesubdomains":
			mw.Headers.STSIncludeSubdomains = strings.EqualFold(val, "true")
		case "stspreload":
			mw.Headers.STSPreload = strings.EqualFold(val, "true")
		case "framedeny":
			mw.Headers.FrameDeny = strings.EqualFold(val, "true")
		case "customframeoptionsvalue":
			mw.Headers.CustomFrameOptionsValue = val
		case "contenttypenosniff":
			mw.Headers.ContentTypeNosniff = strings.EqualFold(val, "true")
		case "browserxssfilter":
			mw.Headers.BrowserXSSFilter = strings.EqualFold(val, "true")
		case "referrerpolicy":
			mw.Headers.ReferrerPolicy = val
		case "permissionspolicy":
			mw.Headers.PermissionsPolicy = val
		case "contentsecuritypolicy":
			mw.Headers.ContentSecurityPolicy = val
		case "accesscontrolallowcredentials":
			mw.Headers.AccessControlAllowCredentials = strings.EqualFold(val, "true")
		case "accesscontrolallowheaders":
			mw.Headers.AccessControlAllowHeaders = splitCSV(val)
		case "accesscontrolallowmethods":
			mw.Headers.AccessControlAllowMethods = splitCSV(val)
		case "accesscontrolalloworiginlist":
			if hasIdx {
				setIndexedSlice(&mw.Headers.AccessControlAllowOriginList, fieldIdx, val)
			} else {
				mw.Headers.AccessControlAllowOriginList = splitCSV(val)
			}
		case "accesscontrolalloworiginlistregex":
			if hasIdx {
				setIndexedSlice(&mw.Headers.AccessControlAllowOriginListRegex, fieldIdx, val)
			} else {
				mw.Headers.AccessControlAllowOriginListRegex = splitRegexList(val)
			}
		case "accesscontrolexposeheaders":
			mw.Headers.AccessControlExposeHeaders = splitCSV(val)
		case "accesscontrolmaxage":
			if n, err := strconv.Atoi(val); err == nil {
				mw.Headers.AccessControlMaxAge = n
			}
		case "addvaryheader":
			mw.Headers.AddVaryHeader = strings.EqualFold(val, "true")
		}
	case "ipwhitelist", "ipallowlist":
		if mw.IPAllowList == nil {
			mw.IPAllowList = &config.IPAllowListMW{}
		}
		if field == "sourcerange" {
			mw.IPAllowList.SourceRange = splitCSV(val)
		}
	case "ratelimit":
		if mw.RateLimit == nil {
			mw.RateLimit = &config.RateLimitMW{}
		}
		switch field {
		case "average":
			if n, err := strconv.Atoi(val); err == nil {
				mw.RateLimit.Average = n
			}
		case "period":
			mw.RateLimit.Period = val
		case "burst":
			if n, err := strconv.Atoi(val); err == nil {
				mw.RateLimit.Burst = n
			}
		}
	case "compress":
		if mw.Compress == nil {
			mw.Compress = &config.CompressMW{}
		}
		switch field {
		case "excludedcontenttypes":
			mw.Compress.ExcludedContentTypes = splitCSV(val)
		case "minresponsebodybytes":
			if n, err := strconv.Atoi(val); err == nil && n > 0 {
				mw.Compress.MinResponseBodyBytes = n
			}
		}
	case "buffering":
		if mw.Buffering == nil {
			mw.Buffering = &config.BufferingMW{}
		}
		if field == "maxrequestbodybytes" {
			if n, err := strconv.ParseInt(val, 10, 64); err == nil {
				mw.Buffering.MaxRequestBodyBytes = n
			}
		}
	case "inflightreq":
		if mw.InFlightReq == nil {
			mw.InFlightReq = &config.InFlightReqMW{}
		}
		if field == "amount" {
			if n, err := strconv.Atoi(val); err == nil {
				mw.InFlightReq.Amount = n
			}
		}
	case "retry":
		if mw.Retry == nil {
			mw.Retry = &config.RetryMW{}
		}
		if field == "attempts" {
			if n, err := strconv.Atoi(val); err == nil {
				mw.Retry.Attempts = n
			}
		}
	case "chain":
		if mw.Chain == nil {
			mw.Chain = &config.ChainMW{}
		}
		if field == "middlewares" {
			mw.Chain.Middlewares = splitCSV(val)
		}
	case "errors":
		if mw.Errors == nil {
			mw.Errors = &config.ErrorsMW{}
		}
		switch field {
		case "status":
			mw.Errors.Status = splitCSV(val)
		case "service":
			mw.Errors.Service = val
		case "query":
			mw.Errors.Query = val
		case "statusrewrites":
			if extra != "" {
				if code, err := strconv.Atoi(val); err == nil && code > 0 {
					if mw.Errors.StatusRewrites == nil {
						mw.Errors.StatusRewrites = make(map[string]int)
					}
					mw.Errors.StatusRewrites[extra] = code
				}
			}
		}
	}
}

func splitCSV(s string) []string {
	raw := strings.Split(s, ",")
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		trimmed := strings.TrimSpace(item)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// splitUsersList splits htpasswd user entries separated by commas or newlines.
func splitUsersList(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	var out []string
	for _, line := range strings.Split(s, "\n") {
		for _, item := range strings.Split(line, ",") {
			if trimmed := strings.TrimSpace(item); trimmed != "" {
				out = append(out, trimmed)
			}
		}
	}
	return out
}

// splitRegexList splits comma-separated regexes while preserving commas inside
// quantifiers `{m,n}`, character classes `[...]`, and parenthesized groups `(...)`.
func splitRegexList(s string) []string {
	var out []string
	var cur strings.Builder
	braceDepth := 0
	parenDepth := 0
	inBracket := false
	escaped := false
	flush := func() {
		if trimmed := strings.TrimSpace(cur.String()); trimmed != "" {
			out = append(out, trimmed)
		}
		cur.Reset()
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' {
			cur.WriteByte(c)
			escaped = true
			continue
		}
		if inBracket {
			cur.WriteByte(c)
			if c == ']' {
				inBracket = false
			}
			continue
		}
		switch c {
		case '[':
			inBracket = true
			cur.WriteByte(c)
		case '{':
			braceDepth++
			cur.WriteByte(c)
		case '}':
			if braceDepth > 0 {
				braceDepth--
			}
			cur.WriteByte(c)
		case '(':
			parenDepth++
			cur.WriteByte(c)
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
			cur.WriteByte(c)
		case ',':
			if braceDepth == 0 && parenDepth == 0 {
				flush()
			} else {
				cur.WriteByte(c)
			}
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return out
}

func parseIndexedField(raw string) (base string, idx int, ok bool) {
	open := strings.IndexByte(raw, '[')
	if open <= 0 || !strings.HasSuffix(raw, "]") {
		return raw, 0, false
	}
	n, err := strconv.Atoi(raw[open+1 : len(raw)-1])
	if err != nil || n < 0 || n > 64 {
		return raw, 0, false
	}
	return raw[:open], n, true
}

func setIndexedSlice(dst *[]string, idx int, val string) {
	if idx < 0 || idx > 64 {
		return
	}
	for len(*dst) <= idx {
		*dst = append(*dst, "")
	}
	(*dst)[idx] = val
}

func sanitizeLabelServiceName(raw string) string {
	var sb strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('-')
		}
	}
	return strings.Trim(sb.String(), "-")
}
