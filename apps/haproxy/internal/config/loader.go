package config

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	maxConfigFileBytes = 4 * 1024 * 1024
	maxYAMLNodes       = 50000
	maxYAMLDepth       = 32
	maxYAMLAliases     = 64
)

// unmarshalYAMLBounded decodes YAML with strict structural limits on node count,
// nesting depth, and alias count to prevent billion-laughs YAML DoS attacks.
func unmarshalYAMLBounded(raw []byte, dst any) error {
	var root yaml.Node
	if err := yaml.Unmarshal(raw, &root); err != nil {
		return err
	}
	if root.Kind == 0 {
		return nil
	}
	nodes := 0
	aliases := 0
	visiting := make(map[*yaml.Node]bool)
	var walk func(n *yaml.Node, depth int) error
	walk = func(n *yaml.Node, depth int) error {
		if n == nil {
			return nil
		}
		if depth > maxYAMLDepth {
			return fmt.Errorf("YAML nesting depth exceeds limit (%d)", maxYAMLDepth)
		}
		nodes++
		if nodes > maxYAMLNodes {
			return fmt.Errorf("YAML node count exceeds limit (%d)", maxYAMLNodes)
		}
		if n.Kind == yaml.AliasNode {
			aliases++
			if aliases > maxYAMLAliases {
				return fmt.Errorf("YAML alias count exceeds limit (%d)", maxYAMLAliases)
			}
			if n.Alias == nil {
				return nil
			}
			if visiting[n.Alias] {
				return fmt.Errorf("cyclic YAML alias detected")
			}
			visiting[n.Alias] = true
			err := walk(n.Alias, depth+1)
			delete(visiting, n.Alias)
			return err
		}
		for _, child := range n.Content {
			if err := walk(child, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(&root, 0); err != nil {
		return err
	}
	return root.Decode(dst)
}

type cachedDynamicFile struct {
	identity string
	empty    bool
	doc      DynamicConfig
}

var (
	dynamicCacheMu sync.Mutex
	dynamicCache   = make(map[string]cachedDynamicFile)
)

func readRegularFileBounded(path string, maxBytes int64) ([]byte, os.FileInfo, error) {
	lfi, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("symlinks are not allowed: %s", path)
	}
	if !lfi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("non-regular file is not allowed: %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() || !os.SameFile(lfi, fi) {
		return nil, nil, fmt.Errorf("file changed during open or non-regular file: %s", path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, nil, fmt.Errorf("file %s exceeds maximum size of %d bytes", path, maxBytes)
	}
	return raw, fi, nil
}

type LoadResult struct {
	Dynamic *DynamicConfig
	Errors  []string
	Files   []string
}

func NewDynamicConfig() *DynamicConfig {
	return &DynamicConfig{
		HTTP: &HTTPConfig{
			Routers:     make(map[string]*HTTPRouter),
			Services:    make(map[string]*HTTPService),
			Middlewares: make(map[string]*HTTPMiddleware),
		},
		TCP: &TCPConfig{
			Routers:  make(map[string]*TCPRouter),
			Services: make(map[string]*TCPService),
		},
		TLS: &TLSConfig{
			Stores: make(map[string]*TLSStore),
		},
	}
}

func LoadStaticConfig(path string) (*StaticConfig, error) {
	return LoadStaticConfigGuarded(path, false)
}

func LoadStaticConfigGuarded(path string, hadPrevious bool) (*StaticConfig, error) {
	cfg := &StaticConfig{
		EntryPoints: map[string]*EntryPoint{
			"web":       {Address: ":80"},
			"websecure": {Address: ":443", HTTP3: &EntryPointHTTP3{AdvertisedPort: 443}},
		},
	}

	raw, _, err := readRegularFileBounded(path, maxConfigFileBytes)
	if err != nil {
		if os.IsNotExist(err) && hadPrevious {
			for attempt := 0; attempt < 2; attempt++ {
				time.Sleep(50 * time.Millisecond)
				if retryRaw, _, retryErr := readRegularFileBounded(path, maxConfigFileBytes); retryErr == nil {
					raw = retryRaw
					err = nil
					break
				}
			}
		}
		if err != nil {
			if os.IsNotExist(err) {
				if hadPrevious {
					return nil, fmt.Errorf("static config %s temporarily missing (retaining previous configuration)", path)
				}
				return cfg, nil
			}
			return nil, fmt.Errorf("read static config %s: %w", path, err)
		}
	}

	if len(strings.TrimSpace(string(raw))) == 0 {
		if hadPrevious {
			for attempt := 0; attempt < 3; attempt++ {
				time.Sleep(50 * time.Millisecond)
				if retryRaw, _, retryErr := readRegularFileBounded(path, maxConfigFileBytes); retryErr == nil && len(strings.TrimSpace(string(retryRaw))) > 0 {
					raw = retryRaw
					break
				}
			}
		}
		if len(strings.TrimSpace(string(raw))) == 0 {
			if hadPrevious {
				return nil, fmt.Errorf("static config %s is unexpectedly empty (retaining previous configuration)", path)
			}
			return cfg, nil
		}
	}

	parsed := &StaticConfig{}
	if err := unmarshalYAMLBounded(raw, parsed); err != nil {
		return nil, fmt.Errorf("parse static config %s: %w", path, err)
	}

	if parsed.HAProxy != nil {
		if err := parsed.HAProxy.ValidateLimits(); err != nil {
			return nil, fmt.Errorf("invalid haproxy tuning in %s: %w", path, err)
		}
	}
	if len(parsed.EntryPoints) == 0 {
		parsed.EntryPoints = cfg.EntryPoints
	}
	return parsed, nil
}

func LoadTuningConfig(path string) (*TuningConfig, error) {
	return LoadTuningConfigGuarded(path, false)
}

func LoadTuningConfigGuarded(path string, hadPrevious bool) (*TuningConfig, error) {
	raw, _, err := readRegularFileBounded(path, maxConfigFileBytes)
	if err != nil {
		if os.IsNotExist(err) && hadPrevious {
			for attempt := 0; attempt < 2; attempt++ {
				time.Sleep(50 * time.Millisecond)
				if retryRaw, _, retryErr := readRegularFileBounded(path, maxConfigFileBytes); retryErr == nil {
					raw = retryRaw
					err = nil
					break
				}
			}
		}
		if err != nil {
			if os.IsNotExist(err) {
				return nil, nil
			}
			return nil, fmt.Errorf("read tuning config %s: %w", path, err)
		}
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		if hadPrevious {
			for attempt := 0; attempt < 3; attempt++ {
				time.Sleep(50 * time.Millisecond)
				if retryRaw, _, retryErr := readRegularFileBounded(path, maxConfigFileBytes); retryErr == nil && len(strings.TrimSpace(string(retryRaw))) > 0 {
					raw = retryRaw
					break
				}
			}
		}
		if len(strings.TrimSpace(string(raw))) == 0 {
			if hadPrevious {
				return nil, fmt.Errorf("tuning config %s is unexpectedly empty (retaining previous tuning)", path)
			}
			return nil, nil
		}
	}
	var tuning TuningConfig
	if err := unmarshalYAMLBounded(raw, &tuning); err != nil {
		return nil, fmt.Errorf("parse tuning config %s: %w", path, err)
	}
	if err := tuning.ValidateLimits(); err != nil {
		return nil, fmt.Errorf("invalid tuning config %s: %w", path, err)
	}
	return &tuning, nil
}

func LoadDynamicDir(dir string) *LoadResult {
	res := &LoadResult{Dynamic: NewDynamicConfig()}
	if dir == "" {
		return res
	}

	var files []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("walk %s: %v", p, walkErr))
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if p != dir && strings.HasPrefix(name, ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasPrefix(name, ".") || name == "haproxy-tuning.yml" || name == "haproxy-tuning.yaml" {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(name))
		if ext != ".yml" && ext != ".yaml" {
			return nil
		}
		files = append(files, p)
		return nil
	})
	if err != nil {
		res.Errors = append(res.Errors, fmt.Sprintf("walk dir %s: %v", dir, err))
		return res
	}

	sort.Strings(files)
	seenPaths := make(map[string]struct{}, len(files))
	for _, f := range files {
		cleanPath := filepath.Clean(f)
		seenPaths[cleanPath] = struct{}{}

		lfi, statErr := os.Lstat(cleanPath)
		if statErr != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("stat %s: %v", f, statErr))
			continue
		}
		if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
			res.Errors = append(res.Errors, fmt.Sprintf("skip non-regular/symlink %s", f))
			continue
		}

		curIdent := FileIdentity(lfi)
		dynamicCacheMu.Lock()
		cached, hit := dynamicCache[cleanPath]
		dynamicCacheMu.Unlock()
		if hit && cached.identity == curIdent {
			if !cached.empty {
				res.Files = append(res.Files, f)
				docCopy := cached.doc
				MergeDynamic(res.Dynamic, &docCopy, "file")
			}
			continue
		}

		raw, fi, readErr := readRegularFileBounded(cleanPath, maxConfigFileBytes)
		if readErr != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("read %s: %v", f, readErr))
			if hit && !cached.empty {
				res.Files = append(res.Files, f)
				docCopy := cached.doc
				MergeDynamic(res.Dynamic, &docCopy, "file")
			}
			continue
		}
		if len(strings.TrimSpace(string(raw))) == 0 {
			// Guard against non-atomic truncate-then-write (e.g. SFTP/editor write): retry up to 3x50ms
			// if this file previously held valid routes, and retain the last-known-good routes if it stays blank.
			if hit && !cached.empty {
				for attempt := 0; attempt < 3; attempt++ {
					time.Sleep(50 * time.Millisecond)
					if retryRaw, retryFi, retryErr := readRegularFileBounded(cleanPath, maxConfigFileBytes); retryErr == nil && len(strings.TrimSpace(string(retryRaw))) > 0 {
						raw, fi = retryRaw, retryFi
						break
					}
				}
			}
		}
		if len(strings.TrimSpace(string(raw))) == 0 {
			if hit && !cached.empty {
				res.Errors = append(res.Errors, fmt.Sprintf("empty %s: unexpectedly blank (retaining previous routes)", f))
				res.Files = append(res.Files, f)
				docCopy := cached.doc
				MergeDynamic(res.Dynamic, &docCopy, "file")
				continue
			}
			dynamicCacheMu.Lock()
			dynamicCache[cleanPath] = cachedDynamicFile{
				identity: FileIdentity(fi),
				empty:    true,
			}
			dynamicCacheMu.Unlock()
			continue
		}
		var doc DynamicConfig
		if parseErr := unmarshalYAMLBounded(raw, &doc); parseErr != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("parse %s: %v", f, parseErr))
			// Retain last-known-good routes for this file so a malformed/partial write never drops live traffic to 404.
			if hit && !cached.empty {
				res.Files = append(res.Files, f)
				docCopy := cached.doc
				MergeDynamic(res.Dynamic, &docCopy, "file")
			}
			continue
		}
		dynamicCacheMu.Lock()
		if len(dynamicCache) < 4096 || hit {
			dynamicCache[cleanPath] = cachedDynamicFile{
				identity: FileIdentity(fi),
				doc:      doc,
			}
		}
		dynamicCacheMu.Unlock()
		res.Files = append(res.Files, f)
		MergeDynamic(res.Dynamic, &doc, "file")
	}

	dynamicCacheMu.Lock()
	for k := range dynamicCache {
		if _, ok := seenPaths[k]; !ok {
			delete(dynamicCache, k)
		}
	}
	dynamicCacheMu.Unlock()

	return res
}

func MergeDynamic(dst, src *DynamicConfig, provider string) {
	if dst == nil || src == nil {
		return
	}
	if src.HTTP != nil {
		if dst.HTTP == nil {
			dst.HTTP = &HTTPConfig{
				Routers:     make(map[string]*HTTPRouter),
				Services:    make(map[string]*HTTPService),
				Middlewares: make(map[string]*HTTPMiddleware),
			}
		}
		for name, r := range src.HTTP.Routers {
			if r == nil {
				continue
			}
			cp := *r
			if cp.Provider == "" {
				cp.Provider = provider
			}
			key, ok := safeQualifyName(name, cp.Provider)
			if !ok {
				continue
			}
			if isUntrustedProvider(cp.Provider) && dst.HTTP.Routers[key] != nil && dst.HTTP.Routers[key].Provider == "file" {
				continue
			}
			dst.HTTP.Routers[key] = &cp
		}
		for name, s := range src.HTTP.Services {
			if s == nil {
				continue
			}
			cp := *s
			if cp.LoadBalancer != nil {
				lbCopy := *cp.LoadBalancer
				lbCopy.Servers = append([]HTTPServer(nil), cp.LoadBalancer.Servers...)
				cp.LoadBalancer = &lbCopy
			}
			if cp.Provider == "" {
				cp.Provider = provider
			}
			key, ok := safeQualifyName(name, cp.Provider)
			if !ok {
				continue
			}
			if isUntrustedProvider(cp.Provider) && dst.HTTP.Services[key] != nil && dst.HTTP.Services[key].Provider == "file" {
				continue
			}
			// Scaled Docker replicas share the same service name; merge their backend IPs deterministically.
			if cp.Provider == "docker" && dst.HTTP.Services[key] != nil && dst.HTTP.Services[key].LoadBalancer != nil && cp.LoadBalancer != nil {
				existing := dst.HTTP.Services[key]
				existing.LoadBalancer.Servers = mergeHTTPServers(existing.LoadBalancer.Servers, cp.LoadBalancer.Servers)
				continue
			}
			dst.HTTP.Services[key] = &cp
		}
		for name, m := range src.HTTP.Middlewares {
			if m == nil {
				continue
			}
			cp := *m
			if cp.Provider == "" {
				cp.Provider = provider
			}
			key, ok := safeQualifyName(name, cp.Provider)
			if !ok {
				continue
			}
			if isUntrustedProvider(cp.Provider) && dst.HTTP.Middlewares[key] != nil && dst.HTTP.Middlewares[key].Provider == "file" {
				continue
			}
			dst.HTTP.Middlewares[key] = &cp
		}
	}

	if src.TCP != nil {
		if dst.TCP == nil {
			dst.TCP = &TCPConfig{
				Routers:  make(map[string]*TCPRouter),
				Services: make(map[string]*TCPService),
			}
		}
		for name, r := range src.TCP.Routers {
			if r == nil {
				continue
			}
			cp := *r
			if cp.Provider == "" {
				cp.Provider = provider
			}
			key, ok := safeQualifyName(name, cp.Provider)
			if !ok {
				continue
			}
			if isUntrustedProvider(cp.Provider) && dst.TCP.Routers[key] != nil && dst.TCP.Routers[key].Provider == "file" {
				continue
			}
			dst.TCP.Routers[key] = &cp
		}
		for name, s := range src.TCP.Services {
			if s == nil {
				continue
			}
			cp := *s
			if cp.LoadBalancer != nil {
				lbCopy := *cp.LoadBalancer
				lbCopy.Servers = append([]TCPServer(nil), cp.LoadBalancer.Servers...)
				cp.LoadBalancer = &lbCopy
			}
			if cp.Provider == "" {
				cp.Provider = provider
			}
			key, ok := safeQualifyName(name, cp.Provider)
			if !ok {
				continue
			}
			if isUntrustedProvider(cp.Provider) && dst.TCP.Services[key] != nil && dst.TCP.Services[key].Provider == "file" {
				continue
			}
			if cp.Provider == "docker" && dst.TCP.Services[key] != nil && dst.TCP.Services[key].LoadBalancer != nil && cp.LoadBalancer != nil {
				existing := dst.TCP.Services[key]
				existing.LoadBalancer.Servers = mergeTCPServers(existing.LoadBalancer.Servers, cp.LoadBalancer.Servers)
				continue
			}
			dst.TCP.Services[key] = &cp
		}
	}

	if src.TLS != nil && !isUntrustedProvider(provider) {
		if dst.TLS == nil {
			dst.TLS = &TLSConfig{Stores: make(map[string]*TLSStore)}
		}
		dst.TLS.Certificates = append(dst.TLS.Certificates, src.TLS.Certificates...)
		for k, v := range src.TLS.Stores {
			if v != nil {
				dst.TLS.Stores[k] = v
			}
		}
	}
}

func isUntrustedProvider(provider string) bool {
	return provider == "docker" || provider == "swarm"
}

func safeQualifyName(name, provider string) (string, bool) {
	// Untrusted container/swarm labels must never forge cross-provider names like foo@file.
	// Allow either bare names or names already strictly qualified with their own untrusted provider
	// (e.g. when merging Discover() output that was already qualified once).
	if isUntrustedProvider(provider) && strings.Contains(name, "@") {
		suffix := "@" + provider
		if strings.HasSuffix(name, suffix) && strings.Count(name, "@") == 1 && len(name) > len(suffix) {
			return name, true
		}
		return "", false
	}
	return qualifyName(name, provider), true
}

func qualifyName(name, provider string) string {
	if strings.Contains(name, "@") || provider == "" {
		return name
	}
	return name + "@" + provider
}

func mergeHTTPServers(existing, incoming []HTTPServer) []HTTPServer {
	seen := make(map[string]bool, len(existing)+len(incoming))
	out := make([]HTTPServer, 0, len(existing)+len(incoming))
	for _, srv := range existing {
		if srv.URL != "" && !seen[srv.URL] {
			seen[srv.URL] = true
			out = append(out, srv)
		}
	}
	for _, srv := range incoming {
		if srv.URL != "" && !seen[srv.URL] {
			seen[srv.URL] = true
			out = append(out, srv)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].URL < out[j].URL })
	return out
}

func mergeTCPServers(existing, incoming []TCPServer) []TCPServer {
	seen := make(map[string]bool, len(existing)+len(incoming))
	out := make([]TCPServer, 0, len(existing)+len(incoming))
	for _, srv := range existing {
		if srv.Address != "" && !seen[srv.Address] {
			seen[srv.Address] = true
			out = append(out, srv)
		}
	}
	for _, srv := range incoming {
		if srv.Address != "" && !seen[srv.Address] {
			seen[srv.Address] = true
			out = append(out, srv)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Address < out[j].Address })
	return out
}

// ResolveRef resolves a possibly unqualified service/middleware reference within a router's provider scope.
// Trusted @file callers NEVER fall back to untrusted @docker or @swarm items.
func ResolveRef[T any](items map[string]T, ref, defaultProvider string) (string, T, bool) {
	var zero T
	if ref == "" {
		return "", zero, false
	}
	if strings.Contains(ref, "@") {
		if v, ok := items[ref]; ok {
			return ref, v, true
		}
		return "", zero, false
	}
	if defaultProvider != "" {
		q := ref + "@" + defaultProvider
		if v, ok := items[q]; ok {
			return q, v, true
		}
	}
	if v, ok := items[ref+"@file"]; ok {
		return ref + "@file", v, true
	}
	if v, ok := items[ref]; ok {
		return ref, v, true
	}
	// Trusted @file callers must never silently resolve unqualified names into untrusted @docker/@swarm providers.
	if !isUntrustedProvider(defaultProvider) {
		return "", zero, false
	}
	// Deterministic fallback across non-file providers only when caller is already untrusted
	keys := make([]string, 0, len(items))
	prefix := ref + "@"
	for k := range items {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	if len(keys) > 0 {
		return keys[0], items[keys[0]], true
	}
	return "", zero, false
}

// ResolveMiddlewareRef resolves a middleware reference while enforcing strict trust-boundary isolation:
// - Trusted @file routers/chains only resolve @file (or explicitly qualified) middlewares, never implicit @docker/@swarm.
// - Untrusted docker/swarm routers/chains may resolve middlewares in their own provider or shared @file middlewares,
//   never cross-untrusted providers (e.g. docker cannot steal swarm middleware or vice versa).
func ResolveMiddlewareRef[T any](items map[string]T, ref, defaultProvider string) (string, T, bool) {
	var zero T
	if ref == "" {
		return "", zero, false
	}
	if isUntrustedProvider(defaultProvider) {
		if strings.Contains(ref, "@") {
			parts := strings.SplitN(ref, "@", 2)
			if parts[1] != defaultProvider && parts[1] != "file" {
				return "", zero, false
			}
			if v, ok := items[ref]; ok {
				return ref, v, true
			}
			return "", zero, false
		}
		if v, ok := items[ref+"@"+defaultProvider]; ok {
			return ref + "@" + defaultProvider, v, true
		}
		if v, ok := items[ref+"@file"]; ok {
			return ref + "@file", v, true
		}
		if v, ok := items[ref]; ok {
			return ref, v, true
		}
		return "", zero, false
	}
	if strings.Contains(ref, "@") {
		if v, ok := items[ref]; ok {
			return ref, v, true
		}
		return "", zero, false
	}
	if v, ok := items[ref+"@file"]; ok {
		return ref + "@file", v, true
	}
	if v, ok := items[ref]; ok {
		return ref, v, true
	}
	return "", zero, false
}

// ResolveServiceRef resolves a service reference while preventing untrusted docker/swarm routers
// from targeting @file services (such as dokploy-entry-service@file or dokploy-service-app@file).
func ResolveServiceRef[T any](items map[string]T, ref, defaultProvider string) (string, T, bool) {
	var zero T
	if ref == "" {
		return "", zero, false
	}
	untrusted := defaultProvider == "docker" || defaultProvider == "swarm"
	if untrusted {
		if strings.Contains(ref, "@") {
			parts := strings.SplitN(ref, "@", 2)
			if parts[1] != defaultProvider {
				return "", zero, false
			}
			if v, ok := items[ref]; ok {
				return ref, v, true
			}
			return "", zero, false
		}
		q := ref + "@" + defaultProvider
		if v, ok := items[q]; ok {
			return q, v, true
		}
		return "", zero, false
	}
	return ResolveRef(items, ref, defaultProvider)
}
