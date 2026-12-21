package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/dokploy/dokploy-haproxy/internal/api"
	"github.com/dokploy/dokploy-haproxy/internal/compiler"
	"github.com/dokploy/dokploy-haproxy/internal/config"
	"github.com/dokploy/dokploy-haproxy/internal/rule"
	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/dns/bunny"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"
	"github.com/go-acme/lego/v4/providers/dns/digitalocean"
	"github.com/go-acme/lego/v4/providers/dns/duckdns"
	"github.com/go-acme/lego/v4/providers/dns/exec"
	"github.com/go-acme/lego/v4/providers/dns/godaddy"
	"github.com/go-acme/lego/v4/providers/dns/hetzner"
	"github.com/go-acme/lego/v4/providers/dns/httpreq"
	"github.com/go-acme/lego/v4/providers/dns/namecheap"
	"github.com/go-acme/lego/v4/providers/dns/ovh"
	"github.com/go-acme/lego/v4/providers/dns/pdns"
	"github.com/go-acme/lego/v4/providers/dns/porkbun"
	"github.com/go-acme/lego/v4/providers/dns/rfc2136"
	"github.com/go-acme/lego/v4/registration"
)

// Traefik-compatible acme.json schema so Dokploy's certificate conflict detector & migrations work 100%.
type traefikAcmeStore map[string]*traefikResolverStore

type traefikResolverStore struct {
	Account      *traefikAccount      `json:"Account,omitempty"`
	Certificates []*traefikStoredCert `json:"Certificates"`
}

type traefikAccount struct {
	Email        string                 `json:"Email"`
	Registration *registration.Resource `json:"Registration"`
	PrivateKey   string                 `json:"PrivateKey"`
	KeyType      string                 `json:"KeyType"`
}

type traefikStoredCert struct {
	Domain      traefikDomain `json:"domain"`
	Certificate string        `json:"certificate"` // base64(PEM)
	Key         string        `json:"key"`         // base64(PEM)
	Store       string        `json:"Store"`
}

type traefikDomain struct {
	Main string   `json:"main"`
	SANs []string `json:"sans,omitempty"`
}

type CertPusher interface {
	PushCertZeroReload(certPath, crtListPath string, pemBytes []byte, sniDomains []string) error
	ForceReload() error
}

type Manager struct {
	mu             sync.Mutex
	storeMu        sync.Mutex
	certsDir       string
	crtListPath    string
	defaultCert    string
	httpProvider          challenge.Provider
	pusher                CertPusher
	onReloadNeeded        func()
	extraAllowedCertRoots []string
	lastCrtHash           string
	crtListGen            uint64
	writtenHashes         map[string]string           // certPath -> sha256(combined PEM) to avoid redundant disk writes
	lastGoodStores        map[string]traefikAcmeStore // storePath -> last valid parsed acme.json snapshot
	summary               api.CertSummary
	lastSyncError         string
	desired               map[string]desiredCert // key: resolver + "|" + main
	resolvers             map[string]*config.ACMEConfig
	backoff               map[string]backoffState // key: resolver + "|" + main
	notifyCh              chan struct{}
}

type desiredCert struct {
	resolver string
	main     string
	sans     []string
}

type backoffState struct {
	attempts  int
	nextRetry time.Time
}

type Options struct {
	CertsDir              string
	CrtListPath           string
	HTTPProvider          challenge.Provider
	Pusher                CertPusher
	OnReloadNeeded        func()
	ExtraAllowedCertRoots []string
}

func NewManager(opts Options) *Manager {
	if opts.CertsDir == "" {
		opts.CertsDir = "/var/lib/dokploy-haproxy/certs"
	}
	if opts.CrtListPath == "" {
		opts.CrtListPath = "/var/lib/dokploy-haproxy/crt-list.txt"
	}
	return &Manager{
		certsDir:              opts.CertsDir,
		crtListPath:           opts.CrtListPath,
		defaultCert:           filepath.Join(opts.CertsDir, "default.pem"),
		httpProvider:          opts.HTTPProvider,
		pusher:                opts.Pusher,
		onReloadNeeded:        opts.OnReloadNeeded,
		extraAllowedCertRoots: append([]string(nil), opts.ExtraAllowedCertRoots...),
		writtenHashes:         make(map[string]string),
		lastGoodStores:        make(map[string]traefikAcmeStore),
		desired:               make(map[string]desiredCert),
		resolvers:             make(map[string]*config.ACMEConfig),
		backoff:               make(map[string]backoffState),
		notifyCh:              make(chan struct{}, 1),
	}
}

func (m *Manager) CrtListPath() string {
	return m.crtListPath
}

func (m *Manager) Summary() api.CertSummary {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := m.summary
	cp.Domains = append([]string(nil), m.summary.Domains...)
	return cp
}

// SyncStaticAndCustom materializes the fallback cert, all uploaded custom tls.certificates,
// and all existing certificates from acme.json into HAProxy's certsDir and crt-list.txt.
// Returns true if crt-list.txt changed (indicating HAProxy should reload or already had certs updated).
func (m *Manager) SyncStaticAndCustom(static *config.StaticConfig, dynamic *config.DynamicConfig) (bool, error) {
	// Capture active ACME resolvers and pre-load acme.json stores BEFORE taking m.mu so
	// status queries (/api/haproxy/status) are never stalled by storeMu retries or disk I/O.
	resolvers := make(map[string]*config.ACMEConfig)
	if static != nil {
		for name, cr := range static.CertificatesResolvers {
			if cr != nil && cr.ACME != nil {
				cp := *cr.ACME
				if cp.Storage == "" {
					cp.Storage = defaultAcmeStoragePath()
				}
				resolvers[name] = &cp
			}
		}
	}

	storageFiles := make(map[string]bool)
	for _, acmeCfg := range resolvers {
		storageFiles[acmeCfg.Storage] = true
	}
	if len(storageFiles) == 0 {
		storageFiles[defaultAcmeStoragePath()] = true
	}
	sortedStorages := make([]string, 0, len(storageFiles))
	for p := range storageFiles {
		sortedStorages = append(sortedStorages, p)
	}
	sort.Strings(sortedStorages)

	loadedStores := make(map[string]traefikAcmeStore, len(sortedStorages))
	storeDegraded := false
	var syncErrMsgs []string
	for _, storePath := range sortedStorages {
		m.storeMu.Lock()
		store, err := m.loadAcmeStoreGuardedLocked(storePath, true)
		if err != nil {
			// Retain previous valid store snapshot on transient read/JSON parse/truncation error so live customer TLS certs are NEVER evicted.
			storeDegraded = true
			msg := fmt.Sprintf("unreadable acme store %s (retaining previous certificates): %v", storePath, err)
			log.Printf("[acme] %s", msg)
			syncErrMsgs = append(syncErrMsgs, msg)
			prev, hasPrev := m.lastGoodStores[storePath]
			m.storeMu.Unlock()
			if !hasPrev {
				continue
			}
			store = prev
		} else {
			m.lastGoodStores[storePath] = store
			m.storeMu.Unlock()
		}
		loadedStores[storePath] = store
	}

	m.mu.Lock()
	muLocked := true
	defer func() {
		if muLocked {
			m.mu.Unlock()
		}
	}()

	if err := os.MkdirAll(m.certsDir, 0o700); err != nil {
		return false, err
	}
	_ = os.Chmod(m.certsDir, 0o700)
	if err := m.ensureDefaultCertLocked(); err != nil {
		return false, fmt.Errorf("ensure default cert: %w", err)
	}

	m.resolvers = resolvers

	// Collect crt-list entries: default cert first, then deterministically sorted custom + ACME entries.
	defaultEntry := m.defaultCert
	dynamicByPath := make(map[string]string)
	var activeDomains []string
	seenDomains := make(map[string]bool)
	customCoveredDomains := make(map[string]bool)
	activeCertFiles := map[string]bool{filepath.Base(m.defaultCert): true}
	customCount := 0
	acmeCount := 0
	anyPemChanged := false
	type updatedCert struct {
		path     string
		pemBytes []byte
		sniNames []string
	}
	var updatedCerts []updatedCert

	// 0. Optional tls.stores.default.defaultCertificate override
	if dynamic != nil && dynamic.TLS != nil && dynamic.TLS.Stores != nil {
		if defStore := dynamic.TLS.Stores["default"]; defStore != nil && defStore.DefaultCertificate != nil {
			ref := defStore.DefaultCertificate
			if ref.CertFile != "" && ref.KeyFile != "" {
				certPEM, err1 := m.readJailedCertFile(ref.CertFile)
				keyPEM, err2 := m.readJailedCertFile(ref.KeyFile)
				if err1 != nil || err2 != nil {
					log.Printf("[acme] skipping rejected defaultCertificate (%s, %s): certErr=%v keyErr=%v", ref.CertFile, ref.KeyFile, err1, err2)
				} else {
					if _, kpErr := tls.X509KeyPair(certPEM, keyPEM); kpErr == nil {
						combined := combinePEM(certPEM, keyPEM)
						sum := sha256.Sum256(combined)
						outPath := filepath.Join(m.certsDir, "default-store-"+hex.EncodeToString(sum[:8])+".pem")
						if wrote, wErr := m.writeCertIfChangedLocked(outPath, combined); wErr == nil {
							if wrote {
								anyPemChanged = true
							}
							activeCertFiles[filepath.Base(outPath)] = true
							defaultEntry = outPath
						}
					} else {
						log.Printf("[acme] skipping invalid defaultCertificate %s: %v", ref.CertFile, kpErr)
					}
				}
			}
		}
	}

	// 1. Custom certificates declared via tls.certificates in dynamic YAML (e.g. Dokploy's Certificates page)
	if dynamic != nil && dynamic.TLS != nil {
		for _, ref := range dynamic.TLS.Certificates {
			if ref.CertFile == "" || ref.KeyFile == "" {
				continue
			}
			certPEM, err1 := m.readJailedCertFile(ref.CertFile)
			keyPEM, err2 := m.readJailedCertFile(ref.KeyFile)
			if err1 != nil || err2 != nil {
				log.Printf("[acme] skipping rejected custom certificate (%s, %s): certErr=%v keyErr=%v", ref.CertFile, ref.KeyFile, err1, err2)
				continue
			}
			if _, kpErr := tls.X509KeyPair(certPEM, keyPEM); kpErr != nil {
				log.Printf("[acme] skipping invalid custom certificate %s: %v", ref.CertFile, kpErr)
				continue
			}
			combined := combinePEM(certPEM, keyPEM)
			names := filterValidSNINames(extractCertDNSNames(certPEM))
			if len(names) == 0 {
				log.Printf("[acme] skipping custom certificate %s with no valid DNS SAN/CN (use defaultCertificate for fallback certs)", ref.CertFile)
				continue
			}
			sum := sha256.Sum256(combined)
			outPath := filepath.Join(m.certsDir, "custom-"+hex.EncodeToString(sum[:8])+".pem")
			if _, dup := dynamicByPath[outPath]; dup {
				continue
			}
			wrote, err := m.writeCertIfChangedLocked(outPath, combined)
			if err != nil {
				continue
			}
			if wrote {
				anyPemChanged = true
				updatedCerts = append(updatedCerts, updatedCert{path: outPath, pemBytes: combined, sniNames: names})
			}
			activeCertFiles[filepath.Base(outPath)] = true
			for _, n := range names {
				customCoveredDomains[n] = true
				if !seenDomains[n] {
					seenDomains[n] = true
					activeDomains = append(activeDomains, n)
				}
			}
			dynamicByPath[outPath] = outPath + " " + strings.Join(names, " ")
			customCount++
		}
	}

	// 2. Existing ACME certificates from every resolver's pre-loaded acme.json storage
	for _, storePath := range sortedStorages {
		store, ok := loadedStores[storePath]
		if !ok || store == nil {
			continue
		}
		resNames := make([]string, 0, len(store))
		for rn := range store {
			resNames = append(resNames, rn)
		}
		sort.Strings(resNames)

		for _, rn := range resNames {
			rs := store[rn]
			if rs == nil {
				continue
			}
			for _, sc := range rs.Certificates {
				if sc == nil || sc.Certificate == "" || sc.Key == "" {
					continue
				}
				certPEM, err1 := base64.StdEncoding.DecodeString(sc.Certificate)
				keyPEM, err2 := base64.StdEncoding.DecodeString(sc.Key)
				if err1 != nil || err2 != nil {
					continue
				}
				if _, kpErr := tls.X509KeyPair(certPEM, keyPEM); kpErr != nil {
					log.Printf("[acme] skipping invalid stored cert for %s: %v", sc.Domain.Main, kpErr)
					continue
				}
				combined := combinePEM(certPEM, keyPEM)
				names := filterValidSNINames(collectStoredDomainNames(sc.Domain, certPEM))
				if len(names) == 0 {
					continue
				}
				outPath := m.acmeCertFilePath(rn, sc.Domain.Main)
				if _, dup := dynamicByPath[outPath]; dup {
					continue
				}
				wrote, err := m.writeCertIfChangedLocked(outPath, combined)
				if err != nil {
					continue
				}
				if wrote {
					anyPemChanged = true
					updatedCerts = append(updatedCerts, updatedCert{path: outPath, pemBytes: combined, sniNames: names})
				}
				activeCertFiles[filepath.Base(outPath)] = true
				dynamicByPath[outPath] = outPath + " " + strings.Join(names, " ")
				acmeCount++
				for _, n := range names {
					if !seenDomains[n] {
						seenDomains[n] = true
						activeDomains = append(activeDomains, n)
					}
				}
			}
		}
	}

	// 3. Collect desired ACME domains from HTTP routers, TCP routers, entrypoints, and defaultGeneratedCert
	desired := collectDesiredCerts(static, dynamic, customCoveredDomains)
	m.desired = desired
	// Prune backoff entries for removed/deleted resolver|domain keys to avoid unbounded map growth.
	for key := range m.backoff {
		if _, ok := desired[key]; !ok {
			delete(m.backoff, key)
		}
	}

	dynamicEntries := make([]string, 0, len(dynamicByPath))
	for _, line := range dynamicByPath {
		dynamicEntries = append(dynamicEntries, line)
	}
	sortCrtListEntries(dynamicEntries)
	crtLines := make([]string, 0, 1+len(dynamicEntries))
	// Pin fallback default.pem to an unroutable .invalid SNI so `strict-sni` never serves it on SNI=localhost.
	if defaultEntry == m.defaultCert {
		crtLines = append(crtLines, defaultEntry+" default.invalid")
	} else {
		crtLines = append(crtLines, defaultEntry)
	}
	crtLines = append(crtLines, dynamicEntries...)

	sort.Strings(activeDomains)
	m.summary.Custom = customCount
	m.summary.ACME = acmeCount
	m.summary.Total = customCount + acmeCount
	m.summary.Domains = activeDomains
	if len(syncErrMsgs) > 0 {
		m.lastSyncError = strings.Join(syncErrMsgs, "; ")
		m.summary.LastError = m.lastSyncError
	} else if m.lastSyncError != "" {
		// Clear sync-originated error on clean recovery without clobbering an unrelated ACME issuance error.
		if m.summary.LastError == m.lastSyncError {
			m.summary.LastError = ""
		}
		m.lastSyncError = ""
	}

	crtContent := strings.Join(crtLines, "\n") + "\n"
	sum := sha256.Sum256([]byte(crtContent))
	hash := hex.EncodeToString(sum[:])

	crtListChanged := hash != m.lastCrtHash
	if crtListChanged {
		if err := writeFileAtomic(m.crtListPath, []byte(crtContent), 0o644); err != nil {
			return false, fmt.Errorf("write crt-list: %w", err)
		}
		m.crtListGen++
		m.lastCrtHash = hash
	}

	// Remove stale PEM files strictly AFTER crt-list.txt has been written cleanly and ONLY when all ACME stores loaded cleanly.
	if !storeDegraded {
		if entries, err := os.ReadDir(m.certsDir); err == nil {
			for _, e := range entries {
				name := e.Name()
				if !e.IsDir() && strings.HasSuffix(name, ".pem") && !activeCertFiles[name] {
					full := filepath.Join(m.certsDir, name)
					_ = os.Remove(full)
					delete(m.writtenHashes, full)
				}
			}
		}
		// Also prune writtenHashes entries for files removed externally
		for p := range m.writtenHashes {
			if !activeCertFiles[filepath.Base(p)] {
				delete(m.writtenHashes, p)
			}
		}
	}

	// Release m.mu before performing runtime socket I/O so status endpoints and ACME loop are never blocked.
	pusher := m.pusher
	crtListPath := m.crtListPath
	m.mu.Unlock()
	muLocked = false

	// If existing cert file content rotated under the same filename (e.g. renewal serial 101 -> 202)
	// while crt-list.txt remained textually identical, push live updates via Runtime API first
	// and request a HAProxy reload whenever runtime push is unavailable or fails.
	needsReload := crtListChanged
	if anyPemChanged && !crtListChanged {
		if pusher == nil || len(updatedCerts) == 0 {
			needsReload = true
		} else {
			for _, uc := range updatedCerts {
				if pushErr := pusher.PushCertZeroReload(uc.path, crtListPath, uc.pemBytes, uc.sniNames); pushErr != nil {
					log.Printf("[acme] runtime cert update for %s failed (%v); requesting hitless reload", uc.path, pushErr)
					needsReload = true
					break
				}
			}
		}
	}

	// Wake background ACME loop to issue any missing certs ONLY when store loaded cleanly.
	if !storeDegraded {
		select {
		case m.notifyCh <- struct{}{}:
		default:
		}
	}

	if len(syncErrMsgs) > 0 {
		return needsReload, errors.New(strings.Join(syncErrMsgs, "; "))
	}
	return needsReload, nil
}

// RunLoop asynchronously issues missing certificates and renews expiring certificates (<30d left).
func (m *Manager) RunLoop(ctx context.Context) {
	// Wait briefly after startup so HAProxy is listening on :80 for HTTP-01 challenges.
	select {
	case <-ctx.Done():
		return
	case <-time.After(3 * time.Second):
	}

	renewTicker := time.NewTicker(6 * time.Hour)
	retryTicker := time.NewTicker(1 * time.Minute)
	defer renewTicker.Stop()
	defer retryTicker.Stop()

	m.reconcileACME(ctx)

	for {
		select {
		case <-ctx.Done():
			return
		case <-m.notifyCh:
			m.reconcileACME(ctx)
		case <-renewTicker.C:
			m.reconcileACME(ctx)
		case <-retryTicker.C:
			if m.hasPendingOrDueRetry() {
				m.reconcileACME(ctx)
			}
		}
	}
}

func (m *Manager) hasPendingOrDueRetry() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.desired) == 0 {
		return false
	}
	now := time.Now()
	for key, b := range m.backoff {
		if _, wanted := m.desired[key]; wanted && !now.Before(b.nextRetry) {
			return true
		}
	}
	known := make(map[string]bool, len(m.summary.Domains))
	for _, d := range m.summary.Domains {
		known[strings.ToLower(strings.TrimSpace(d))] = true
	}
	for key, dc := range m.desired {
		if !isPublicDomain(dc.main) {
			continue
		}
		if b, inBackoff := m.backoff[key]; inBackoff && now.Before(b.nextRetry) {
			continue
		}
		if !known[strings.ToLower(dc.main)] {
			return true
		}
	}
	return false
}

func (m *Manager) writeCertIfChangedLocked(outPath string, combined []byte) (bool, error) {
	sum := sha256.Sum256(combined)
	digest := hex.EncodeToString(sum[:])
	if prev, ok := m.writtenHashes[outPath]; ok && prev == digest {
		if _, err := os.Stat(outPath); err == nil {
			return false, nil
		}
	}
	if err := writeFileAtomic(outPath, combined, 0o600); err != nil {
		return false, err
	}
	m.writtenHashes[outPath] = digest
	return true, nil
}

func (m *Manager) reconcileACME(ctx context.Context) {
	m.mu.Lock()
	desiredCopy := make([]desiredCert, 0, len(m.desired))
	for _, d := range m.desired {
		desiredCopy = append(desiredCopy, d)
	}
	resolversCopy := make(map[string]*config.ACMEConfig, len(m.resolvers))
	for k, v := range m.resolvers {
		cp := *v
		resolversCopy[k] = &cp
	}
	m.mu.Unlock()

	sort.Slice(desiredCopy, func(i, j int) bool { return desiredCopy[i].main < desiredCopy[j].main })

	// Load each unique acme.json storage file ONCE per reconcile pass (eliminates O(N^2) disk reads).
	type storeCacheEntry struct {
		store traefikAcmeStore
		err   error
	}
	storeCache := make(map[string]storeCacheEntry)
	loadCachedStore := func(path string) (traefikAcmeStore, error) {
		if entry, ok := storeCache[path]; ok {
			return entry.store, entry.err
		}
		m.storeMu.Lock()
		st, err := m.loadAcmeStoreGuardedLocked(path, false)
		m.storeMu.Unlock()
		storeCache[path] = storeCacheEntry{store: st, err: err}
		return st, err
	}

	for _, dc := range desiredCopy {
		if ctx.Err() != nil {
			return
		}
		acmeCfg := resolversCopy[dc.resolver]
		if acmeCfg == nil {
			continue
		}
		if !isPublicDomain(dc.main) {
			continue
		}
		backoffKey := dc.resolver + "|" + dc.main
		if m.isInBackoff(backoffKey) {
			continue
		}

		store, storeErr := loadCachedStore(acmeCfg.Storage)
		if storeErr != nil {
			log.Printf("[acme] skipping issuance for %s: unreadable acme store %s: %v", dc.main, acmeCfg.Storage, storeErr)
			continue
		}
		if !needsIssuanceOrRenewal(store[dc.resolver], dc.main, dc.sans) {
			continue
		}

		log.Printf("[acme] requesting certificate for %s (resolver=%s)", dc.main, dc.resolver)
		if err := m.obtainAndInstallCert(ctx, dc.resolver, acmeCfg, dc.main, dc.sans); err != nil {
			log.Printf("[acme] certificate error for %s: %v", dc.main, err)
			m.recordFailure(backoffKey, dc.main, err.Error())
		} else {
			log.Printf("[acme] certificate issued and hot-loaded for %s", dc.main)
			m.recordSuccess(backoffKey)
			// Refresh cached store for subsequent checks in this pass.
			delete(storeCache, acmeCfg.Storage)
		}
	}
}

func (m *Manager) obtainAndInstallCert(ctx context.Context, resolverName string, acmeCfg *config.ACMEConfig, mainDomain string, sans []string) error {
	m.storeMu.Lock()
	store, err := m.loadAcmeStoreGuardedLocked(acmeCfg.Storage, false)
	m.storeMu.Unlock()
	if err != nil {
		return fmt.Errorf("load acme store %s: %w", acmeCfg.Storage, err)
	}
	rs := store[resolverName]
	if rs == nil {
		rs = &traefikResolverStore{}
		store[resolverName] = rs
	}

	user, err := loadOrCreateAccount(rs, acmeCfg)
	if err != nil {
		return fmt.Errorf("acme account: %w", err)
	}

	legoCfg := lego.NewConfig(user)
	if legoCfg.HTTPClient != nil {
		if tr, ok := legoCfg.HTTPClient.Transport.(*http.Transport); ok {
			tr.IdleConnTimeout = 30 * time.Second
			tr.MaxIdleConns = 16
		}
		defer legoCfg.HTTPClient.CloseIdleConnections()
	}
	if acmeCfg.CAServer != "" {
		legoCfg.CADirURL = acmeCfg.CAServer
	} else {
		legoCfg.CADirURL = lego.LEDirectoryProduction
	}
	legoCfg.Certificate.KeyType = parseKeyType(acmeCfg.KeyType)

	client, err := lego.NewClient(legoCfg)
	if err != nil {
		return fmt.Errorf("create lego client: %w", err)
	}

	// Configure challenge provider (DNS-01 if configured, else HTTP-01 via our built-in :9401 responder)
	if acmeCfg.DNSChallenge != nil && acmeCfg.DNSChallenge.Provider != "" {
		dnsProv, err := buildDNSProvider(acmeCfg.DNSChallenge.Provider)
		if err != nil {
			return fmt.Errorf("dns provider %q: %w", acmeCfg.DNSChallenge.Provider, err)
		}
		var opts []dns01.ChallengeOption
		if len(acmeCfg.DNSChallenge.Resolvers) > 0 {
			opts = append(opts, dns01.AddRecursiveNameservers(acmeCfg.DNSChallenge.Resolvers))
		}
		if acmeCfg.DNSChallenge.DisablePropagationCheck {
			opts = append(opts, dns01.DisableCompletePropagationRequirement())
		}
		if delay := parseDelayDuration(acmeCfg.DNSChallenge.DelayBeforeCheck); delay > 0 {
			opts = append(opts, dns01.WrapPreCheck(func(domain, fqdn, value string, check dns01.PreCheckFunc) (bool, error) {
				select {
				case <-ctx.Done():
					return false, ctx.Err()
				case <-time.After(delay):
				}
				return check(fqdn, value)
			}))
		}
		if err := client.Challenge.SetDNS01Provider(dnsProv, opts...); err != nil {
			return fmt.Errorf("set dns01 provider: %w", err)
		}
	} else if m.httpProvider != nil {
		if acmeCfg.TLSChallenge != nil && acmeCfg.HTTPChallenge == nil {
			log.Printf("[acme] warning: tlsChallenge on resolver %q is not supported; falling back to HTTP-01", resolverName)
		}
		if err := client.Challenge.SetHTTP01Provider(m.httpProvider); err != nil {
			return fmt.Errorf("set http01 provider: %w", err)
		}
	} else {
		return fmt.Errorf("no ACME challenge provider available")
	}

	// Register account if new
	if user.Registration == nil {
		var reg *registration.Resource
		if acmeCfg.EAB != nil && acmeCfg.EAB.KID != "" && acmeCfg.EAB.HMACEncoded != "" {
			reg, err = client.Registration.RegisterWithExternalAccountBinding(registration.RegisterEABOptions{
				TermsOfServiceAgreed: true,
				Kid:                  acmeCfg.EAB.KID,
				HmacEncoded:          acmeCfg.EAB.HMACEncoded,
			})
		} else {
			reg, err = client.Registration.Register(registration.RegisterOptions{
				TermsOfServiceAgreed: true,
			})
		}
		if err != nil {
			return fmt.Errorf("acme register: %w", err)
		}
		user.Registration = reg
		rs.Account.Registration = reg
		m.storeMu.Lock()
		accSaveErr := withAcmeStoreLock(acmeCfg.Storage, func() error {
			latestStore, loadErr := m.loadAcmeStoreGuardedLocked(acmeCfg.Storage, false)
			if loadErr != nil {
				return fmt.Errorf("refusing to overwrite unreadable/truncated acme store: %w", loadErr)
			}
			latestRS := latestStore[resolverName]
			if latestRS == nil {
				latestRS = &traefikResolverStore{}
				latestStore[resolverName] = latestRS
			}
			latestRS.Account = rs.Account
			if err := saveAcmeStore(acmeCfg.Storage, latestStore); err != nil {
				return err
			}
			m.lastGoodStores[acmeCfg.Storage] = latestStore
			return nil
		})
		m.storeMu.Unlock()
		if accSaveErr != nil {
			return fmt.Errorf("save acme account: %w", accSaveErr)
		}
	}

	domains := append([]string{mainDomain}, sans...)
	req := certificate.ObtainRequest{
		Domains: domains,
		Bundle:  true,
	}
	res, err := client.Certificate.Obtain(req)
	if err != nil {
		return fmt.Errorf("obtain certificate: %w", err)
	}

	// Store in Traefik-compatible acme.json under both mutex and advisory flock (re-load latest to avoid clobbering Dokploy edits)
	stored := &traefikStoredCert{
		Domain:      traefikDomain{Main: mainDomain, SANs: sans},
		Certificate: base64.StdEncoding.EncodeToString(res.Certificate),
		Key:         base64.StdEncoding.EncodeToString(res.PrivateKey),
		Store:       "default",
	}
	m.storeMu.Lock()
	saveErr := withAcmeStoreLock(acmeCfg.Storage, func() error {
		latestStore, loadErr := m.loadAcmeStoreGuardedLocked(acmeCfg.Storage, false)
		if loadErr != nil {
			return fmt.Errorf("refusing to overwrite unreadable/truncated acme store: %w", loadErr)
		}
		latestRS := latestStore[resolverName]
		if latestRS == nil {
			latestRS = &traefikResolverStore{}
			latestStore[resolverName] = latestRS
		}
		if latestRS.Account == nil && rs.Account != nil {
			latestRS.Account = rs.Account
		}
		upsertStoredCert(latestRS, stored)
		if err := saveAcmeStore(acmeCfg.Storage, latestStore); err != nil {
			return err
		}
		m.lastGoodStores[acmeCfg.Storage] = latestStore
		return nil
	})
	m.storeMu.Unlock()
	if saveErr != nil {
		return fmt.Errorf("save acme.json: %w", saveErr)
	}

	// Write combined PEM and push into HAProxy memory with ZERO RELOAD!
	combined := combinePEM(res.Certificate, res.PrivateKey)
	outPath := m.acmeCertFilePath(resolverName, mainDomain)
	m.mu.Lock()
	_, writeErr := m.writeCertIfChangedLocked(outPath, combined)
	m.mu.Unlock()
	if writeErr != nil {
		return fmt.Errorf("write pem %s: %w", outPath, writeErr)
	}

	sniNames := filterValidSNINames(collectStoredDomainNames(stored.Domain, res.Certificate))
	sniListChanged, newCrtHash, crtGen, err := m.appendCrtListEntry(outPath, sniNames)
	if err != nil {
		return fmt.Errorf("update crt-list: %w", err)
	}

	if m.pusher != nil {
		if sniListChanged {
			// When an existing cert's SNI filter list changed (e.g. newly added SAN on renewal),
			// HAProxy's runtime `set ssl cert` updates PEM bytes but keeps the old in-memory crt-list
			// SNI filter. Perform a hitless reload so the new SANs take effect immediately.
			if reloadErr := m.pusher.ForceReload(); reloadErr != nil {
				m.mu.Lock()
				if m.crtListGen == crtGen {
					m.lastCrtHash = ""
				}
				cb := m.onReloadNeeded
				m.mu.Unlock()
				if cb != nil {
					cb()
				}
				return fmt.Errorf("reload for updated SANs failed: %w", reloadErr)
			}
		} else if pushErr := m.pusher.PushCertZeroReload(outPath, m.crtListPath, combined, sniNames); pushErr != nil {
			log.Printf("[acme] runtime socket push failed (%v); falling back to hitless reload", pushErr)
			if reloadErr := m.pusher.ForceReload(); reloadErr != nil {
				m.mu.Lock()
				if m.crtListGen == crtGen {
					m.lastCrtHash = ""
				}
				cb := m.onReloadNeeded
				m.mu.Unlock()
				if cb != nil {
					cb()
				}
				return fmt.Errorf("push cert failed (%v) and fallback reload failed: %w", pushErr, reloadErr)
			}
		}
	}
	// Commit lastCrtHash ONLY if no concurrent SyncStaticAndCustom has since updated crt-list.txt.
	m.mu.Lock()
	if m.crtListGen == crtGen {
		m.lastCrtHash = newCrtHash
	}
	m.mu.Unlock()
	return nil
}

// sortCrtListEntries places custom uploaded certificates strictly before ACME certificates
// so operator-uploaded certs always win SNI precedence in HAProxy's crt-list.
func sortCrtListEntries(entries []string) {
	isCustom := func(line string) bool {
		path := line
		if sp := strings.IndexByte(line, ' '); sp >= 0 {
			path = line[:sp]
		}
		return strings.HasPrefix(filepath.Base(path), "custom-")
	}
	sort.Slice(entries, func(i, j int) bool {
		ci, cj := isCustom(entries[i]), isCustom(entries[j])
		if ci != cj {
			return ci
		}
		return entries[i] < entries[j]
	})
}

func (m *Manager) appendCrtListEntry(certPath string, sniNames []string) (existingSNIChanged bool, newHash string, gen uint64, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	raw, readErr := os.ReadFile(m.crtListPath)
	if readErr != nil && !os.IsNotExist(readErr) {
		return false, "", 0, fmt.Errorf("read crt-list %s: %w", m.crtListPath, readErr)
	}
	rawLines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	var lines []string
	for _, l := range rawLines {
		if strings.TrimSpace(l) != "" {
			lines = append(lines, l)
		}
	}
	newLine := certPath
	if len(sniNames) > 0 {
		newLine += " " + strings.Join(sniNames, " ")
	}
	replaced := false
	for i, l := range lines {
		if strings.HasPrefix(l, certPath+" ") || l == certPath {
			if l != newLine {
				existingSNIChanged = true
			}
			lines[i] = newLine
			replaced = true
			break
		}
	}
	if !replaced {
		lines = append(lines, newLine)
	}
	// Keep entries after the default cert sorted identically to SyncStaticAndCustom (custom before ACME).
	if len(lines) > 2 {
		sortCrtListEntries(lines[1:])
	}
	content := strings.Join(lines, "\n") + "\n"
	if err := writeFileAtomic(m.crtListPath, []byte(content), 0o644); err != nil {
		return false, "", 0, err
	}
	m.crtListGen++
	gen = m.crtListGen
	sum := sha256.Sum256([]byte(content))
	newHash = hex.EncodeToString(sum[:])

	existing := make(map[string]bool, len(m.summary.Domains))
	for _, d := range m.summary.Domains {
		existing[d] = true
	}
	for _, d := range sniNames {
		if !existing[d] {
			m.summary.Domains = append(m.summary.Domains, d)
			existing[d] = true
		}
	}
	sort.Strings(m.summary.Domains)
	if !replaced {
		m.summary.ACME++
	}
	m.summary.Total = m.summary.Custom + m.summary.ACME
	return existingSNIChanged, newHash, gen, nil
}

func (m *Manager) acmeCertFilePath(resolver, mainDomain string) string {
	sum := sha256.Sum256([]byte(resolver + "|" + strings.ToLower(mainDomain)))
	raw := strings.ReplaceAll(strings.ToLower(mainDomain), "*", "wild")
	var sb strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('_')
		}
	}
	safe := sb.String()
	if len(safe) > 40 {
		safe = safe[:40]
	}
	if safe == "" {
		safe = "cert"
	}
	return filepath.Join(m.certsDir, fmt.Sprintf("acme-%s-%s.pem", safe, hex.EncodeToString(sum[:4])))
}

const (
	maxCertFileBytes  = 1 * 1024 * 1024
	maxAcmeStoreBytes = 16 * 1024 * 1024
)

var allowedCertRoots = []string{
	"/etc/dokploy",
	"/etc/haproxy",
	"/etc/traefik",
	"/etc/letsencrypt",
	"/etc/ssl",
	"/var/lib/dokploy-haproxy",
}

func defaultAcmeStoragePath() string {
	if _, err := os.Stat("/etc/dokploy/haproxy/dynamic"); err == nil {
		return "/etc/dokploy/haproxy/dynamic/acme.json"
	}
	if _, err := os.Stat("/etc/dokploy/traefik/dynamic"); err == nil {
		return "/etc/dokploy/traefik/dynamic/acme.json"
	}
	return "/etc/dokploy/haproxy/dynamic/acme.json"
}

func (m *Manager) matchAllowedCertRoot(resolved string) (string, string, bool) {
	roots := make([]string, 0, len(allowedCertRoots)+len(m.extraAllowedCertRoots))
	for _, builtin := range allowedCertRoots {
		if realRoot, err := filepath.EvalSymlinks(builtin); err == nil {
			roots = append(roots, realRoot)
		} else {
			roots = append(roots, builtin)
		}
	}
	for _, extra := range m.extraAllowedCertRoots {
		if clean := filepath.Clean(strings.TrimSpace(extra)); clean != "" && filepath.IsAbs(clean) {
			if realExtra, err := filepath.EvalSymlinks(clean); err == nil {
				roots = append(roots, realExtra)
			} else {
				roots = append(roots, clean)
			}
		}
	}
	for _, root := range roots {
		r := filepath.Clean(root)
		rel, err := filepath.Rel(r, resolved)
		if err == nil && rel != "" && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return r, rel, true
		}
	}
	return "", "", false
}

func (m *Manager) readJailedCertFile(rawPath string) ([]byte, error) {
	clean := filepath.Clean(strings.TrimSpace(rawPath))
	if clean == "" || !filepath.IsAbs(clean) {
		return nil, fmt.Errorf("certificate path must be absolute")
	}
	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return nil, err
	}
	matchedRoot, relPath, ok := m.matchAllowedCertRoot(resolved)
	if !ok {
		return nil, fmt.Errorf("certificate path %q resolves outside allowed certificate directories", rawPath)
	}
	rootFS, err := os.OpenRoot(matchedRoot)
	if err != nil {
		return nil, err
	}
	defer rootFS.Close()

	lfi, err := rootFS.Lstat(relPath)
	if err != nil {
		return nil, err
	}
	if !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("certificate path must be a regular file")
	}
	if lfi.Size() > maxCertFileBytes {
		return nil, fmt.Errorf("certificate file exceeds 1 MiB limit")
	}
	f, err := rootFS.Open(relPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || !os.SameFile(lfi, fi) {
		return nil, fmt.Errorf("certificate path changed during open (possible symlink swap)")
	}
	if fi.Size() > maxCertFileBytes {
		return nil, fmt.Errorf("certificate file exceeds 1 MiB limit")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxCertFileBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxCertFileBytes {
		return nil, fmt.Errorf("certificate file exceeds 1 MiB limit")
	}
	return data, nil
}

func (m *Manager) ensureDefaultCertLocked() error {
	if _, err := os.Stat(m.defaultCert); err == nil {
		return nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "default.invalid"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"default.invalid"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return writeFileAtomic(m.defaultCert, combinePEM(certPEM, keyPEM), 0o600)
}

func (m *Manager) isInBackoff(key string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.backoff[key]
	return ok && time.Now().Before(b.nextRetry)
}

func (m *Manager) recordFailure(key, domain, errMsg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b := m.backoff[key]
	b.attempts++
	// Progressive backoff: 2m -> 6m -> 18m -> 54m -> 3h -> 6h to stay well inside
	// Let's Encrypt's 5 failed-validations/hostname/hour rate limit.
	delays := []time.Duration{
		2 * time.Minute,
		6 * time.Minute,
		18 * time.Minute,
		54 * time.Minute,
		3 * time.Hour,
		6 * time.Hour,
	}
	delay := delays[min(b.attempts-1, len(delays)-1)]
	b.nextRetry = time.Now().Add(delay)
	m.backoff[key] = b
	m.summary.LastError = fmt.Sprintf("%s: %s", domain, errMsg)
}

func (m *Manager) recordSuccess(key string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.backoff, key)
	m.summary.LastError = ""
}

const (
	maxUntrustedDesiredCerts = 256
	maxUntrustedSANsPerCert  = 16
)

func collectDesiredCerts(static *config.StaticConfig, dynamic *config.DynamicConfig, customCovered map[string]bool) map[string]desiredCert {
	out := make(map[string]desiredCert)
	owners := make(map[string]string) // key -> owner tag ("trusted" or "<provider>:<router>")
	trustedExact := make(map[string]bool)
	trustedWildcardBases := make(map[string]bool)
	untrustedCertCount := 0

	recordTrustedDomain := func(raw string) {
		norm := compiler.NormalizeHostASCII(raw)
		if norm == "" || !compiler.ValidateSNIName(norm) {
			return
		}
		if strings.HasPrefix(norm, "*.") {
			base := strings.TrimPrefix(norm, "*.")
			if base != "" {
				trustedWildcardBases[base] = true
				trustedExact[base] = true
			}
			return
		}
		trustedExact[norm] = true
	}

	overlapsTrusted := func(norm string) bool {
		if trustedExact[norm] {
			return true
		}
		if strings.HasPrefix(norm, "*.") {
			base := strings.TrimPrefix(norm, "*.")
			if trustedWildcardBases[base] || trustedExact[base] {
				return true
			}
			sfx := "." + base
			for td := range trustedExact {
				if strings.HasSuffix(td, sfx) {
					return true
				}
			}
			return false
		}
		if idx := strings.IndexByte(norm, '.'); idx > 0 {
			if trustedWildcardBases[norm[idx+1:]] {
				return true
			}
		}
		return false
	}

	addDesired := func(resolver, main string, sans []string, trusted bool, ownerTag string) {
		main = compiler.NormalizeHostASCII(main)
		if resolver == "" || main == "" || !compiler.ValidateSNIName(main) {
			return
		}
		if !trusted {
			if overlapsTrusted(main) {
				log.Printf("[acme] ignoring untrusted ACME request for %s (%s): overlaps trusted domain", main, ownerTag)
				return
			}
		}
		key := resolver + "|" + main
		if existingOwner, exists := owners[key]; exists {
			if !trusted && existingOwner != ownerTag {
				// Prevent untrusted docker/swarm containers from poisoning another router's cert order with extra SANs.
				log.Printf("[acme] ignoring untrusted ACME SAN merge for %s (%s): already owned by %s", main, ownerTag, existingOwner)
				return
			}
		} else if !trusted {
			if untrustedCertCount >= maxUntrustedDesiredCerts {
				log.Printf("[acme] WARNING: untrusted ACME certificate cap (%d) reached; ignoring %s (%s)", maxUntrustedDesiredCerts, main, ownerTag)
				return
			}
		}

		seen := make(map[string]bool)
		var mergedSANs []string
		if existing, ok := out[key]; ok {
			for _, s := range existing.sans {
				if !seen[s] {
					seen[s] = true
					mergedSANs = append(mergedSANs, s)
				}
			}
		}
		for _, s := range sans {
			ns := compiler.NormalizeHostASCII(s)
			if ns == "" || ns == main || !compiler.ValidateSNIName(ns) || seen[ns] {
				continue
			}
			if !trusted {
				if overlapsTrusted(ns) {
					log.Printf("[acme] ignoring untrusted ACME SAN %s on %s (%s): overlaps trusted domain", ns, main, ownerTag)
					continue
				}
				if len(mergedSANs) >= maxUntrustedSANsPerCert {
					break
				}
			}
			seen[ns] = true
			mergedSANs = append(mergedSANs, ns)
		}
		sort.Strings(mergedSANs)
		if _, exists := out[key]; !exists && !trusted {
			untrustedCertCount++
		}
		out[key] = desiredCert{resolver: resolver, main: main, sans: mergedSANs}
		if trusted {
			owners[key] = "trusted"
			recordTrustedDomain(main)
			for _, s := range mergedSANs {
				recordTrustedDomain(s)
			}
		} else if _, exists := owners[key]; !exists {
			owners[key] = ownerTag
		}
	}

	// Default certResolver & static domains configured at entrypoint level (e.g. entryPoints.websecure.http.tls)
	epDefaultResolver := make(map[string]string)
	epDefaultDomains := make(map[string][]config.TLSDomain)
	if static != nil {
		epNames := make([]string, 0, len(static.EntryPoints))
		for epName := range static.EntryPoints {
			epNames = append(epNames, epName)
		}
		sort.Strings(epNames)
		for _, epName := range epNames {
			ep := static.EntryPoints[epName]
			if ep != nil && ep.HTTP != nil && ep.HTTP.TLS != nil && ep.HTTP.TLS.CertResolver != "" {
				epDefaultResolver[epName] = ep.HTTP.TLS.CertResolver
				if len(ep.HTTP.TLS.Domains) > 0 {
					epDefaultDomains[epName] = ep.HTTP.TLS.Domains
					for _, d := range ep.HTTP.TLS.Domains {
						addDesired(ep.HTTP.TLS.CertResolver, d.Main, d.SANs, true, "trusted")
					}
				}
			}
		}
	}

	if dynamic == nil {
		return out
	}

	// Default generated certificate from tls.stores.default.defaultGeneratedCert
	if dynamic.TLS != nil && dynamic.TLS.Stores != nil {
		if st := dynamic.TLS.Stores["default"]; st != nil && st.DefaultGeneratedCert != nil && st.DefaultGeneratedCert.Domain != nil {
			dgc := st.DefaultGeneratedCert
			addDesired(dgc.Resolver, dgc.Domain.Main, dgc.Domain.SANs, true, "trusted")
		}
	}

	// Also protect all trusted @file HTTP/TCP hosts (even those without ACME resolvers) from untrusted ACME requests.
	if dynamic.HTTP != nil {
		for _, r := range dynamic.HTTP.Routers {
			if r == nil || (r.Provider != "" && r.Provider != "file") {
				continue
			}
			for _, h := range rule.ExtractHosts(r.Rule) {
				recordTrustedDomain(h)
			}
			if r.TLS != nil {
				for _, d := range r.TLS.Domains {
					recordTrustedDomain(d.Main)
					for _, s := range d.SANs {
						recordTrustedDomain(s)
					}
				}
			}
		}
	}
	if dynamic.TCP != nil {
		for _, tr := range dynamic.TCP.Routers {
			if tr == nil || (tr.Provider != "" && tr.Provider != "file") {
				continue
			}
			for _, h := range rule.ExtractHosts(tr.Rule) {
				recordTrustedDomain(h)
			}
			if tr.TLS != nil {
				for _, d := range tr.TLS.Domains {
					recordTrustedDomain(d.Main)
					for _, s := range d.SANs {
						recordTrustedDomain(s)
					}
				}
			}
		}
	}

	processHTTPRouters := func(wantTrusted bool) {
		if dynamic.HTTP == nil {
			return
		}
		routerNames := make([]string, 0, len(dynamic.HTTP.Routers))
		for name := range dynamic.HTTP.Routers {
			routerNames = append(routerNames, name)
		}
		sort.Strings(routerNames)
		for _, rName := range routerNames {
			r := dynamic.HTTP.Routers[rName]
			if r == nil {
				continue
			}
			isTrusted := r.Provider == "" || r.Provider == "file"
			if isTrusted != wantTrusted {
				continue
			}
			resolver := ""
			inherited := false
			inheritedEP := ""
			if r.TLS != nil {
				// Explicit `tls: {}` without certResolver means custom/default cert, NOT entrypoint ACME inheritance.
				resolver = r.TLS.CertResolver
			} else {
				// No router-level tls block: inherit entrypoint default TLS resolver if attached to one.
				for _, epName := range r.EntryPoints {
					if dr := epDefaultResolver[epName]; dr != "" {
						resolver = dr
						inherited = true
						inheritedEP = epName
						break
					}
				}
			}
			if resolver == "" {
				continue
			}
			ownerTag := "trusted"
			if !isTrusted {
				ownerTag = r.Provider + ":" + rName
			}

			// Explicit tls.domains take precedence (used for wildcard certificates)
			if r.TLS != nil && len(r.TLS.Domains) > 0 {
				for _, d := range r.TLS.Domains {
					addDesired(resolver, d.Main, d.SANs, isTrusted, ownerTag)
				}
				continue
			}
			// When inheriting from an entrypoint that defines explicit tls.domains, do not request redundant per-host certs.
			if inherited && len(epDefaultDomains[inheritedEP]) > 0 {
				continue
			}

			for _, h := range rule.ExtractHosts(r.Rule) {
				nh := compiler.NormalizeHostASCII(h)
				if inherited && isCoveredByCustomCert(nh, customCovered) {
					continue
				}
				addDesired(resolver, nh, nil, isTrusted, ownerTag)
			}
		}
	}

	processTCPRouters := func(wantTrusted bool) {
		if dynamic.TCP == nil {
			return
		}
		tcpNames := make([]string, 0, len(dynamic.TCP.Routers))
		for name := range dynamic.TCP.Routers {
			tcpNames = append(tcpNames, name)
		}
		sort.Strings(tcpNames)
		for _, trName := range tcpNames {
			tr := dynamic.TCP.Routers[trName]
			if tr == nil || tr.TLS == nil || tr.TLS.Passthrough || tr.TLS.CertResolver == "" {
				continue
			}
			isTrusted := tr.Provider == "" || tr.Provider == "file"
			if isTrusted != wantTrusted {
				continue
			}
			ownerTag := "trusted"
			if !isTrusted {
				ownerTag = tr.Provider + ":tcp:" + trName
			}
			if len(tr.TLS.Domains) > 0 {
				for _, d := range tr.TLS.Domains {
					addDesired(tr.TLS.CertResolver, d.Main, d.SANs, isTrusted, ownerTag)
				}
				continue
			}
			for _, h := range rule.ExtractHosts(tr.Rule) {
				addDesired(tr.TLS.CertResolver, h, nil, isTrusted, ownerTag)
			}
		}
	}

	// Pass 1: trusted @file HTTP and TCP routers establish full domain ownership.
	processHTTPRouters(true)
	processTCPRouters(true)
	// Pass 2: untrusted docker/swarm routers can only request non-overlapping certs within strict caps.
	processHTTPRouters(false)
	processTCPRouters(false)

	return out
}

func isCoveredByCustomCert(host string, covered map[string]bool) bool {
	if len(covered) == 0 {
		return false
	}
	if covered[host] {
		return true
	}
	if idx := strings.IndexByte(host, '.'); idx > 0 {
		if covered["*"+host[idx:]] {
			return true
		}
	}
	return false
}

func filterValidSNINames(names []string) []string {
	seen := make(map[string]bool, len(names))
	var out []string
	for _, n := range names {
		n = compiler.NormalizeHostASCII(n)
		if n != "" && compiler.ValidateSNIName(n) && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func withAcmeStoreLock(storePath string, fn func() error) error {
	if err := os.MkdirAll(filepath.Dir(storePath), 0o755); err != nil {
		return err
	}
	lockFile, err := os.OpenFile(storePath+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open acme lock %s.lock: %w", storePath, err)
	}
	defer lockFile.Close()
	// Non-blocking flock with bounded 10s deadline so an external lock holder can never deadlock reconcile.
	deadline := time.Now().Add(10 * time.Second)
	locked := false
	var lastFlockErr error
	for time.Now().Before(deadline) {
		flockErr := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if flockErr == nil {
			locked = true
			break
		}
		if errors.Is(flockErr, syscall.ENOLCK) || errors.Is(flockErr, syscall.ENOTSUP) || errors.Is(flockErr, syscall.ENOSYS) {
			// Filesystem does not support flock — proceed unlocked rather than failing ACME renewals.
			return fn()
		}
		if !errors.Is(flockErr, syscall.EWOULDBLOCK) && !errors.Is(flockErr, syscall.EAGAIN) {
			return fmt.Errorf("acme flock failed on %s: %w", storePath, flockErr)
		}
		lastFlockErr = flockErr
		time.Sleep(50 * time.Millisecond)
	}
	if !locked {
		return fmt.Errorf("timed out waiting for acme lock on %s: %v", storePath, lastFlockErr)
	}
	defer func() { _ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN) }()
	return fn()
}

func isPublicDomain(host string) bool {
	h := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(host)), "*.")
	if h == "" || !strings.Contains(h, ".") {
		return false
	}
	if net.ParseIP(h) != nil {
		return false
	}
	for _, suffix := range []string{".localhost", ".local", ".internal", ".test", ".invalid", ".example"} {
		if strings.HasSuffix(h, suffix) {
			return false
		}
	}
	return true
}

func dnsNameCovers(certName, target string) bool {
	certName = strings.ToLower(strings.TrimSpace(certName))
	target = strings.ToLower(strings.TrimSpace(target))
	if certName == "" || target == "" {
		return false
	}
	if certName == target {
		return true
	}
	if strings.HasPrefix(certName, "*.") {
		base := certName[1:] // ".example.com"
		if strings.HasSuffix(target, base) {
			prefix := strings.TrimSuffix(target, base)
			return prefix != "" && !strings.Contains(prefix, ".")
		}
	}
	return false
}

func certCoversAll(x509Cert *x509.Certificate, mainDomain string, sans []string) bool {
	isCovered := func(host string) bool {
		for _, existing := range x509Cert.DNSNames {
			if dnsNameCovers(existing, host) {
				return true
			}
		}
		return false
	}
	if !isCovered(mainDomain) {
		return false
	}
	for _, san := range sans {
		san = strings.ToLower(strings.TrimSpace(san))
		if san == "" {
			continue
		}
		if !isCovered(san) {
			return false
		}
	}
	return true
}

func needsIssuanceOrRenewal(rs *traefikResolverStore, mainDomain string, sans []string) bool {
	if rs == nil {
		return true
	}
	parseValidCert := func(sc *traefikStoredCert) (*x509.Certificate, bool) {
		if sc == nil {
			return nil, false
		}
		certPEM, err := base64.StdEncoding.DecodeString(sc.Certificate)
		if err != nil {
			return nil, false
		}
		keyPEM, err := base64.StdEncoding.DecodeString(sc.Key)
		if err != nil {
			return nil, false
		}
		if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
			return nil, false
		}
		block, _ := pem.Decode(certPEM)
		if block == nil {
			return nil, false
		}
		x509Cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, false
		}
		// Renew if less than 30 days remaining (or 1/3 lifetime for short-lived certs)
		renewWindow := 30 * 24 * time.Hour
		if lifetime := x509Cert.NotAfter.Sub(x509Cert.NotBefore); lifetime > 0 && lifetime/3 < renewWindow {
			renewWindow = lifetime / 3
		}
		if time.Until(x509Cert.NotAfter) < renewWindow {
			return nil, false
		}
		return x509Cert, true
	}
	// First check exact Main match, then fall back to checking wildcard/SAN coverage from an existing valid cert.
	for _, sc := range rs.Certificates {
		if sc == nil || !strings.EqualFold(sc.Domain.Main, mainDomain) {
			continue
		}
		x509Cert, ok := parseValidCert(sc)
		if !ok {
			return true
		}
		return !certCoversAll(x509Cert, mainDomain, sans)
	}
	for _, sc := range rs.Certificates {
		x509Cert, ok := parseValidCert(sc)
		if !ok {
			continue
		}
		if certCoversAll(x509Cert, mainDomain, sans) {
			return false
		}
	}
	return true
}

func upsertStoredCert(rs *traefikResolverStore, cert *traefikStoredCert) {
	for i, existing := range rs.Certificates {
		if existing != nil && strings.EqualFold(existing.Domain.Main, cert.Domain.Main) {
			rs.Certificates[i] = cert
			return
		}
	}
	rs.Certificates = append(rs.Certificates, cert)
}

type legoUser struct {
	Email        string
	Registration *registration.Resource
	key          crypto.PrivateKey
}

func (u *legoUser) GetEmail() string                        { return u.Email }
func (u *legoUser) GetRegistration() *registration.Resource { return u.Registration }
func (u *legoUser) GetPrivateKey() crypto.PrivateKey        { return u.key }

func sanitizeACMEEmail(raw string) string {
	email := strings.TrimSpace(raw)
	if email == "" {
		return ""
	}
	low := strings.ToLower(email)
	at := strings.LastIndexByte(low, '@')
	if at <= 0 || at == len(low)-1 {
		return ""
	}
	host := strings.TrimSuffix(low[at+1:], ".")
	if host == "localhost" || host == "localhost.com" || host == "localhost.localdomain" ||
		strings.HasSuffix(host, ".localdomain") || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".invalid") || strings.HasSuffix(host, ".local") {
		return ""
	}
	return email
}

func acmeCAHost(caServer string) string {
	s := strings.TrimSpace(caServer)
	if s == "" {
		return "acme-v02.api.letsencrypt.org"
	}
	if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
		return strings.ToLower(u.Hostname())
	}
	return ""
}

func loadOrCreateAccount(rs *traefikResolverStore, cfg *config.ACMEConfig) (*legoUser, error) {
	email := sanitizeACMEEmail(cfg.Email)

	if rs.Account != nil && rs.Account.PrivateKey != "" {
		keyBytes, err := base64.StdEncoding.DecodeString(rs.Account.PrivateKey)
		if err == nil {
			if priv, err := parsePrivateKeyDER(keyBytes); err == nil {
				reg := rs.Account.Registration
				// Invalidate stored registration if user switched ACME CA (e.g. staging <-> production).
				if reg != nil && reg.URI != "" {
					if regU, err := url.Parse(reg.URI); err == nil {
						wantHost := acmeCAHost(cfg.CAServer)
						if wantHost != "" && !strings.EqualFold(regU.Hostname(), wantHost) {
							reg = nil
						}
					}
				}
				return &legoUser{
					Email:        email,
					Registration: reg,
					key:          priv,
				}, nil
			}
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	rs.Account = &traefikAccount{
		Email:      email,
		PrivateKey: base64.StdEncoding.EncodeToString(der),
		KeyType:    "EC256",
	}
	return &legoUser{Email: email, key: priv}, nil
}

func parsePrivateKeyDER(der []byte) (crypto.PrivateKey, error) {
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k, nil
	}
	if block, _ := pem.Decode(der); block != nil {
		return parsePrivateKeyDER(block.Bytes)
	}
	return nil, fmt.Errorf("unsupported private key format")
}

func parseKeyType(kt string) certcrypto.KeyType {
	switch strings.ToUpper(strings.TrimSpace(kt)) {
	case "EC384":
		return certcrypto.EC384
	case "RSA2048":
		return certcrypto.RSA2048
	case "RSA4096":
		return certcrypto.RSA4096
	default:
		return certcrypto.EC256
	}
}

func buildDNSProvider(name string) (challenge.Provider, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "cloudflare":
		return cloudflare.NewDNSProvider()
	case "digitalocean":
		return digitalocean.NewDNSProvider()
	case "hetzner":
		return hetzner.NewDNSProvider()
	case "porkbun":
		return porkbun.NewDNSProvider()
	case "namecheap":
		return namecheap.NewDNSProvider()
	case "godaddy":
		return godaddy.NewDNSProvider()
	case "duckdns":
		return duckdns.NewDNSProvider()
	case "bunny":
		return bunny.NewDNSProvider()
	case "ovh":
		return ovh.NewDNSProvider()
	case "pdns":
		return pdns.NewDNSProvider()
	case "rfc2136":
		return rfc2136.NewDNSProvider()
	case "exec":
		return exec.NewDNSProvider()
	case "httpreq":
		return httpreq.NewDNSProvider()
	default:
		return nil, fmt.Errorf("unsupported lightweight DNS provider %q (supported: cloudflare, digitalocean, hetzner, porkbun, namecheap, godaddy, duckdns, bunny, ovh, pdns, rfc2136, exec, httpreq)", name)
	}
}

type acmeStoreState int

const (
	storeJSON acmeStoreState = iota
	storeBlank
	storeMissing
)

// loadAcmeStoreGuardedLocked distinguishes:
//   - storeJSON (including explicit `{}` reset): accepted immediately, updating/clearing lastGoodStores.
//   - storeMissing (`rm acme.json`): retried once briefly for non-atomic `rm && mv`, then accepted as intentional reset.
//   - storeBlank (existing 0-byte/whitespace file): rejected when lastGoodStores previously held entries so
//     mid-truncation `O_TRUNC` writes never evict live customer TLS certificates.
func (m *Manager) loadAcmeStoreGuardedLocked(storePath string, retryOnEmpty bool) (traefikAcmeStore, error) {
	store, state, err := loadAcmeStoreClassified(storePath)
	if err != nil {
		return nil, err
	}
	prev, hadPrev := m.lastGoodStores[storePath]
	if hadPrev && len(prev) > 0 {
		switch state {
		case storeBlank:
			if retryOnEmpty {
				for attempt := 0; attempt < 3; attempt++ {
					m.storeMu.Unlock()
					time.Sleep(50 * time.Millisecond)
					m.storeMu.Lock()
					retryStore, retryState, retryErr := loadAcmeStoreClassified(storePath)
					if retryErr != nil {
						return nil, retryErr
					}
					if retryState == storeJSON {
						if len(retryStore) == 0 {
							delete(m.lastGoodStores, storePath)
						}
						return retryStore, nil
					}
					if retryState == storeMissing {
						delete(m.lastGoodStores, storePath)
						return make(traefikAcmeStore), nil
					}
				}
			}
			return nil, fmt.Errorf("unexpected empty/truncated acme store (previously held %d resolver entries)", len(prev))
		case storeMissing:
			if retryOnEmpty {
				// Brief single retry tolerates non-atomic `rm && mv` without permanently bricking intentional `rm acme.json`.
				m.storeMu.Unlock()
				time.Sleep(50 * time.Millisecond)
				m.storeMu.Lock()
				retryStore, retryState, retryErr := loadAcmeStoreClassified(storePath)
				if retryErr != nil {
					return nil, retryErr
				}
				if retryState == storeJSON {
					if len(retryStore) == 0 {
						delete(m.lastGoodStores, storePath)
					}
					return retryStore, nil
				}
				if retryState == storeBlank {
					return nil, fmt.Errorf("unexpected empty/truncated acme store (previously held %d resolver entries)", len(prev))
				}
			}
			delete(m.lastGoodStores, storePath)
			return make(traefikAcmeStore), nil
		case storeJSON:
			if len(store) == 0 {
				delete(m.lastGoodStores, storePath)
			}
		}
	}
	return store, nil
}

func loadAcmeStoreClassified(path string) (traefikAcmeStore, acmeStoreState, error) {
	lfi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return make(traefikAcmeStore), storeMissing, nil
		}
		return nil, storeMissing, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, storeJSON, fmt.Errorf("acme store %s must not be a symlink", path)
	}
	if !lfi.Mode().IsRegular() {
		return nil, storeJSON, fmt.Errorf("acme store %s must be a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return make(traefikAcmeStore), storeMissing, nil
		}
		return nil, storeMissing, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, storeJSON, err
	}
	if !fi.Mode().IsRegular() || !os.SameFile(lfi, fi) {
		return nil, storeJSON, fmt.Errorf("acme store %s changed during open", path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxAcmeStoreBytes+1))
	if err != nil {
		return nil, storeJSON, err
	}
	if int64(len(raw)) > maxAcmeStoreBytes {
		return nil, storeJSON, fmt.Errorf("acme store %s exceeds %d byte limit", path, maxAcmeStoreBytes)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return make(traefikAcmeStore), storeBlank, nil
	}
	var store traefikAcmeStore
	if err := json.Unmarshal(raw, &store); err != nil {
		return nil, storeJSON, err
	}
	if store == nil {
		store = make(traefikAcmeStore)
	}
	return store, storeJSON, nil
}

func loadAcmeStoreStrict(path string) (traefikAcmeStore, error) {
	store, _, err := loadAcmeStoreClassified(path)
	return store, err
}

func loadAcmeStore(path string) (traefikAcmeStore, error) {
	return loadAcmeStoreStrict(path)
}

func saveAcmeStore(path string, store traefikAcmeStore) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, raw, 0o600)
}

func parseDelayDuration(raw string) time.Duration {
	const maxDelay = 10 * time.Minute
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	if d, err := time.ParseDuration(raw); err == nil && d > 0 {
		if d > maxDelay {
			return maxDelay
		}
		return d
	}
	// Traefik also accepts plain integer seconds (e.g. "30")
	secs, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || secs <= 0 {
		return 0
	}
	if secs > int64(maxDelay/time.Second) {
		return maxDelay
	}
	return time.Duration(secs) * time.Second
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func combinePEM(certPEM, keyPEM []byte) []byte {
	// Normalize CRLF and strip blank lines so HAProxy Runtime API `<<\n...\n\n` heredoc
	// never truncates multi-certificate chains at an internal blank line.
	normalize := func(b []byte) string {
		s := strings.ReplaceAll(string(b), "\r\n", "\n")
		s = strings.ReplaceAll(s, "\r", "\n")
		var lines []string
		for _, line := range strings.Split(s, "\n") {
			if trimmed := strings.TrimSpace(line); trimmed != "" {
				lines = append(lines, trimmed)
			}
		}
		return strings.Join(lines, "\n")
	}
	c := normalize(certPEM)
	k := normalize(keyPEM)
	return []byte(c + "\n" + k + "\n")
}

func extractCertDNSNames(certPEM []byte) []string {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, n := range c.DNSNames {
		n = strings.ToLower(strings.TrimSpace(n))
		if n != "" && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	if len(out) == 0 && c.Subject.CommonName != "" {
		out = append(out, strings.ToLower(strings.TrimSpace(c.Subject.CommonName)))
	}
	return out
}

func collectStoredDomainNames(dom traefikDomain, certPEM []byte) []string {
	names := extractCertDNSNames(certPEM)
	if len(names) > 0 {
		return names
	}
	var out []string
	if dom.Main != "" {
		out = append(out, strings.ToLower(strings.TrimSpace(dom.Main)))
	}
	for _, s := range dom.SANs {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}
