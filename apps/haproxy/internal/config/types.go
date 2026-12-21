package config

import (
	"fmt"
	"net/netip"
	"strings"

	"gopkg.in/yaml.v3"
)

type StaticConfig struct {
	EntryPoints           map[string]*EntryPoint          `yaml:"entryPoints" json:"entryPoints"`
	Providers             *ProvidersConfig                `yaml:"providers" json:"providers"`
	CertificatesResolvers map[string]*CertificateResolver `yaml:"certificatesResolvers" json:"certificatesResolvers"`
	AccessLog             *AccessLogConfig                `yaml:"accessLog" json:"accessLog"`
	API                   *APIConfig                      `yaml:"api" json:"api"`
	ServersTransport      *ServersTransportConfig         `yaml:"serversTransport" json:"serversTransport"`
	Log                   *LogConfig                      `yaml:"log" json:"log"`
	HAProxy               *TuningConfig                   `yaml:"haproxy" json:"haproxy"`
}

type EntryPoint struct {
	Address          string               `yaml:"address" json:"address"`
	HTTP             *EntryPointHTTP      `yaml:"http" json:"http"`
	HTTP3            *EntryPointHTTP3     `yaml:"http3" json:"http3"`
	ForwardedHeaders *ForwardedHeadersCfg `yaml:"forwardedHeaders" json:"forwardedHeaders"`
	ProxyProtocol    *ProxyProtocolCfg    `yaml:"proxyProtocol" json:"proxyProtocol"`
	Transport        *EntryPointTransport `yaml:"transport" json:"transport"`
}

type EntryPointHTTP struct {
	Redirections *EntryPointRedirections `yaml:"redirections" json:"redirections"`
	Middlewares  []string                `yaml:"middlewares" json:"middlewares"`
	TLS          *RouterTLS              `yaml:"tls" json:"tls"`
}

func (e *EntryPointHTTP) UnmarshalYAML(value *yaml.Node) error {
	type plain EntryPointHTTP
	if err := value.Decode((*plain)(e)); err != nil {
		return err
	}
	if e.TLS != nil && e.TLS.disabled {
		e.TLS = nil
	}
	return nil
}

type EntryPointRedirections struct {
	EntryPoint *RedirectionEntryPoint `yaml:"entryPoint" json:"entryPoint"`
}

type RedirectionEntryPoint struct {
	To        string `yaml:"to" json:"to"`
	Scheme    string `yaml:"scheme" json:"scheme"`
	Permanent *bool  `yaml:"permanent" json:"permanent"`
}

type EntryPointHTTP3 struct {
	AdvertisedPort int `yaml:"advertisedPort" json:"advertisedPort"`
}

type ForwardedHeadersCfg struct {
	Insecure   bool     `yaml:"insecure" json:"insecure"`
	TrustedIPs []string `yaml:"trustedIPs" json:"trustedIPs"`
}

type ProxyProtocolCfg struct {
	Insecure   bool     `yaml:"insecure" json:"insecure"`
	TrustedIPs []string `yaml:"trustedIPs" json:"trustedIPs"`
}

type EntryPointTransport struct {
	RespondingTimeouts *RespondingTimeouts `yaml:"respondingTimeouts" json:"respondingTimeouts"`
}

type RespondingTimeouts struct {
	ReadTimeout  string `yaml:"readTimeout" json:"readTimeout"`
	WriteTimeout string `yaml:"writeTimeout" json:"writeTimeout"`
	IdleTimeout  string `yaml:"idleTimeout" json:"idleTimeout"`
}

type ProvidersConfig struct {
	Docker *DockerProviderConfig `yaml:"docker" json:"docker"`
	Swarm  *SwarmProviderConfig  `yaml:"swarm" json:"swarm"`
	File   *FileProviderConfig   `yaml:"file" json:"file"`
}

type DockerProviderConfig struct {
	Endpoint         string `yaml:"endpoint" json:"endpoint"`
	ExposedByDefault *bool  `yaml:"exposedByDefault" json:"exposedByDefault"`
	Network          string `yaml:"network" json:"network"`
	DefaultRule      string `yaml:"defaultRule" json:"defaultRule"`
	Watch            *bool  `yaml:"watch" json:"watch"`
	SwarmMode        bool   `yaml:"swarmMode" json:"swarmMode"`
}

type SwarmProviderConfig struct {
	Endpoint         string `yaml:"endpoint" json:"endpoint"`
	ExposedByDefault *bool  `yaml:"exposedByDefault" json:"exposedByDefault"`
	Network          string `yaml:"network" json:"network"`
	DefaultRule      string `yaml:"defaultRule" json:"defaultRule"`
	Watch            *bool  `yaml:"watch" json:"watch"`
}

type FileProviderConfig struct {
	Directory string `yaml:"directory" json:"directory"`
	Filename  string `yaml:"filename" json:"filename"`
	Watch     *bool  `yaml:"watch" json:"watch"`
}

type CertificateResolver struct {
	ACME *ACMEConfig `yaml:"acme" json:"acme"`
}

type ACMEConfig struct {
	Email         string            `yaml:"email" json:"email"`
	CAServer      string            `yaml:"caServer" json:"caServer"`
	Storage       string            `yaml:"storage" json:"storage"`
	KeyType       string            `yaml:"keyType" json:"keyType"`
	EAB           *EABConfig        `yaml:"eab" json:"eab"`
	HTTPChallenge *HTTPChallengeCfg `yaml:"httpChallenge" json:"httpChallenge"`
	DNSChallenge  *DNSChallengeCfg  `yaml:"dnsChallenge" json:"dnsChallenge"`
	TLSChallenge  map[string]any    `yaml:"tlsChallenge" json:"tlsChallenge"`
}

type EABConfig struct {
	KID         string `yaml:"kid" json:"kid"`
	HMACEncoded string `yaml:"hmacEncoded" json:"hmacEncoded"`
}

type HTTPChallengeCfg struct {
	EntryPoint string `yaml:"entryPoint" json:"entryPoint"`
}

type DNSChallengeCfg struct {
	Provider                string   `yaml:"provider" json:"provider"`
	DelayBeforeCheck        string   `yaml:"delayBeforeCheck" json:"delayBeforeCheck"`
	Resolvers               []string `yaml:"resolvers" json:"resolvers"`
	DisablePropagationCheck bool     `yaml:"disablePropagationCheck" json:"disablePropagationCheck"`
}

type AccessLogConfig struct {
	FilePath      string `yaml:"filePath" json:"filePath"`
	Format        string `yaml:"format" json:"format"`
	BufferingSize int    `yaml:"bufferingSize" json:"bufferingSize"`
}

type APIConfig struct {
	Insecure  bool `yaml:"insecure" json:"insecure"`
	Dashboard bool `yaml:"dashboard" json:"dashboard"`
}

type ServersTransportConfig struct {
	InsecureSkipVerify bool `yaml:"insecureSkipVerify" json:"insecureSkipVerify"`
}

type LogConfig struct {
	Level  string `yaml:"level" json:"level"`
	Format string `yaml:"format" json:"format"`
}

// TuningConfig lets admins tune native HAProxy engine performance and security.
type TuningConfig struct {
	MaxConn               int      `yaml:"maxconn" json:"maxconn"`
	MaxServerConn         *int     `yaml:"maxServerConn" json:"maxServerConn"`
	EnableFloodProtection *bool    `yaml:"enableFloodProtection" json:"enableFloodProtection"`
	FloodTableSize        *int     `yaml:"floodTableSize" json:"floodTableSize"`
	MaxConnPerIP          *int     `yaml:"maxConnPerIP" json:"maxConnPerIP"`
	ConnRatePerIP         *int     `yaml:"connRatePerIP" json:"connRatePerIP"`
	HTTPReqRatePerIP      *int     `yaml:"httpReqRatePerIP" json:"httpReqRatePerIP"`
	HTTPErrRatePerIP      *int     `yaml:"httpErrRatePerIP" json:"httpErrRatePerIP"`
	TrustedProxies        []string `yaml:"trustedProxies" json:"trustedProxies"`
	CloudflareMode        *bool    `yaml:"cloudflareMode" json:"cloudflareMode"`
	CloudflareOriginLock  *bool    `yaml:"cloudflareOriginLock" json:"cloudflareOriginLock"`
	NbThread              *int     `yaml:"nbthread" json:"nbthread"`
	HTTP3                 *bool    `yaml:"http3" json:"http3"`
	DefaultBalance        string   `yaml:"defaultBalance" json:"defaultBalance"`
	TimeoutConnect        string   `yaml:"timeoutConnect" json:"timeoutConnect"`
	TimeoutClient         string   `yaml:"timeoutClient" json:"timeoutClient"`
	TimeoutServer         string   `yaml:"timeoutServer" json:"timeoutServer"`
	TimeoutTunnel         string   `yaml:"timeoutTunnel" json:"timeoutTunnel"`
	TimeoutHTTPRequest    string   `yaml:"timeoutHttpRequest" json:"timeoutHttpRequest"`
	TimeoutHTTPKeepAlive  string   `yaml:"timeoutHttpKeepAlive" json:"timeoutHttpKeepAlive"`
	TLSMinVersion         string   `yaml:"tlsMinVersion" json:"tlsMinVersion"`
	EnableCompression     *bool    `yaml:"enableCompression" json:"enableCompression"`
	EnableSecurityHeaders *bool    `yaml:"enableSecurityHeaders" json:"enableSecurityHeaders"`
	HSTSMaxAge            *int     `yaml:"hstsMaxAge" json:"hstsMaxAge"`
	CustomGlobal          []string `yaml:"customGlobal" json:"customGlobal"`
	CustomDefaults        []string `yaml:"customDefaults" json:"customDefaults"`
}

func BoolPtr(v bool) *bool { return &v }
func IntPtr(v int) *int    { return &v }

func (t TuningConfig) HTTP3Enabled() bool {
	return t.HTTP3 == nil || *t.HTTP3
}

func (t TuningConfig) CompressionEnabled() bool {
	return t.EnableCompression == nil || *t.EnableCompression
}

func (t TuningConfig) SecurityHeadersEnabled() bool {
	return t.EnableSecurityHeaders == nil || *t.EnableSecurityHeaders
}

func (t TuningConfig) CloudflareModeEnabled() bool {
	return t.CloudflareMode != nil && *t.CloudflareMode
}

func (t TuningConfig) CloudflareOriginLockEnabled() bool {
	return t.CloudflareModeEnabled() && t.CloudflareOriginLock != nil && *t.CloudflareOriginLock
}

func (t TuningConfig) EffectiveNbThread() int {
	if t.NbThread == nil || *t.NbThread < 0 {
		return 0
	}
	return *t.NbThread
}

func (t TuningConfig) EffectiveHSTSMaxAge() int {
	if t.HSTSMaxAge == nil || *t.HSTSMaxAge < 0 {
		return 0
	}
	return *t.HSTSMaxAge
}

func DefaultTuning() TuningConfig {
	return TuningConfig{
		MaxConn:               20000,
		MaxServerConn:         IntPtr(8192),
		EnableFloodProtection: BoolPtr(true),
		FloodTableSize:        IntPtr(100000),
		MaxConnPerIP:          IntPtr(1024),
		ConnRatePerIP:         IntPtr(3000),
		HTTPReqRatePerIP:      IntPtr(20000),
		HTTPErrRatePerIP:      IntPtr(2000),
		TrustedProxies:        []string{},
		CloudflareMode:        BoolPtr(false),
		CloudflareOriginLock:  BoolPtr(false),
		NbThread:              IntPtr(0),
		HTTP3:                 BoolPtr(true),
		DefaultBalance:        "leastconn",
		TimeoutConnect:        "5s",
		TimeoutClient:         "60s",
		TimeoutServer:         "60s",
		TimeoutTunnel:         "1h",
		TimeoutHTTPRequest:    "10s",
		TimeoutHTTPKeepAlive:  "10s",
		TLSMinVersion:         "TLSv1.2",
		EnableCompression:     BoolPtr(true),
		EnableSecurityHeaders: BoolPtr(true),
		HSTSMaxAge:            IntPtr(0),
	}
}

func mergeInt(base, override *int) *int {
	if override != nil {
		return IntPtr(*override)
	}
	return base
}

func (t TuningConfig) Merge(override *TuningConfig) TuningConfig {
	if override == nil {
		return t
	}
	if override.MaxConn > 0 {
		t.MaxConn = override.MaxConn
	}
	if override.EnableFloodProtection != nil {
		t.EnableFloodProtection = BoolPtr(*override.EnableFloodProtection)
	}
	// A zero ceiling disables just that check. Omission inherits the previous layer.
	t.MaxServerConn = mergeInt(t.MaxServerConn, override.MaxServerConn)
	t.FloodTableSize = mergeInt(t.FloodTableSize, override.FloodTableSize)
	t.MaxConnPerIP = mergeInt(t.MaxConnPerIP, override.MaxConnPerIP)
	t.ConnRatePerIP = mergeInt(t.ConnRatePerIP, override.ConnRatePerIP)
	t.HTTPReqRatePerIP = mergeInt(t.HTTPReqRatePerIP, override.HTTPReqRatePerIP)
	t.HTTPErrRatePerIP = mergeInt(t.HTTPErrRatePerIP, override.HTTPErrRatePerIP)
	if override.TrustedProxies != nil {
		t.TrustedProxies = append([]string{}, override.TrustedProxies...)
	}
	if override.CloudflareMode != nil {
		t.CloudflareMode = BoolPtr(*override.CloudflareMode)
	}
	if override.CloudflareOriginLock != nil {
		t.CloudflareOriginLock = BoolPtr(*override.CloudflareOriginLock)
	}
	if override.NbThread != nil && *override.NbThread >= 0 {
		t.NbThread = IntPtr(*override.NbThread)
	}
	if override.HTTP3 != nil {
		t.HTTP3 = BoolPtr(*override.HTTP3)
	}
	if override.DefaultBalance != "" {
		t.DefaultBalance = override.DefaultBalance
	}
	if override.TimeoutConnect != "" {
		t.TimeoutConnect = override.TimeoutConnect
	}
	if override.TimeoutClient != "" {
		t.TimeoutClient = override.TimeoutClient
	}
	if override.TimeoutServer != "" {
		t.TimeoutServer = override.TimeoutServer
	}
	if override.TimeoutTunnel != "" {
		t.TimeoutTunnel = override.TimeoutTunnel
	}
	if override.TimeoutHTTPRequest != "" {
		t.TimeoutHTTPRequest = override.TimeoutHTTPRequest
	}
	if override.TimeoutHTTPKeepAlive != "" {
		t.TimeoutHTTPKeepAlive = override.TimeoutHTTPKeepAlive
	}
	if override.TLSMinVersion != "" {
		t.TLSMinVersion = override.TLSMinVersion
	}
	if override.EnableCompression != nil {
		t.EnableCompression = BoolPtr(*override.EnableCompression)
	}
	if override.EnableSecurityHeaders != nil {
		t.EnableSecurityHeaders = BoolPtr(*override.EnableSecurityHeaders)
	}
	if override.HSTSMaxAge != nil && *override.HSTSMaxAge >= 0 {
		t.HSTSMaxAge = IntPtr(*override.HSTSMaxAge)
	}
	if override.CustomGlobal != nil {
		t.CustomGlobal = append([]string{}, override.CustomGlobal...)
	}
	if override.CustomDefaults != nil {
		t.CustomDefaults = append([]string{}, override.CustomDefaults...)
	}
	return t
}

func (t TuningConfig) ValidateLimits() error {
	if t.MaxConn < 0 || t.MaxConn > 1_000_000 {
		return fmt.Errorf("maxconn must be between 0 and 1000000")
	}
	if t.NbThread != nil && (*t.NbThread < 0 || *t.NbThread > 1024) {
		return fmt.Errorf("nbthread must be between 0 and 1024")
	}
	for _, field := range []struct {
		name     string
		value    *int
		min, max int
	}{
		{"maxServerConn", t.MaxServerConn, 0, 1_000_000},
		{"floodTableSize", t.FloodTableSize, 1024, 1_000_000},
		{"maxConnPerIP", t.MaxConnPerIP, 0, 1_000_000},
		{"connRatePerIP", t.ConnRatePerIP, 0, 10_000_000},
		{"httpReqRatePerIP", t.HTTPReqRatePerIP, 0, 10_000_000},
		{"httpErrRatePerIP", t.HTTPErrRatePerIP, 0, 10_000_000},
	} {
		if field.value != nil && (*field.value < field.min || *field.value > field.max) {
			return fmt.Errorf("%s must be between %d and %d", field.name, field.min, field.max)
		}
	}
	if len(t.TrustedProxies) > 256 {
		return fmt.Errorf("trustedProxies accepts at most 256 addresses or networks")
	}
	for i, peer := range t.TrustedProxies {
		peer = strings.TrimSpace(peer)
		if ip, err := netip.ParseAddr(peer); err == nil && ip.Zone() == "" {
			continue
		}
		if _, err := netip.ParsePrefix(peer); err != nil {
			return fmt.Errorf("trustedProxies[%d] must be an IPv4 or IPv6 address or CIDR", i)
		}
	}
	return nil
}

type DynamicConfig struct {
	HTTP *HTTPConfig `yaml:"http" json:"http"`
	TCP  *TCPConfig  `yaml:"tcp" json:"tcp"`
	TLS  *TLSConfig  `yaml:"tls" json:"tls"`
}

type HTTPConfig struct {
	Routers     map[string]*HTTPRouter     `yaml:"routers" json:"routers"`
	Services    map[string]*HTTPService    `yaml:"services" json:"services"`
	Middlewares map[string]*HTTPMiddleware `yaml:"middlewares" json:"middlewares"`
}

type HTTPRouter struct {
	EntryPoints []string    `yaml:"entryPoints" json:"entryPoints"`
	Rule        string      `yaml:"rule" json:"rule"`
	Priority    int         `yaml:"priority" json:"priority"`
	Middlewares []string    `yaml:"middlewares" json:"middlewares"`
	Service     string      `yaml:"service" json:"service"`
	TLS         *RouterTLS  `yaml:"tls" json:"tls"`
	Provider    string      `yaml:"-" json:"provider,omitempty"`
	HAProxy     *RouterTune `yaml:"haproxy,omitempty" json:"haproxy,omitempty"`
}

func (r *HTTPRouter) UnmarshalYAML(value *yaml.Node) error {
	type plain HTTPRouter
	if err := value.Decode((*plain)(r)); err != nil {
		return err
	}
	if r.TLS != nil && r.TLS.disabled {
		r.TLS = nil
	}
	return nil
}

type RouterTune struct {
	RateLimitRate   int    `yaml:"rateLimitRate" json:"rateLimitRate"`
	RateLimitPeriod string `yaml:"rateLimitPeriod" json:"rateLimitPeriod"`
}

type RouterTLS struct {
	Options      string      `yaml:"options" json:"options"`
	CertResolver string      `yaml:"certResolver" json:"certResolver"`
	Domains      []TLSDomain `yaml:"domains" json:"domains"`
	disabled     bool
}

func (r *RouterTLS) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		var b bool
		if err := value.Decode(&b); err == nil {
			r.disabled = !b
			return nil
		}
		if value.Tag == "!!null" || value.Value == "" {
			return nil
		}
	}
	type plain RouterTLS
	return value.Decode((*plain)(r))
}

type TLSDomain struct {
	Main string   `yaml:"main" json:"main"`
	SANs []string `yaml:"sans" json:"sans"`
}

type HTTPService struct {
	LoadBalancer *HTTPLoadBalancer `yaml:"loadBalancer" json:"loadBalancer"`
	Weighted     *HTTPWeighted     `yaml:"weighted" json:"weighted"`
	Provider     string            `yaml:"-" json:"provider,omitempty"`
	HAProxy      *ServiceTune      `yaml:"haproxy,omitempty" json:"haproxy,omitempty"`
}

type ServiceTune struct {
	Balance       string `yaml:"balance" json:"balance"`
	MaxConn       int    `yaml:"maxconn" json:"maxconn"`
	Proto         string `yaml:"proto" json:"proto"`
	TimeoutServer string `yaml:"timeoutServer" json:"timeoutServer"`
	TimeoutTunnel string `yaml:"timeoutTunnel" json:"timeoutTunnel"`
}

type HTTPLoadBalancer struct {
	Servers        []HTTPServer    `yaml:"servers" json:"servers"`
	PassHostHeader *bool           `yaml:"passHostHeader" json:"passHostHeader"`
	Sticky         *StickyConfig   `yaml:"sticky" json:"sticky"`
	HealthCheck    *HealthCheckCfg `yaml:"healthCheck" json:"healthCheck"`
}

type HTTPServer struct {
	URL    string `yaml:"url" json:"url"`
	Weight int    `yaml:"weight,omitempty" json:"weight,omitempty"`
}

type HTTPWeighted struct {
	Services []WeightedServiceRef `yaml:"services" json:"services"`
}

type WeightedServiceRef struct {
	Name   string `yaml:"name" json:"name"`
	Weight int    `yaml:"weight" json:"weight"`
}

type StickyConfig struct {
	Cookie *StickyCookie `yaml:"cookie" json:"cookie"`
}

type StickyCookie struct {
	Name     string `yaml:"name" json:"name"`
	Secure   bool   `yaml:"secure" json:"secure"`
	HTTPOnly bool   `yaml:"httpOnly" json:"httpOnly"`
	SameSite string `yaml:"sameSite" json:"sameSite"`
}

type HealthCheckCfg struct {
	Method   string            `yaml:"method" json:"method"`
	Path     string            `yaml:"path" json:"path"`
	Hostname string            `yaml:"hostname" json:"hostname"`
	Port     int               `yaml:"port" json:"port"`
	Interval string            `yaml:"interval" json:"interval"`
	Timeout  string            `yaml:"timeout" json:"timeout"`
	Headers  map[string]string `yaml:"headers" json:"headers"`
}

type HTTPMiddleware struct {
	AddPrefix        *AddPrefixMW        `yaml:"addPrefix" json:"addPrefix"`
	StripPrefix      *StripPrefixMW      `yaml:"stripPrefix" json:"stripPrefix"`
	StripPrefixRegex *StripPrefixRegexMW `yaml:"stripPrefixRegex" json:"stripPrefixRegex"`
	ReplacePath      *ReplacePathMW      `yaml:"replacePath" json:"replacePath"`
	ReplacePathRegex *ReplacePathRegexMW `yaml:"replacePathRegex" json:"replacePathRegex"`
	RedirectScheme   *RedirectSchemeMW   `yaml:"redirectScheme" json:"redirectScheme"`
	RedirectRegex    *RedirectRegexMW    `yaml:"redirectRegex" json:"redirectRegex"`
	BasicAuth        *BasicAuthMW        `yaml:"basicAuth" json:"basicAuth"`
	ForwardAuth      *ForwardAuthMW      `yaml:"forwardAuth" json:"forwardAuth"`
	Errors           *ErrorsMW           `yaml:"errors" json:"errors"`
	Headers          *HeadersMW          `yaml:"headers" json:"headers"`
	IPWhiteList      *IPAllowListMW      `yaml:"ipWhiteList" json:"ipWhiteList"`
	IPAllowList      *IPAllowListMW      `yaml:"ipAllowList" json:"ipAllowList"`
	RateLimit        *RateLimitMW        `yaml:"rateLimit" json:"rateLimit"`
	Compress         *CompressMW         `yaml:"compress" json:"compress"`
	Buffering        *BufferingMW        `yaml:"buffering" json:"buffering"`
	InFlightReq      *InFlightReqMW      `yaml:"inFlightReq" json:"inFlightReq"`
	Retry            *RetryMW            `yaml:"retry" json:"retry"`
	Chain            *ChainMW            `yaml:"chain" json:"chain"`
	Provider         string              `yaml:"-" json:"provider,omitempty"`
}

type AddPrefixMW struct {
	Prefix string `yaml:"prefix" json:"prefix"`
}

type StripPrefixMW struct {
	Prefixes []string `yaml:"prefixes" json:"prefixes"`
}

type StripPrefixRegexMW struct {
	Regex []string `yaml:"regex" json:"regex"`
}

type ReplacePathMW struct {
	Path string `yaml:"path" json:"path"`
}

type ReplacePathRegexMW struct {
	Regex       string `yaml:"regex" json:"regex"`
	Replacement string `yaml:"replacement" json:"replacement"`
}

type RedirectSchemeMW struct {
	Scheme    string `yaml:"scheme" json:"scheme"`
	Port      string `yaml:"port" json:"port"`
	Permanent bool   `yaml:"permanent" json:"permanent"`
}

type RedirectRegexMW struct {
	Regex       string `yaml:"regex" json:"regex"`
	Replacement string `yaml:"replacement" json:"replacement"`
	Permanent   bool   `yaml:"permanent" json:"permanent"`
}

type BasicAuthMW struct {
	Users        []string `yaml:"users" json:"users"`
	UsersFile    string   `yaml:"usersFile" json:"usersFile"`
	Realm        string   `yaml:"realm" json:"realm"`
	HeaderField  string   `yaml:"headerField" json:"headerField"`
	RemoveHeader bool     `yaml:"removeHeader" json:"removeHeader"`
}

type ForwardAuthMW struct {
	Address                  string          `yaml:"address" json:"address"`
	TrustForwardHeader       bool            `yaml:"trustForwardHeader" json:"trustForwardHeader"`
	AuthResponseHeaders      []string        `yaml:"authResponseHeaders" json:"authResponseHeaders"`
	AuthResponseHeadersRegex string          `yaml:"authResponseHeadersRegex" json:"authResponseHeadersRegex"`
	AuthRequestHeaders       []string        `yaml:"authRequestHeaders" json:"authRequestHeaders"`
	TLS                      *ForwardAuthTLS `yaml:"tls" json:"tls"`
}

type ForwardAuthTLS struct {
	InsecureSkipVerify bool `yaml:"insecureSkipVerify" json:"insecureSkipVerify"`
}

type ErrorsMW struct {
	Status         []string       `yaml:"status" json:"status"`
	Service        string         `yaml:"service" json:"service"`
	Query          string         `yaml:"query" json:"query"`
	StatusRewrites map[string]int `yaml:"statusRewrites" json:"statusRewrites"`
}

type HeadersMW struct {
	CustomRequestHeaders              map[string]string `yaml:"customRequestHeaders" json:"customRequestHeaders"`
	CustomResponseHeaders             map[string]string `yaml:"customResponseHeaders" json:"customResponseHeaders"`
	AccessControlAllowCredentials     bool              `yaml:"accessControlAllowCredentials" json:"accessControlAllowCredentials"`
	AccessControlAllowHeaders         []string          `yaml:"accessControlAllowHeaders" json:"accessControlAllowHeaders"`
	AccessControlAllowMethods         []string          `yaml:"accessControlAllowMethods" json:"accessControlAllowMethods"`
	AccessControlAllowOriginList      []string          `yaml:"accessControlAllowOriginList" json:"accessControlAllowOriginList"`
	AccessControlAllowOriginListRegex []string          `yaml:"accessControlAllowOriginListRegex" json:"accessControlAllowOriginListRegex"`
	AccessControlExposeHeaders        []string          `yaml:"accessControlExposeHeaders" json:"accessControlExposeHeaders"`
	AccessControlMaxAge               int               `yaml:"accessControlMaxAge" json:"accessControlMaxAge"`
	AddVaryHeader                     bool              `yaml:"addVaryHeader" json:"addVaryHeader"`
	SSLRedirect                       bool              `yaml:"sslRedirect" json:"sslRedirect"`
	SSLTemporaryRedirect              bool              `yaml:"sslTemporaryRedirect" json:"sslTemporaryRedirect"`
	SSLHost                           string            `yaml:"sslHost" json:"sslHost"`
	STSSeconds                        int               `yaml:"stsSeconds" json:"stsSeconds"`
	STSIncludeSubdomains              bool              `yaml:"stsIncludeSubdomains" json:"stsIncludeSubdomains"`
	STSPreload                        bool              `yaml:"stsPreload" json:"stsPreload"`
	FrameDeny                         bool              `yaml:"frameDeny" json:"frameDeny"`
	CustomFrameOptionsValue           string            `yaml:"customFrameOptionsValue" json:"customFrameOptionsValue"`
	ContentTypeNosniff                bool              `yaml:"contentTypeNosniff" json:"contentTypeNosniff"`
	BrowserXSSFilter                  bool              `yaml:"browserXssFilter" json:"browserXssFilter"`
	ReferrerPolicy                    string            `yaml:"referrerPolicy" json:"referrerPolicy"`
	PermissionsPolicy                 string            `yaml:"permissionsPolicy" json:"permissionsPolicy"`
	ContentSecurityPolicy             string            `yaml:"contentSecurityPolicy" json:"contentSecurityPolicy"`
}

type IPAllowListMW struct {
	SourceRange []string    `yaml:"sourceRange" json:"sourceRange"`
	IPStrategy  *IPStrategy `yaml:"ipStrategy" json:"ipStrategy"`
}

type IPStrategy struct {
	Depth       int      `yaml:"depth" json:"depth"`
	ExcludedIPs []string `yaml:"excludedIPs" json:"excludedIPs"`
}

type RateLimitMW struct {
	Average int    `yaml:"average" json:"average"`
	Period  string `yaml:"period" json:"period"`
	Burst   int    `yaml:"burst" json:"burst"`
}

type CompressMW struct {
	ExcludedContentTypes []string `yaml:"excludedContentTypes" json:"excludedContentTypes"`
	MinResponseBodyBytes int      `yaml:"minResponseBodyBytes" json:"minResponseBodyBytes"`
}

type BufferingMW struct {
	MaxRequestBodyBytes int64 `yaml:"maxRequestBodyBytes" json:"maxRequestBodyBytes"`
}

type InFlightReqMW struct {
	Amount int `yaml:"amount" json:"amount"`
}

type RetryMW struct {
	Attempts        int    `yaml:"attempts" json:"attempts"`
	InitialInterval string `yaml:"initialInterval" json:"initialInterval"`
}

type ChainMW struct {
	Middlewares []string `yaml:"middlewares" json:"middlewares"`
}

type TCPConfig struct {
	Routers  map[string]*TCPRouter  `yaml:"routers" json:"routers"`
	Services map[string]*TCPService `yaml:"services" json:"services"`
}

type TCPRouter struct {
	EntryPoints []string      `yaml:"entryPoints" json:"entryPoints"`
	Rule        string        `yaml:"rule" json:"rule"`
	Priority    int           `yaml:"priority" json:"priority"`
	Service     string        `yaml:"service" json:"service"`
	TLS         *TCPRouterTLS `yaml:"tls" json:"tls"`
	Provider    string        `yaml:"-" json:"provider,omitempty"`
}

func (r *TCPRouter) UnmarshalYAML(value *yaml.Node) error {
	type plain TCPRouter
	if err := value.Decode((*plain)(r)); err != nil {
		return err
	}
	if r.TLS != nil && r.TLS.disabled {
		r.TLS = nil
	}
	return nil
}

type TCPRouterTLS struct {
	Passthrough  bool        `yaml:"passthrough" json:"passthrough"`
	CertResolver string      `yaml:"certResolver" json:"certResolver"`
	Domains      []TLSDomain `yaml:"domains" json:"domains"`
	disabled     bool
}

func (r *TCPRouterTLS) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		var b bool
		if err := value.Decode(&b); err == nil {
			r.disabled = !b
			return nil
		}
		if value.Tag == "!!null" || value.Value == "" {
			return nil
		}
	}
	type plain TCPRouterTLS
	return value.Decode((*plain)(r))
}

type TCPService struct {
	LoadBalancer *TCPLoadBalancer `yaml:"loadBalancer" json:"loadBalancer"`
	Provider     string           `yaml:"-" json:"provider,omitempty"`
}

type TCPLoadBalancer struct {
	Servers []TCPServer `yaml:"servers" json:"servers"`
}

type TCPServer struct {
	Address string `yaml:"address" json:"address"`
}

type TLSConfig struct {
	Certificates []TLSCertificateRef  `yaml:"certificates" json:"certificates"`
	Stores       map[string]*TLSStore `yaml:"stores" json:"stores"`
}

type TLSCertificateRef struct {
	CertFile string   `yaml:"certFile" json:"certFile"`
	KeyFile  string   `yaml:"keyFile" json:"keyFile"`
	Stores   []string `yaml:"stores" json:"stores"`
}

type TLSStore struct {
	DefaultCertificate   *TLSCertificateRef    `yaml:"defaultCertificate" json:"defaultCertificate"`
	DefaultGeneratedCert *DefaultGeneratedCert `yaml:"defaultGeneratedCert" json:"defaultGeneratedCert"`
}

type DefaultGeneratedCert struct {
	Resolver string     `yaml:"resolver" json:"resolver"`
	Domain   *TLSDomain `yaml:"domain" json:"domain"`
}
