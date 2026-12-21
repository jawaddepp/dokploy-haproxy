package accesslog

import (
	"testing"
	"time"
)

func TestParseSyslogToDokployJSON(t *testing.T) {
	sink := NewSink("127.0.0.1:0")
	raw := "<134>Dec 14 00:00:01 haproxy[42]: 172.19.0.1\t56732\t200\t1234\t0\t12\t15\t15\tGET\t/dashboard\t?tab=1\tHTTP/2.0\tapp.example.com\tMozilla/5.0\t-\tapplication/json\tapp-router-websecure-1@file\tapp-service-1@file\twebsecure\thttps\t10.0.1.15:3000\t0\tTLSv1.3\tTLS_AES_128_GCM_SHA256"

	now := time.Date(2026, 12, 14, 0, 0, 1, 0, time.UTC)
	entry, ok := sink.ParseSyslogMessage(raw, now)
	if !ok {
		t.Fatalf("failed to parse syslog message")
	}
	if entry.ClientHost != "172.19.0.1" || entry.DownstreamStatus != 200 {
		t.Fatalf("unexpected entry: %+v", entry)
	}
	if entry.RequestHost != "app.example.com" || entry.RequestPath != "/dashboard?tab=1" {
		t.Fatalf("unexpected host/path: %s %s", entry.RequestHost, entry.RequestPath)
	}
	if entry.ServiceName != "app-service-1@file" || entry.RouterName != "app-router-websecure-1@file" {
		t.Fatalf("unexpected router/service: %s / %s", entry.RouterName, entry.ServiceName)
	}
	if entry.Duration != 15_000_000 || entry.OriginDuration != 12_000_000 || entry.Overhead != 3_000_000 {
		t.Fatalf("unexpected durations: total=%d origin=%d overhead=%d", entry.Duration, entry.OriginDuration, entry.Overhead)
	}
	if entry.TLSVersion != "TLSv1.3" {
		t.Fatalf("unexpected TLSVersion: %s", entry.TLSVersion)
	}

	// Verify json(utf8s)-escaped tabs/quotes inside User-Agent do not break column parsing
	escaped := `<134>Dec 14 00:00:01 haproxy[42]: 10.0.0.1	1234	200	10	0	1	2	2	GET	/	-	HTTP/1.1	app.example.com	Bad\tAgent\"Injected	-	text/plain	r1@file	s1@file	web	http	10.0.0.2:80	0	-	-`
	entry2, ok := sink.ParseSyslogMessage(escaped, now)
	if !ok {
		t.Fatalf("failed to parse escaped syslog message")
	}
	if entry2.RequestUserAgent != "Bad\tAgent\"Injected" || entry2.RouterName != "r1@file" {
		t.Fatalf("unexpected escaped parse result: ua=%q router=%q", entry2.RequestUserAgent, entry2.RouterName)
	}

	// Verify StealthEntryPath is redacted from access logs.
	sink.SetRedactedPath("ROfiqwJvseGmtJSRxja6sz4V")
	magicRaw := "<134>Dec 14 00:00:01 haproxy[42]: 10.0.0.1\t1234\t302\t0\t0\t1\t2\t2\tGET\t/ROfiqwJvseGmtJSRxja6sz4V\t-\tHTTP/2.0\tpanel.example.com\tMozilla/5.0\t-\t-\tdokploy-ip-entry@file\tdokploy-entry-service@file\tweb\thttp\t10.0.1.5:3000\t0\t-\t-"
	entry3, ok := sink.ParseSyslogMessage(magicRaw, now)
	if !ok {
		t.Fatalf("failed to parse stealth entry syslog message")
	}
	if entry3.RequestPath != "/[REDACTED_ENTRY_GATE]" {
		t.Fatalf("expected stealth entry path to be redacted, got %q", entry3.RequestPath)
	}
}
