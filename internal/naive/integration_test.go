// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

//go:build with_purego

package naive

// An end-to-end test against a real NaiveProxy server (sing-box) and the real libcronet. It needs:
//
//	SKIPI_NAIVE_IT=1             switches it on
//	SKIPI_CRONET_LIBRARY=<path>  the libcronet built from the cronet-go commit pinned in go.mod
//	SKIPI_NAIVE_SINGBOX=<path>   a sing-box with the naive inbound (1.14 or later)
//
// Everything stays on 127.0.0.1; the only names are the reserved naive.example.com (the TLS name and, through the
// config's DNS hosts, the address of the server) and 127.0.0.1.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	cronet "github.com/sagernet/cronet-go"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	coreserial "github.com/xtls/xray-core/infra/conf/serial"

	"github.com/ZloyRadetski/skipi-core/internal/probe"
)

const serverName = "naive.example.com"

func requireIntegration(t *testing.T) (singBox string) {
	t.Helper()
	if os.Getenv("SKIPI_NAIVE_IT") != "1" {
		t.Skip("set SKIPI_NAIVE_IT=1 (with SKIPI_CRONET_LIBRARY and SKIPI_NAIVE_SINGBOX) to run the NaiveProxy integration test")
	}
	if os.Getenv(envLibrary) == "" {
		t.Fatalf("%s is not set", envLibrary)
	}
	singBox = os.Getenv("SKIPI_NAIVE_SINGBOX")
	if singBox == "" {
		t.Fatal("SKIPI_NAIVE_SINGBOX is not set")
	}
	return singBox
}

// naiveServer is a sing-box with a naive inbound on a port of 127.0.0.1 (TCP for HTTP/2, UDP for HTTP/3).
type naiveServer struct {
	port   int
	caPEM  string
	stderr *lockedBuffer
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// writeCertificates makes a CA and a server certificate for naive.example.com, valid for the test only.
func writeCertificates(t *testing.T, dir string) (caPEM, certPath, keyPath string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "skipi naive test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: serverName}, DNSNames: []string{serverName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	caPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	certPath, keyPath = filepath.Join(dir, "server.pem"), filepath.Join(dir, "server.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return caPEM, certPath, keyPath
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func startNaiveServer(t *testing.T, singBox string) *naiveServer {
	t.Helper()
	dir := t.TempDir()
	caPEM, certPath, keyPath := writeCertificates(t, dir)
	port := freePort(t)
	config := map[string]any{
		"log": map[string]any{"level": "warn"},
		"inbounds": []any{map[string]any{
			"type": "naive", "tag": "naive-in", "listen": "127.0.0.1", "listen_port": port,
			"users": []any{map[string]any{"username": "u1", "password": "p1"}},
			"tls":   map[string]any{"enabled": true, "server_name": serverName, "certificate_path": certPath, "key_path": keyPath},
		}},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
	}
	text, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "server.json")
	if err := os.WriteFile(configPath, text, 0o600); err != nil {
		t.Fatal(err)
	}
	stderr := &lockedBuffer{}
	cmd := exec.Command(singBox, "run", "-c", configPath)
	cmd.Stdout, cmd.Stderr = stderr, stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sing-box: %v", err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-exited
		if t.Failed() {
			t.Logf("sing-box output:\n%s", stderr.String())
		}
	})
	deadline := time.Now().Add(20 * time.Second)
	for {
		select {
		case <-exited:
			t.Fatalf("sing-box exited early:\n%s", stderr.String())
		default:
		}
		if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second); err == nil {
			_ = c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("sing-box did not listen on %d:\n%s", port, stderr.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	return &naiveServer{port: port, caPEM: caPEM, stderr: stderr}
}

// startOrigin is the web server the traffic is for.
func startOrigin(t *testing.T) string {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/hello", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "hello-from-origin") })
	mux.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) {
		const size = 16 << 20
		w.Header().Set("Content-Length", fmt.Sprint(size))
		chunk := make([]byte, 1<<20)
		for i := range chunk {
			chunk[i] = byte(i)
		}
		for range size >> 20 {
			_, _ = w.Write(chunk)
		}
	})
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) { _, _ = io.Copy(w, r.Body) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

// recordingFactory runs the real factory and keeps the clients it makes and what its dialer returns.
type recordingFactory struct {
	mu      sync.Mutex
	clients []*cronet.NaiveClient
	conns   []net.Conn
}

func (r *recordingFactory) start(spec engineSpec) (client, error) {
	spec.Dialer = &recordingDialer{Dialer: spec.Dialer, rec: r}
	c, err := platformFactory(spec)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.clients = append(r.clients, c.(*cronet.NaiveClient))
	r.mu.Unlock()
	return c, nil
}

type recordingDialer struct {
	N.Dialer
	rec *recordingFactory
}

func (d *recordingDialer) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, dest)
	if err == nil {
		d.rec.mu.Lock()
		d.rec.conns = append(d.rec.conns, conn)
		d.rec.mu.Unlock()
	}
	return conn, err
}

// useRealEngine makes the pool's factory the real one, trusting the test CA, with its own pool.
func useRealEngine(t *testing.T, caPEM string) *recordingFactory {
	t.Helper()
	rec := &recordingFactory{}
	prevFactory, prevRoots := factory, trustedRoots
	factory, trustedRoots = rec.start, caPEM
	swapPool(t, newPool())
	t.Cleanup(func() { factory, trustedRoots = prevFactory, prevRoots })
	return rec
}

func xrayConfig(port int, quic bool, pass string) string {
	return fmt.Sprintf(`{
		"log": {"loglevel": "warning"},
		"dns": {"hosts": {%q: "127.0.0.1"}},
		"outbounds": [{
			"tag": "naive", "protocol": "naive",
			"settings": {"address": %q, "port": %d, "user": "u1", "pass": %q, "quic": %v}
		}]
	}`, serverName, serverName, port, pass, quic)
}

func startXray(t *testing.T, config string) *core.Instance {
	t.Helper()
	cfg, err := coreserial.LoadJSONConfig(strings.NewReader(config))
	if err != nil {
		t.Fatal(err)
	}
	inst, err := core.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inst.Close() })
	return inst
}

func httpClient(inst *core.Instance) *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				dest, err := xnet.ParseDestination(network + ":" + addr)
				if err != nil {
					return nil, err
				}
				return core.Dial(ctx, inst, dest)
			},
		},
	}
}

func get(t *testing.T, c *http.Client, url string) []byte {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s: %v", url, err)
	}
	return body
}

func TestIntegrationFetchThroughNaive(t *testing.T) {
	singBox := requireIntegration(t)
	server := startNaiveServer(t, singBox)
	origin := startOrigin(t)

	for _, tc := range []struct {
		name string
		quic bool
	}{{"http2", false}, {"http3", true}} {
		t.Run(tc.name, func(t *testing.T) {
			rec := useRealEngine(t, server.caPEM)
			inst := startXray(t, xrayConfig(server.port, tc.quic, "p1"))
			c := httpClient(inst)

			if got := string(get(t, c, "http://"+origin+"/hello")); got != "hello-from-origin" {
				t.Fatalf("body = %q", got)
			}
			big := get(t, c, "http://"+origin+"/big")
			if len(big) != 16<<20 {
				t.Fatalf("downloaded %d bytes, want %d", len(big), 16<<20)
			}
			for i := 0; i < len(big); i += 4099 {
				if big[i] != byte(i) {
					t.Fatalf("byte %d = %d, want %d: the payload was damaged", i, big[i], byte(i))
				}
			}
			payload := strings.Repeat("0123456789abcdef", 1<<16) // 1 MiB up and back
			resp, err := c.Post("http://"+origin+"/echo", "application/octet-stream", strings.NewReader(payload))
			if err != nil {
				t.Fatal(err)
			}
			echoed, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || string(echoed) != payload {
				t.Fatalf("echo: %d bytes back, err %v", len(echoed), err)
			}

			rec.mu.Lock()
			defer rec.mu.Unlock()
			if len(rec.clients) != 1 {
				t.Fatalf("engines = %d, want one shared by every request", len(rec.clients))
			}
			if len(rec.conns) == 0 {
				t.Fatal("the engine opened no socket through our dialer")
			}
			for _, conn := range rec.conns {
				if tc.quic {
					if udp, ok := N.CastReader[*net.UDPConn](conn); !ok || udp == nil {
						t.Fatalf("QUIC socket is %T: cronet would relay it instead of taking the descriptor", conn)
					}
				} else if _, ok := conn.(*net.TCPConn); !ok {
					t.Fatalf("TCP socket is %T: cronet would relay it instead of taking the descriptor", conn)
				}
			}
		})
	}
}

func TestIntegrationWrongPasswordFailsCleanly(t *testing.T) {
	singBox := requireIntegration(t)
	server := startNaiveServer(t, singBox)
	origin := startOrigin(t)
	for _, quic := range []bool{false, true} {
		t.Run(fmt.Sprintf("quic=%v", quic), func(t *testing.T) {
			useRealEngine(t, server.caPEM)
			inst := startXray(t, xrayConfig(server.port, quic, "wrong"))
			c := httpClient(inst)
			c.Timeout = 20 * time.Second
			start := time.Now()
			resp, err := c.Get("http://" + origin + "/hello")
			if err == nil {
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				t.Fatalf("a wrong password reached the origin: %d %q", resp.StatusCode, body)
			}
			if time.Since(start) > 15*time.Second {
				t.Fatalf("the failure took %v: it should be prompt", time.Since(start))
			}
			t.Logf("wrong password: %v", err)
		})
	}
}

func TestIntegrationMeasureOutboundDelay(t *testing.T) {
	singBox := requireIntegration(t)
	server := startNaiveServer(t, singBox)
	origin := startOrigin(t)
	rec := useRealEngine(t, server.caPEM)

	// The probe's instance has no DNS app of its own, so the server is given by address and the TLS name by serverName.
	config := fmt.Sprintf(`{"outbounds": [{"tag": "naive", "protocol": "naive",
		"settings": {"address": "127.0.0.1", "port": %d, "user": "u1", "pass": "p1", "serverName": %q}}]}`, server.port, serverName)
	delay, err := probe.Delay(config, "http://"+origin+"/hello")
	if err != nil {
		t.Fatalf("MeasureOutboundDelay: %v", err)
	}
	if delay < 0 {
		t.Fatalf("delay = %d", delay)
	}
	t.Logf("delay through naive: %d ms", delay)

	bad := strings.Replace(config, `"p1"`, `"nope"`, 1)
	if delay, err := probe.Delay(bad, "http://"+origin+"/hello"); err == nil && delay >= 0 {
		t.Fatalf("a wrong password measured %d ms", delay)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.clients) != 2 {
		t.Fatalf("engines = %d, want one per distinct config", len(rec.clients))
	}
}

// DNS-over-HTTPS must stay off: the engine's lookups belong to Xray's DNS. NetLog records what the engine did.
func TestIntegrationEngineDoesNotUseDoH(t *testing.T) {
	singBox := requireIntegration(t)
	server := startNaiveServer(t, singBox)
	origin := startOrigin(t)
	rec := useRealEngine(t, server.caPEM)
	inst := startXray(t, xrayConfig(server.port, false, "p1"))
	c := httpClient(inst)
	_ = get(t, c, "http://"+origin+"/hello")

	rec.mu.Lock()
	engine := rec.clients[0].Engine()
	rec.mu.Unlock()
	logPath := filepath.Join(t.TempDir(), "netlog.json")
	if !engine.StartNetLogToFile(logPath, true) {
		t.Fatal("NetLog did not start")
	}
	_ = get(t, c, "http://"+origin+"/hello")
	engine.StopNetLog()

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	var netlog struct {
		Constants struct {
			LogEventTypes map[string]int `json:"logEventTypes"`
		} `json:"constants"`
		Events []struct {
			Type int `json:"type"`
		} `json:"events"`
	}
	if err := json.Unmarshal(raw, &netlog); err != nil {
		t.Fatalf("NetLog is not JSON: %v", err)
	}
	names := map[int]string{}
	for name, id := range netlog.Constants.LogEventTypes {
		names[id] = name
	}
	if len(netlog.Events) == 0 {
		t.Fatal("NetLog recorded nothing")
	}
	for _, event := range netlog.Events {
		switch name := names[event.Type]; name {
		case "DOH_URL_REQUEST", "DNS_TRANSACTION_HTTPS_ATTEMPT", "DNS_OVER_HTTPS":
			t.Fatalf("the engine used DNS-over-HTTPS (%s)", name)
		}
	}
}
