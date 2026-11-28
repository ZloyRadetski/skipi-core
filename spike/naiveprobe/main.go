// Spike probe: NaiveProxy through cronet-go (purego) against a local sing-box naive inbound.
// Emits GitHub annotations for every result.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/cronet-go"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var (
	osName  = runtime.GOOS + "-" + runtime.GOARCH
	failed  atomic.Bool
	oriAddr = "127.0.0.1:18080"
)

func notice(check, value string) {
	fmt.Printf("RESULT %s %s = %s\n", osName, check, value)
	fmt.Printf("::notice title=%s-%s::%s\n", osName, check, value)
}

func fail(check, value string) {
	failed.Store(true)
	value = strings.ReplaceAll(value, "\n", " ")
	fmt.Printf("FAIL %s %s = %s\n", osName, check, value)
	fmt.Printf("::error title=%s-%s::%s\n", osName, check, value)
}

type dialer struct{}

func (dialer) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	var nd net.Dialer
	target := dest.String()
	if dest.IsFqdn() {
		target = net.JoinHostPort("127.0.0.1", fmt.Sprint(dest.Port))
	}
	return nd.DialContext(ctx, network, target)
}

func (dialer) ListenPacket(ctx context.Context, dest M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}

var _ N.Dialer = dialer{}

// The tunnel needs no name resolution: the dialer maps every name to loopback.
func resolve(ctx context.Context, req *dns.Msg) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Rcode = dns.RcodeNameError
	return resp
}

func rssMB() float64 {
	if runtime.GOOS == "windows" {
		out, err := exec.Command("powershell", "-NoProfile", "-Command", fmt.Sprintf("(Get-Process -Id %d).WorkingSet64", os.Getpid())).Output()
		if err != nil {
			return -1
		}
		var b float64
		fmt.Sscanf(strings.TrimSpace(string(out)), "%f", &b)
		return b / 1048576
	}
	out, err := exec.Command("ps", "-o", "rss=", "-p", fmt.Sprint(os.Getpid())).Output()
	if err != nil {
		return -1
	}
	var kb float64
	fmt.Sscanf(strings.TrimSpace(string(out)), "%f", &kb)
	return kb / 1024
}

func newClient(server, name, user, pass string, ca []byte, quic bool) (*cronet.NaiveClient, error) {
	return cronet.NewNaiveClient(cronet.NaiveClientOptions{
		ServerAddress:           M.ParseSocksaddr(server),
		ServerName:              name,
		Username:                user,
		Password:                pass,
		TrustedRootCertificates: string(ca),
		Dialer:                  dialer{},
		DNSResolver:             resolve,
		QUIC:                    quic,
	})
}

func fetch(c *cronet.NaiveClient, path string) (string, error) {
	hc := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, n, a string) (net.Conn, error) {
			return c.DialContext(ctx, n, M.ParseSocksaddr(a))
		}}}
	r, err := hc.Get("http://" + oriAddr + path)
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return string(b), nil
}

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func main() {
	server := flag.String("server", env("NAIVE_SERVER", "127.0.0.1:18443"), "naive server host:port")
	mode := flag.String("mode", env("NAIVE_MODE", "h2"), "h2|quic")
	lib := flag.String("lib", env("CRONET_LIB", ""), "path to libcronet (.so/.dylib/.dll)")
	ca := flag.String("ca", env("NAIVE_CA", "ca.pem"), "CA pem")
	name := flag.String("name", "naive.example.com", "TLS server name")
	user := flag.String("user", "u1", "")
	pass := flag.String("pass", "p1", "")
	n := flag.Int("n", 50, "concurrent streams")
	gen := flag.String("gencert", "", "write a throwaway CA and server certificate into this directory and exit")
	flag.Parse()
	if *gen != "" {
		if err := genCert(*gen); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	quic := *mode == "quic"
	osName += "-" + *mode

	if *lib != "" {
		st, err := os.Stat(*lib)
		if err != nil {
			fail("libcronet", err.Error())
			os.Exit(1)
		}
		notice("libcronet-size", fmt.Sprintf("%d bytes", st.Size()))
		dir := filepath.Dir(*lib)
		// The cronet-go loader searches the exe dir, LD_LIBRARY_PATH and DYLD_LIBRARY_PATH (PATH on Windows).
		for _, k := range []string{"LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "PATH"} {
			os.Setenv(k, dir+string(os.PathListSeparator)+os.Getenv(k))
		}
	}
	caPEM, err := os.ReadFile(*ca)
	if err != nil {
		fail("ca", err.Error())
		os.Exit(1)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/hello", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello-from-origin") })
	l, err := net.Listen("tcp", oriAddr)
	if err != nil {
		fail("origin", err.Error())
		os.Exit(1)
	}
	go http.Serve(l, mux)

	notice("rss-before", fmt.Sprintf("%.1f MB", rssMB()))
	t0 := time.Now()
	c, err := newClient(*server, *name, *user, *pass, caPEM, quic)
	if err != nil {
		fail("new-client", err.Error())
		os.Exit(1)
	}
	notice("cold-load-newclient", time.Since(t0).String())
	t0 = time.Now()
	if err := c.Start(); err != nil {
		// Custom trusted roots may be unsupported by a given libcronet build; retry with the system store
		// (the workflow installs the CA there on macOS).
		notice("ca-pem-start-error", err.Error()+fmt.Sprintf(" (pem %d bytes)", len(caPEM)))
		c.Close()
		caPEM = nil
		c, err = newClient(*server, *name, *user, *pass, caPEM, quic)
		if err == nil {
			err = c.Start()
		}
		if err != nil {
			fail("start", err.Error())
			os.Exit(1)
		}
		notice("ca-fallback", "system trust store used instead of TrustedRootCertificates")
	}
	notice("start", time.Since(t0).String())

	t0 = time.Now()
	body, err := fetch(c, "/hello")
	if err != nil || body != "hello-from-origin" {
		fail("fetch", fmt.Sprintf("body=%q err=%v", body, err))
	} else {
		notice("fetch", "OK in "+time.Since(t0).String())
	}

	var wg sync.WaitGroup
	var ok atomic.Int64
	var firstErr atomic.Value
	t0 = time.Now()
	for i := 0; i < *n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b, err := fetch(c, "/hello")
			if err != nil || b != "hello-from-origin" {
				firstErr.CompareAndSwap(nil, fmt.Sprintf("body=%q err=%v", b, err))
				return
			}
			ok.Add(1)
		}()
	}
	wg.Wait()
	if int(ok.Load()) != *n {
		fail("concurrent", fmt.Sprintf("%d/%d ok, first error: %v", ok.Load(), *n, firstErr.Load()))
	} else {
		notice("concurrent", fmt.Sprintf("%d/%d ok in %v", ok.Load(), *n, time.Since(t0)))
	}
	notice("rss-after", fmt.Sprintf("%.1f MB", rssMB()))
	c.Close()

	// A wrong password must not give a working tunnel (the server answers 407).
	bad, err := newClient(*server, *name, *user, "wrong-password", caPEM, quic)
	if err == nil {
		err = bad.Start()
	}
	if err != nil {
		fail("wrong-password", "client setup: "+err.Error())
	} else {
		b, ferr := fetch(bad, "/hello")
		if ferr == nil && b == "hello-from-origin" {
			fail("wrong-password", "tunnel worked with a wrong password")
		} else {
			notice("wrong-password", fmt.Sprintf("rejected: %v", ferr))
		}
		bad.Close()
	}
	if failed.Load() {
		os.Exit(1)
	}
}
