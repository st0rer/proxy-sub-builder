package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/include"
	boxLog "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	singJson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type InputNode struct {
	Tag      string          `json:"tag"`
	Link     string          `json:"link"`
	Proto    string          `json:"proto"`
	Outbound json.RawMessage `json:"outbound"`
}

type InputPayload struct {
	Nodes []InputNode `json:"nodes"`
}

type ProbeResult struct {
	Tag           string  `json:"tag"`
	Link          string  `json:"link"`
	Proto         string  `json:"proto"`
	Alive         bool    `json:"alive"`
	Delay         int     `json:"delay"`
	SpeedMBps     float64 `json:"speed_MBps"`
	SpeedMeasured bool    `json:"speed_measured"`
	IP            string  `json:"ip,omitempty"`
	CC            string  `json:"cc,omitempty"`
	Gemini        string  `json:"gemini,omitempty"`
	AG            string  `json:"ag,omitempty"`
	GCountry      string  `json:"gcountry,omitempty"`
	YtMs          int     `json:"yt_ms,omitempty"`
	YTMediaOK     bool    `json:"yt_media_ok,omitempty"`
	UDPOK         bool    `json:"udp_ok,omitempty"`
	TgOK          bool    `json:"tg_ok,omitempty"`
	RtOK          bool    `json:"rt_ok,omitempty"`
	TlsMITM       bool    `json:"tls_mitm,omitempty"`
	HighPortOK    bool    `json:"high_port"`
	Stage         string  `json:"stage,omitempty"`
	Reason        string  `json:"reason,omitempty"`
	BytesUsed     int64   `json:"bytes_used,omitempty"`
}

type activeNode struct {
	node     InputNode
	outbound adapter.Outbound
	scope    *adapter.Scope
}

const browserUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

func setBrowserHeaders(req *http.Request) {
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", browserUA)
	}
	if req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", "*/*")
	}
}

func makeClient(ctxBase context.Context, ob adapter.Outbound, timeout time.Duration, bytesCounter *atomic.Int64) *http.Client {
	tr := &http.Transport{
		DisableKeepAlives:     false,
		MaxIdleConns:          4,
		IdleConnTimeout:       15 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dest := M.ParseSocksaddr(addr)
			if !dest.IsValid() {
				return nil, fmt.Errorf("invalid destination: %s", addr)
			}
			conn, err := dialWithCtx(ctx, ob, network, dest)
			if err != nil {
				return nil, err
			}
			if bytesCounter != nil {
				return &countedConn{Conn: conn, n: bytesCounter}, nil
			}
			return conn, nil
		},
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout + 3*time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func dialWithCtx(ctx context.Context, d N.Dialer, network string, dest M.Socksaddr) (net.Conn, error) {
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := d.DialContext(ctx, network, dest)
		ch <- res{c, err}
	}()
	select {
	case <-ctx.Done():
		go func() {
			r := <-ch
			if r.c != nil {
				_ = r.c.Close()
			}
		}()
		return nil, ctx.Err()
	case r := <-ch:
		return r.c, r.err
	}
}

type countedConn struct {
	net.Conn
	n *atomic.Int64
}

func (c *countedConn) Read(p []byte) (int, error) {
	k, err := c.Conn.Read(p)
	if k > 0 {
		c.n.Add(int64(k))
	}
	return k, err
}

func (c *countedConn) Write(p []byte) (int, error) {
	k, err := c.Conn.Write(p)
	if k > 0 {
		c.n.Add(int64(k))
	}
	return k, err
}

func initOutbound(baseCtx context.Context, b *box.Box, reg adapter.OutboundRegistry, lf boxLog.Factory, n InputNode) (*activeNode, error) {
	obOpt, err := singJson.UnmarshalExtendedContext[option.Outbound](baseCtx, n.Outbound)
	if err != nil {
		return nil, fmt.Errorf("json: %w", err)
	}
	logger := lf.NewLogger("probe/" + n.Tag)
	ob, err := reg.CreateOutbound(baseCtx, b.Router(), logger, n.Tag, obOpt.Type, obOpt.Options)
	if err != nil {
		return nil, fmt.Errorf("create: %w", err)
	}
	scope := adapter.NewScope(baseCtx, logger)
	if lc, ok := ob.(adapter.Lifecycle); ok {
		stages := []adapter.StartStage{
			adapter.StartStateInitialize,
			adapter.StartStateStart,
			adapter.StartStatePostStart,
			adapter.StartStateStarted,
		}
		for _, st := range stages {
			if err := scope.Start(n.Tag, lc, st); err != nil {
				_ = scope.Close()
				return nil, fmt.Errorf("start(%s): %w", st.String(), err)
			}
		}
	}
	return &activeNode{node: n, outbound: ob, scope: scope}, nil
}

type countedDialer struct {
	N.Dialer
	n *atomic.Int64
}

func (d countedDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := dialWithCtx(ctx, d.Dialer, network, destination)
	if err != nil {
		return nil, err
	}
	if d.n != nil {
		return &countedConn{Conn: conn, n: d.n}, nil
	}
	return conn, nil
}

func urlTestWithCtx(ctx context.Context, u string, ob N.Dialer) (uint16, error) {
	type res struct {
		d   uint16
		err error
	}
	ch := make(chan res, 1)
	go func() {
		d, err := urltest.URLTest(ctx, u, ob)
		ch <- res{d, err}
	}()
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case r := <-ch:
		return r.d, r.err
	}
}

func probe204(ctx context.Context, ob N.Dialer, client *http.Client, testURLs []string, timeout time.Duration, check16k bool) (int, string, string) {
	// Concurrent race across 204 URLs so dead nodes fail in 1x timeout instead of N*timeout.
	var bodyURLs, url204s []string
	for _, u := range testURLs {
		if strings.Contains(u, "bytes=") {
			bodyURLs = append(bodyURLs, u)
		} else {
			url204s = append(url204s, u)
		}
	}

	lastErr := "timeout"
	if len(url204s) > 0 {
		type raceRes struct {
			delay int
			label string
			err   string
		}
		rctx, rcancel := context.WithTimeout(ctx, timeout)
		ch := make(chan raceRes, len(url204s))
		for _, u := range url204s {
			u := u
			go func() {
				d, err := urlTestWithCtx(rctx, u, ob)
				if err == nil && d > 0 {
					lbl := "gstatic"
					if strings.Contains(u, "cloudflare") {
						lbl = "cp-cf"
					} else if strings.HasPrefix(u, "http://connectivitycheck") {
						lbl = "gstatic-http"
					}
					ch <- raceRes{delay: int(d), label: lbl}
					return
				}
				eStr := "timeout"
				if err != nil {
					eStr = err.Error()
				}
				ch <- raceRes{err: eStr}
			}()
		}
		for range url204s {
			r := <-ch
			if r.delay > 0 {
				rcancel()
				return r.delay, r.label, ""
			}
			if r.err != "" {
				lastErr = r.err
			}
		}
		rcancel()
	}

	for _, u := range bodyURLs {
		t0 := time.Now()
		cctx, cancel := context.WithTimeout(ctx, timeout)
		req, _ := http.NewRequestWithContext(cctx, http.MethodGet, u, nil)
		setBrowserHeaders(req)
		if check16k && strings.Contains(u, "cachefly") {
			req.Header.Set("Range", "bytes=0-16383")
		}
		type httpOut struct {
			code int
			n    int64
			err  error
		}
		hch := make(chan httpOut, 1)
		go func() {
			resp, err := client.Do(req)
			if err != nil {
				hch <- httpOut{err: err}
				return
			}
			n, rerr := io.Copy(io.Discard, io.LimitReader(resp.Body, 32768))
			resp.Body.Close()
			hch <- httpOut{code: resp.StatusCode, n: n, err: rerr}
		}()
		select {
		case <-cctx.Done():
			cancel()
			lastErr = "timeout"
		case res := <-hch:
			cancel()
			if res.err == nil {
				if (res.code == 200 || res.code == 206) && (!check16k || res.n >= 15000) {
					return int(time.Since(t0).Milliseconds()), "body16k", ""
				}
				if res.code == 200 && res.n < 15000 {
					lastErr = "http-short"
				} else {
					lastErr = fmt.Sprintf("http-%d", res.code)
				}
			} else {
				lastErr = res.err.Error()
			}
		}
	}
	return 0, "", shortenErr(lastErr)
}

func shortenErr(s string) string {
	if len(s) > 80 {
		return s[:80]
	}
	return s
}

func fetchCFTrace(ctx context.Context, client *http.Client, timeout time.Duration) (string, string) {
	for _, u := range []string{"https://speed.cloudflare.com/cdn-cgi/trace", "http://cp.cloudflare.com/cdn-cgi/trace", "https://1.1.1.1/cdn-cgi/trace"} {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		req, _ := http.NewRequestWithContext(cctx, http.MethodGet, u, nil)
		setBrowserHeaders(req)
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		cancel()
		if resp.StatusCode != 200 {
			continue
		}
		var ip, cc string
		sc := bufio.NewScanner(bytes.NewReader(body))
		for sc.Scan() {
			ln := sc.Text()
			if strings.HasPrefix(ln, "ip=") {
				ip = strings.TrimSpace(strings.TrimPrefix(ln, "ip="))
			} else if strings.HasPrefix(ln, "loc=") {
				cc = strings.ToUpper(strings.TrimSpace(strings.TrimPrefix(ln, "loc=")))
			}
		}
		if ip != "" {
			return ip, cc
		}
	}
	// Fallback: api.ipify.org
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, _ := http.NewRequestWithContext(cctx, http.MethodGet, "https://api.ipify.org?format=json", nil)
	resp, err := client.Do(req)
	if err == nil {
		var j struct {
			IP string `json:"ip"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1024)).Decode(&j)
		resp.Body.Close()
		if j.IP != "" {
			return j.IP, ""
		}
	}
	return "", ""
}

func checkYouTube(ctx context.Context, client *http.Client, timeout time.Duration) int {
	// TTFB главной страницы YouTube: пики 8-12 с при живом пинге — типичная картина,
	// когда Google душит датацентровый IP, и «видео не грузит» при формально живых нодах.
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, "https://www.youtube.com/", nil)
	if err != nil {
		return 0
	}
	setBrowserHeaders(req)
	t0 := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0
	}
	ttfb := int(time.Since(t0).Milliseconds())
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 65536))
	resp.Body.Close()
	if resp.StatusCode >= 400 {
		return 0
	}
	return ttfb
}

func checkYouTubeMedia(ctx context.Context, client *http.Client, timeout time.Duration) bool {
	// Медиа-CDN YouTube (googlevideo): одного 204 youtube.com недостаточно —
	// видео идёт с redirector.googlevideo.com, который может резаться отдельно.
	for _, u := range []string{
		"https://redirector.googlevideo.com/generate_204",
		"https://www.youtube.com/generate_204",
	} {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		req, err := http.NewRequestWithContext(cctx, http.MethodGet, u, nil)
		if err != nil {
			cancel()
			continue
		}
		setBrowserHeaders(req)
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			continue
		}
		code := resp.StatusCode
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		cancel()
		if code == 204 || code == 200 {
			return true
		}
	}
	return false
}

func checkUDP(ctx context.Context, d N.Dialer, timeout time.Duration) bool {
	// Реальный UDP-relay: DNS-запрос к 1.1.1.1:53 через outbound ноды.
	// Нужен для Telegram-звонков/QUIC/игр; TCP-проба этого не показывает.
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := dialWithCtx(cctx, d, "udp", M.ParseSocksaddr("1.1.1.1:53"))
	if err != nil {
		return false
	}
	defer conn.Close()
	if dl, ok := cctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	query := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	if _, err := conn.Write(query); err != nil {
		return false
	}
	buf := make([]byte, 512)
	// SetDeadline у UDP-обёрток sing-box не всегда прерывает Read: ждём
	// ответ отдельным горутином и выходим по cctx, иначе одна нода вешает
	// весь батч (наблюдали >300 с на verify).
	ch := make(chan bool, 1)
	go func() {
		n, err := conn.Read(buf)
		ch <- (err == nil && n >= 12 && buf[0] == 0x12 && buf[1] == 0x34 && (buf[3]&0x0f) == 0)
	}()
	select {
	case <-cctx.Done():
		return false
	case ok := <-ch:
		return ok
	}
}

func checkGeminiPage(ctx context.Context, client *http.Client, timeout time.Duration) string {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, "https://gemini.google.com/app", nil)
	if err != nil {
		return "err"
	}
	setBrowserHeaders(req)
	resp, err := client.Do(req)
	if err != nil {
		return "err"
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32768))
	loc := strings.ToLower(resp.Header.Get("Location"))
	if strings.Contains(loc, "sorry") {
		return "sorry"
	}
	if resp.StatusCode == 403 {
		return "geoblock"
	}
	if resp.StatusCode == 302 && strings.Contains(loc, "accounts.google") {
		return "ok"
	}
	if resp.StatusCode == 200 {
		// geoblock-заглушка Google отдаёт 200 и короткий HTML; приложение — десятки КБ.
		if len(body) < 4096 {
			return "geoblock"
		}
		low := strings.ToLower(string(body))
		if strings.Contains(low, "not available in your country") || strings.Contains(low, "unsupported country") {
			return "geoblock"
		}
		return "ok"
	}
	return fmt.Sprintf("http-%d", resp.StatusCode)
}

func checkGeminiAndAG(ctx context.Context, client *http.Client, timeout time.Duration) (string, string) {
	// Единый запрос loadCodeAssist даёт ag-код; страну и Gemini проверяем отдельно.
	cctx, cancel := context.WithTimeout(ctx, timeout)
	req, _ := http.NewRequestWithContext(cctx, http.MethodPost,
		"https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist",
		strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	setBrowserHeaders(req)
	resp, err := client.Do(req)
	ag := "000"
	if err == nil {
		ag = fmt.Sprintf("%d", resp.StatusCode)
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 2048))
		resp.Body.Close()
		if resp.StatusCode == 400 || resp.StatusCode == 403 {
			cancel()
			return "geoblock", ag
		}
	}
	cancel()
	return checkGeminiPage(ctx, client, timeout), ag
}

// checkGoogleCountry — честный оракул страны egress по версии Google.
// policies.google.com/terms отдаёт "Country version: <страна>" по IP клиента.
// Слабые пробы (loadCodeAssist=401, gemini.google.com/app=200) страну НЕ различают:
// hyst-12 (ip-api: DE) получал от Google "Iran" -> «User location is not supported».
func checkGoogleCountry(ctx context.Context, base *http.Client, timeout time.Duration) string {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	hc := &http.Client{Transport: base.Transport, Timeout: timeout}
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, "https://policies.google.com/terms?hl=en", nil)
	if err != nil {
		return ""
	}
	setBrowserHeaders(req)
	resp, err := hc.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return ""
	}
	s := string(body)
	i := strings.Index(s, "Country version")
	if i < 0 {
		return ""
	}
	rest := s[i:]
	j := strings.IndexByte(rest, '>')
	if j < 0 {
		return ""
	}
	rest = rest[j+1:]
	k := strings.IndexByte(rest, '<')
	if k < 0 {
		return ""
	}
	v := strings.TrimSpace(html.UnescapeString(rest[:k]))
	if v == "" || strings.Contains(v, "Country") || len(v) > 60 {
		return ""
	}
	return v
}

func isTLSValidationErr(err error) bool {
	if err == nil {
		return false
	}
	var ce x509.CertificateInvalidError
	var ue x509.UnknownAuthorityError
	var he x509.HostnameError
	if errors.As(err, &ce) || errors.As(err, &ue) || errors.As(err, &he) {
		return true
	}
	s := err.Error()
	return strings.Contains(s, "x509:")
}

func probeSiteNoRedirect(ctx context.Context, tr http.RoundTripper, targetURL string, timeout time.Duration) (bool, bool) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, _ := http.NewRequestWithContext(cctx, http.MethodGet, targetURL, nil)
	setBrowserHeaders(req)
	resp, err := c.Do(req)
	if err != nil {
		return false, isTLSValidationErr(err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
	resp.Body.Close()
	switch resp.StatusCode {
	case 200, 301, 302, 303, 307, 308:
		return true, false
	default:
		return false, false
	}
}

func checkTLSSites(ctx context.Context, client *http.Client, timeout time.Duration) (bool, bool, bool) {
	var wg sync.WaitGroup
	var tgOK, rtOK, tgMITM, rtMITM bool
	wg.Add(2)
	go func() {
		defer wg.Done()
		tgOK, tgMITM = probeSiteNoRedirect(ctx, client.Transport, "https://api.telegram.org/", timeout)
	}()
	go func() {
		defer wg.Done()
		rtOK, rtMITM = probeSiteNoRedirect(ctx, client.Transport, "https://rutracker.org/forum/index.php", timeout)
	}()
	wg.Wait()
	return tgOK, rtOK, (tgMITM || rtMITM)
}

func checkHighPort(ctx context.Context, client *http.Client, timeout time.Duration) bool {
	// portquiz.net слушает любой порт: 200 = нода выпускает нестандартные порты
	// (нужно для HA-extern на 8443; ноды, режущие всё кроме 443, отсюда отсеиваются)
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, "http://portquiz.net:8443/", nil)
	if err != nil {
		return false
	}
	setBrowserHeaders(req)
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode >= 200 && resp.StatusCode < 400
}

func measureSpeedOnce(ctx context.Context, client *http.Client, speedURL string, timeout time.Duration, rangeHdr string) (float64, int) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, _ := http.NewRequestWithContext(cctx, http.MethodGet, speedURL, nil)
	setBrowserHeaders(req)
	if rangeHdr != "" {
		req.Header.Set("Range", rangeHdr)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 && resp.StatusCode != 206 {
		return 0, resp.StatusCode
	}
	// Measure body transfer time after headers arrive so cold proxy+TLS handshake
	// (already gated separately via delay/yt_ms) does not distort throughput.
	tBody := time.Now()
	n, _ := io.Copy(io.Discard, resp.Body)
	dt := time.Since(tBody).Seconds()
	if n < 4096 {
		return 0, resp.StatusCode
	}
	if dt < 0.05 {
		dt = 0.05
	}
	mbps := (float64(n) / 1048576.0) / dt
	return float64(int(mbps*100+0.5)) / 100.0, resp.StatusCode
}

func measureSpeed(ctx context.Context, client *http.Client, speedURL string, timeout time.Duration, samples int) float64 {
	if samples < 1 {
		samples = 1
	}
	vals := []float64{}
	for i := 0; i < samples; i++ {
		sp, _ := measureSpeedOnce(ctx, client, speedURL, timeout, "")
		if sp > 0 {
			vals = append(vals, sp)
		}
	}
	if len(vals) > 0 {
		sort.Float64s(vals)
		return (vals[(len(vals)-1)/2] + vals[len(vals)/2]) / 2
	}
	// Rescue proxies whose exit IP gets WAF-blocked, reset, or timed out on speed.cloudflare.com
	if strings.Contains(speedURL, "cloudflare") {
		if sp2, _ := measureSpeedOnce(ctx, client, "https://cachefly.cachefly.net/1mb.test", timeout, "bytes=0-524287"); sp2 > 0 {
			return sp2
		}
		if sp3, _ := measureSpeedOnce(ctx, client, "https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb", timeout, "bytes=0-524287"); sp3 > 0 {
			return sp3
		}
	}
	return 0
}

func main() {
	inputPath := flag.String("input", "-", "input JSON file or - for stdin")
	mode := flag.String("mode", "verify", "latency | verify | speed")
	par := flag.Int("par", 32, "probe concurrency")
	timeoutSec := flag.Int("timeout", 7, "per-probe timeout seconds")
	tries := flag.Int("tries", 1, "retry count on dead nodes in recovery pass")
	check16k := flag.Bool("check-16k", true, "verify 16KB body download")
	needIP := flag.Bool("ip", true, "probe exit IP and CF trace CC")
	needGemini := flag.Bool("gemini", false, "probe Gemini/Antigravity gate")
	needUDP := flag.Bool("udp", true, "probe UDP relay")
	tlsCheck := flag.Bool("tls-check", false, "probe Telegram/RuTracker TLS integrity")
	speedTop := flag.Int("speed-top", 25, "measure download speed for top N alive nodes (0 = skip)")
	speedPar := flag.Int("speed-par", 6, "speed download concurrency")
	speedSamples := flag.Int("speed-samples", 1, "download samples per node (median, default 1)")
	speedBytes := flag.Int("speed-bytes", 1048576, "speed download size in bytes")
	speedTimeout := flag.Int("speed-timeout", 12, "speed download timeout seconds")
	nodeTimeoutSec := flag.Int("node-timeout", 45, "max seconds for all verify checks of one node (0 = unlimited)")
	flag.Parse()

	var rawIn []byte
	var err error
	if *inputPath == "-" {
		rawIn, err = io.ReadAll(os.Stdin)
	} else {
		rawIn, err = os.ReadFile(*inputPath)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "read input error: %v\n", err)
		os.Exit(2)
	}
	var payload InputPayload
	if err := json.Unmarshal(rawIn, &payload); err != nil {
		fmt.Fprintf(os.Stderr, "json input error: %v\n", err)
		os.Exit(2)
	}
	if len(payload.Nodes) == 0 {
		return
	}

	baseCtx := include.Context(context.Background())
	baseCfgJSON := []byte(`{
		"log": {"level": "panic"},
		"dns": {"servers": [{"tag": "local", "type": "local"}]},
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"route": {"default_domain_resolver": "local", "final": "direct"}
	}`)
	baseOpts, err := singJson.UnmarshalExtendedContext[option.Options](baseCtx, baseCfgJSON)
	if err != nil {
		fmt.Fprintf(os.Stderr, "base options error: %v\n", err)
		os.Exit(2)
	}
	b, err := box.New(box.Options{Context: baseCtx, Options: baseOpts})
	if err != nil {
		fmt.Fprintf(os.Stderr, "box.New error: %v\n", err)
		os.Exit(2)
	}
	if err := b.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "box.Start error: %v\n", err)
		os.Exit(2)
	}
	defer b.Close()

	reg := include.OutboundRegistry()
	lf := b.LogFactory()

	results := make([]ProbeResult, len(payload.Nodes))
	actives := make([]*activeNode, len(payload.Nodes))
	for i, n := range payload.Nodes {
		if n.Proto == "" {
			if idx := strings.Index(n.Link, "://"); idx > 0 {
				n.Proto = n.Link[:idx]
			}
		}
		an, ierr := initOutbound(baseCtx, b, reg, lf, n)
		if ierr != nil {
			results[i] = ProbeResult{
				Tag: n.Tag, Link: n.Link, Proto: n.Proto,
				Alive: false, Reason: "init: " + shortenErr(ierr.Error()),
			}
			continue
		}
		actives[i] = an
		results[i] = ProbeResult{Tag: n.Tag, Link: n.Link, Proto: n.Proto}
	}
	defer func() {
		for _, an := range actives {
			if an != nil && an.scope != nil {
				_ = an.scope.Close()
			}
		}
	}()

	testURLs := []string{
		"https://www.gstatic.com/generate_204",
		"https://cp.cloudflare.com/generate_204",
		"https://www.google.com/generate_204",
	}

	tmo := time.Duration(*timeoutSec) * time.Second
	var totalBytes atomic.Int64

	runPass := func(indices []int, passTmo time.Duration, urls []string) {
		sem := make(chan struct{}, maxInt(1, *par))
		var wg sync.WaitGroup
		for _, idx := range indices {
			an := actives[idx]
			if an == nil {
				continue
			}
			wg.Add(1)
			go func(i int, a *activeNode) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				nodeCtx := baseCtx
				if *nodeTimeoutSec > 0 {
					var cancel context.CancelFunc
					nodeCtx, cancel = context.WithTimeout(baseCtx, time.Duration(*nodeTimeoutSec)*time.Second)
					defer cancel()
				}
				var nodeBytes atomic.Int64
				dialer := countedDialer{Dialer: a.outbound, n: &nodeBytes}
				client := makeClient(nodeCtx, a.outbound, passTmo, &nodeBytes)
				defer client.CloseIdleConnections()

				delay, stage, reason := probe204(nodeCtx, dialer, client, urls, passTmo, false)
				if delay <= 0 {
					results[i].Alive = false
					results[i].Reason = reason
					results[i].BytesUsed += nodeBytes.Load()
					totalBytes.Add(nodeBytes.Load())
					return
				}
				if *mode != "latency" && *check16k && stage != "body16k" {
					d16, _, r16 := probe204(nodeCtx, a.outbound, client, []string{"https://speed.cloudflare.com/__down?bytes=16384"}, passTmo+2*time.Second, true)
					if d16 <= 0 && r16 != "http-short" {
						d16_2, _, r16_2 := probe204(nodeCtx, a.outbound, client, []string{"http://cachefly.cachefly.net/1mb.test"}, passTmo+2*time.Second, true)
						if d16_2 > 0 {
							d16, r16 = d16_2, ""
						} else if r16_2 != "" {
							r16 = r16 + "/" + r16_2
						}
					}
					if d16 <= 0 {
						results[i].Alive = false
						results[i].Reason = "16k-" + r16
						results[i].BytesUsed += nodeBytes.Load()
						totalBytes.Add(nodeBytes.Load())
						return
					}
				}
				results[i].Alive = true
				results[i].Delay = delay
				results[i].Stage = stage
				results[i].Reason = ""

				if *mode != "latency" && (*needIP || *needGemini || *tlsCheck || *needUDP) {
					var inner sync.WaitGroup
					if *needUDP {
						inner.Add(1)
						go func() {
							defer inner.Done()
							results[i].UDPOK = checkUDP(nodeCtx, dialer, passTmo)
						}()
					}
					if *needIP {
						inner.Add(1)
						go func() {
							defer inner.Done()
							ip, cc := fetchCFTrace(nodeCtx, client, passTmo)
							results[i].IP = ip
							results[i].CC = cc
						}()
					}
					if *needGemini {
						inner.Add(1)
						go func() {
							defer inner.Done()
							gem, ag := checkGeminiAndAG(nodeCtx, client, passTmo+2*time.Second)
							results[i].Gemini = gem
							results[i].AG = ag
							results[i].GCountry = checkGoogleCountry(nodeCtx, client, passTmo+2*time.Second)
						}()
					}
					if *tlsCheck {
						inner.Add(1)
						go func() {
							defer inner.Done()
							tg, rt, mitm := checkTLSSites(nodeCtx, client, passTmo+2*time.Second)
							results[i].TgOK = tg
							results[i].RtOK = rt
							results[i].TlsMITM = mitm
						}()
						inner.Add(1)
						go func() {
							defer inner.Done()
							// нестандартный порт: HA-extern живёт на 8443, ноды,
							// режущие всё кроме 443, для него бесполезны
							results[i].HighPortOK = checkHighPort(nodeCtx, client, passTmo)
						}()
						inner.Add(1)
						go func() {
							defer inner.Done()
							results[i].YtMs = checkYouTube(nodeCtx, client, passTmo+4*time.Second)
							results[i].YTMediaOK = checkYouTubeMedia(nodeCtx, client, passTmo+4*time.Second)
						}()
					}
					inner.Wait()
				}
				bUsed := nodeBytes.Load()
				results[i].BytesUsed += bUsed
				totalBytes.Add(bUsed)
			}(idx, an)
		}
		wg.Wait()
	}

	if *mode == "speed" {
		for i := range results {
			if actives[i] != nil {
				results[i].Alive = true
			}
		}
	} else {
		allIdx := make([]int, len(payload.Nodes))
		for i := range payload.Nodes {
			allIdx[i] = i
		}
		runPass(allIdx, tmo, testURLs)

		if *tries > 1 {
			for pass := 1; pass < *tries; pass++ {
				var deadIdx []int
				for i := range results {
					if actives[i] != nil && !results[i].Alive {
						deadIdx = append(deadIdx, i)
					}
				}
				if len(deadIdx) == 0 {
					break
				}
				runPass(deadIdx, tmo+time.Duration(pass*4)*time.Second, testURLs)
			}
		}
	}

	if *mode != "latency" && *speedTop > 0 {
		var aliveIdx []int
		for i, r := range results {
			if r.Alive && actives[i] != nil {
				aliveIdx = append(aliveIdx, i)
			}
		}
		if *mode != "speed" {
			sort.SliceStable(aliveIdx, func(a, b int) bool {
				ra, rb := results[aliveIdx[a]], results[aliveIdx[b]]
				if *needGemini && (ra.Gemini == "ok") != (rb.Gemini == "ok") {
					return ra.Gemini == "ok"
				}
				return ra.Delay < rb.Delay
			})
		}
		if len(aliveIdx) > *speedTop {
			aliveIdx = aliveIdx[:*speedTop]
		}
		speedURL := fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", *speedBytes)
		spSem := make(chan struct{}, maxInt(1, *speedPar))
		var wg sync.WaitGroup
		spTmo := time.Duration(*speedTimeout) * time.Second
		for _, idx := range aliveIdx {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				spSem <- struct{}{}
				defer func() { <-spSem }()
				var nodeBytes atomic.Int64
				client := makeClient(baseCtx, actives[i].outbound, spTmo, &nodeBytes)
				defer client.CloseIdleConnections()
				sp := measureSpeed(baseCtx, client, speedURL, spTmo, *speedSamples)
				results[i].SpeedMBps = sp
				results[i].SpeedMeasured = true
				results[i].BytesUsed += nodeBytes.Load()
				totalBytes.Add(nodeBytes.Load())
			}(idx)
		}
		wg.Wait()
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	aliveCount := 0
	for _, r := range results {
		if r.Alive {
			aliveCount++
		}
		if err := enc.Encode(r); err != nil && !errors.Is(err, io.ErrClosedPipe) {
			fmt.Fprintf(os.Stderr, "encode error: %v\n", err)
		}
	}
	fmt.Fprintf(os.Stderr, "# sb-probe(%s): %d/%d alive, traffic=%.2f MB\n",
		*mode, aliveCount, len(results), float64(totalBytes.Load())/1048576.0)
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
