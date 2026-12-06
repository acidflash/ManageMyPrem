// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build linux

// Package egress is mmp-egress (LLD Client 7), artifact mode (slice 7) with the signed egress_rules (slice 9a): a CONNECT
// proxy on loopback for one task at a time per credential. The executor registers a task over the control socket
// (7.2) with its credentials, its unit and the exact host:port pairs it may reach (the manifest's artifact origins);
// a request is allowed only with those credentials, from a socket owned by that unit's cgroup (D26: sock_diag
// INET_DIAG_CGROUP_ID, or the uid on kernels before 5.7, L16), to a listed host and port, after every resolved
// address passed the destination check, and the checked address is what is dialled (7.3, T14). Code from the
// PoC-LinuxEgress (diag.go) where it fits.
package egress

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"mmp/client/repos"
	"mmp/common/payload"
)

// Task is a registered task (register_task, 7.2).
type Task struct {
	User      string   `json:"user"`
	Pass      string   `json:"pass"`
	RunID     string   `json:"run_id"`
	Mode      string   `json:"mode"`  // artifact (repo comes later)
	Hosts     []string `json:"hosts"` // host:port the task may reach
	ExpiresAt int64    `json:"expires_at"`
	Unit      string   `json:"unit"` // the task's systemd unit, e.g. mmp-fetch-<run_id>.service
	UID       uint32   `json:"uid"`  // the task's uid, for the uid fallback (L16)

	cgroup uint64
	conns  int
}

// Owner is the socket ownership check: the cgroup ID and uid that own the client socket (7.2).
type Owner func(client, proxy *net.TCPAddr) (cgroup uint64, uid uint32, hasCgroup bool, err error)

// Proxy is the egress proxy.
type Proxy struct {
	Log      *log.Logger
	Owner    Owner
	CgroupOf func(unit string) (uint64, error)
	Resolve  func(ctx context.Context, host string) ([]net.IP, error)
	Dial     func(ctx context.Context, addr string) (net.Conn, error)
	Now      func() time.Time
	Idle     time.Duration // relay idle timeout (120 s)

	mu          sync.Mutex
	tasks       map[string]*Task // by user
	stats       map[string]int64
	rules       *payload.EgressRules // the active egress_rules CONFIG_ITEM (set_rules, 7.2); nil: none
	rulesDigest string

	// Repo mode (slice 9b): the enabled repo hosts and their schemes, rescanned at every repo registration (7.1),
	// and the hosts learned per task (7.3.1).
	RepoRoot    string // filesystem root of the repo files ("" = /); tests point it elsewhere
	repoHosts   map[string]map[string]bool
	RepoNotices []repos.Host // mirrorlist, metalink and mirror+ sources (W_REPO_POLICY)
	learned     learnedSet
	conns       chan struct{} // connections in handle, at most maxConns
}

// The proxy reads a request before it knows the task. Any local process can connect: the request head is capped at
// maxHead bytes and at most maxConns connections are handled at once, so it can't be made to hold unbounded memory
// or goroutines; more wait in the listen backlog.
const (
	maxHead  = 64 << 10
	maxConns = 256
)

// Rules is the set_rules body: the verified egress_rules body of the one active item (N259) and its digest; a
// null body clears them.
type Rules struct {
	Body   *payload.EgressRules `json:"body"`
	Digest string               `json:"digest"`
}

// SetRules replaces the egress rules (set_rules; the executor verified them).
func (p *Proxy) SetRules(r Rules) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rules, p.rulesDigest = r.Body, r.Digest
	if p.Log != nil {
		p.Log.Printf("egress rules %q", r.Digest)
	}
}

// internalIP: a private address is allowed only for a host listed in the signed egress_rules internal_repos and
// only inside that entry's cidrs (7.3, N260). Loopback, link-local, metadata and CGNAT stay refused.
func (p *Proxy) internalIP(host string, ip net.IP) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.rules == nil {
		return false
	}
	for _, r := range p.rules.InternalRepos {
		h, _, ok := normalize(r.Host)
		if !ok || h != host {
			continue
		}
		for _, c := range r.CIDRs {
			if _, n, err := net.ParseCIDR(c); err == nil && n.Contains(ip) {
				return true
			}
		}
	}
	return false
}

// MaxConnsPerTask (7.3).
const MaxConnsPerTask = 4

func (p *Proxy) init() {
	if p.tasks == nil {
		p.tasks, p.stats = map[string]*Task{}, map[string]int64{}
	}
}

// Register adds a task (register_task).
func (p *Proxy) Register(t Task) error {
	if t.User == "" || len(t.Pass) < 16 || !(t.Mode == "artifact" && len(t.Hosts) > 0 || t.Mode == "repo") {
		return errors.New("egress: register_task needs user, pass, and mode artifact with hosts or mode repo")
	}
	if t.Mode == "repo" {
		p.scanRepos()
	}
	cg, err := p.CgroupOf(t.Unit)
	if err != nil {
		// The unit's cgroup appears when the unit starts: the executor registers after starting it is not possible
		// (the download begins at once), so a missing cgroup is filled in at the first request.
		cg = 0
	}
	t.cgroup = cg
	p.mu.Lock()
	defer p.mu.Unlock()
	p.init()
	p.tasks[t.User] = &t
	return nil
}

// Unregister removes a task (unregister_task).
func (p *Proxy) Unregister(runID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.init()
	for u, t := range p.tasks {
		if t.RunID == runID {
			delete(p.tasks, u)
		}
	}
	p.learned.drop(runID)
}

// TaskInfo is the task_info op: the hosts a repo task learned (7.3.1 point 6, for its result).
func (p *Proxy) TaskInfo(runID string) map[string]any {
	h := p.learned.hosts(runID)
	sort.Strings(h)
	return map[string]any{"learned_hosts": h}
}

// scanRepos re-reads the enabled repo hosts (7.1). Sources through mirror lists are only noted: they need
// egress_rules.mirror_domains.
func (p *Proxy) scanRepos() {
	hosts := map[string]map[string]bool{}
	var notices []repos.Host
	for _, h := range repos.Collect(p.RepoRoot) {
		if !h.Enabled {
			continue
		}
		switch h.Kind {
		case "mirrorlist", "metalink", "mirror+":
			notices = append(notices, h)
			continue
		}
		if hosts[h.Host] == nil {
			hosts[h.Host] = map[string]bool{}
		}
		hosts[h.Host][h.Scheme] = true
	}
	p.mu.Lock()
	p.repoHosts, p.RepoNotices = hosts, notices
	p.mu.Unlock()
}

// configured reports whether host is configured (repo files or egress_rules), as opposed to learned.
func (p *Proxy) configured(host string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.repoHosts[host] != nil {
		return true
	}
	if r := p.rules; r != nil {
		for _, h := range r.Hosts {
			if n, _, ok := normalize(h.Host); ok && n == host {
				return true
			}
		}
		for _, ir := range r.InternalRepos {
			if n, _, ok := normalize(ir.Host); ok && n == host {
				return true
			}
		}
		for _, m := range r.MirrorDomains {
			for _, d := range m.Domains {
				if domainMatch(d, host) {
					return true
				}
			}
		}
	}
	return false
}

func domainMatch(pattern, host string) bool {
	pattern = strings.TrimSuffix(strings.ToLower(pattern), ".")
	if strings.HasPrefix(pattern, "*.") {
		return strings.HasSuffix(host, pattern[1:])
	}
	return host == pattern
}

// redirectLimits are egress_rules.redirects (7.3.1): ttl, max hosts per task, learn on/off.
func (p *Proxy) redirectLimits() (time.Duration, int, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	ttl, max, on := 600*time.Second, 32, true
	if p.rules != nil && p.rules.Redirects != nil {
		r := p.rules.Redirects
		if r.Learn != nil {
			on = *r.Learn
		}
		if r.TTLS != nil {
			ttl = time.Duration(*r.TTLS) * time.Second
		}
		if r.MaxHostsPerTask != nil {
			max = int(*r.MaxHostsPerTask)
		}
	}
	return ttl, max, on
}

// repoAllowed is the host match of repo mode (7.3): a repo host on 443 (CONNECT) or 80 (plain HTTP, only for an
// http:// repo URI); an egress_rules host or internal repo on its listed ports; a mirror domain on 443/80; a host this
// task learned. It returns the refusal reason ("" = allowed) and, for a learned host, where it was learned from.
func (p *Proxy) repoAllowed(t *Task, host, port, scheme string) (string, string) {
	want := map[string]string{"https": "443", "http": "80"}[scheme]
	p.mu.Lock()
	schemes := p.repoHosts[host]
	rules := p.rules
	p.mu.Unlock()
	if schemes != nil && port == want && (scheme == "https" || schemes["http"]) {
		return "", ""
	}
	if rules != nil {
		for _, h := range rules.Hosts {
			if n, _, ok := normalize(h.Host); ok && n == host && portIn(h.Ports, port) {
				return "", ""
			}
		}
		for _, ir := range rules.InternalRepos {
			if n, _, ok := normalize(ir.Host); ok && n == host && portIn(ir.Ports, port) {
				return "", ""
			}
		}
		for _, m := range rules.MirrorDomains {
			for _, d := range m.Domains {
				if domainMatch(d, host) && port == want {
					return "", ""
				}
			}
		}
	}
	if from, ok := p.learned.lookup(t.RunID, scheme, host); ok && port == want {
		return "", from
	}
	if schemes != nil || p.configured(host) {
		return "port_not_allowed", ""
	}
	return "host_not_allowed", ""
}

func portIn(ports []int64, port string) bool {
	for _, x := range ports {
		if fmt.Sprint(x) == port {
			return true
		}
	}
	return false
}

// Stats is the stats op.
func (p *Proxy) Stats() map[string]int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.init()
	out := map[string]int64{}
	for k, v := range p.stats {
		out[k] = v
	}
	return out
}

func (p *Proxy) count(decision, reason string) {
	p.mu.Lock()
	p.init()
	p.stats[decision]++
	p.stats[decision+":"+reason]++
	p.mu.Unlock()
}

// Serve accepts proxy connections on ln until ctx ends.
func (p *Proxy) Serve(ctx context.Context, ln net.Listener) error {
	go func() { <-ctx.Done(); ln.Close() }()
	p.mu.Lock()
	if p.conns == nil {
		p.conns = make(chan struct{}, maxConns)
	}
	conns := p.conns
	p.mu.Unlock()
	for {
		select {
		case conns <- struct{}{}:
		case <-ctx.Done():
			return nil
		}
		c, err := ln.Accept()
		if err != nil {
			<-conns
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go func() {
			defer func() { <-conns }()
			p.handle(ctx, c)
		}()
	}
}

func reply(c net.Conn, code int, text string) {
	fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n", code, text)
	if code == http.StatusProxyAuthRequired {
		fmt.Fprint(c, "Proxy-Authenticate: Basic realm=\"mmp-egress\"\r\n")
	}
	fmt.Fprint(c, "\r\n")
}

func (p *Proxy) deny(c net.Conn, t *Task, host string, code int, reason string) {
	run := "-"
	if t != nil {
		run = t.RunID
	}
	p.Log.Printf("deny run=%s host=%s reason=%s", run, host, reason)
	p.count("denied", reason)
	reply(c, code, http.StatusText(code))
	c.Close()
}

// auth finds the task for a Proxy-Authorization header (constant-time password compare).
func (p *Proxy) auth(h string) *Task {
	b64, ok := strings.CutPrefix(h, "Basic ")
	if !ok {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	if !ok {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.init()
	t := p.tasks[user]
	if t == nil || subtle.ConstantTimeCompare([]byte(t.Pass), []byte(pass)) != 1 {
		return nil
	}
	if t.ExpiresAt > 0 && p.Now().Unix() > t.ExpiresAt {
		return nil
	}
	return t
}

func (p *Proxy) handle(ctx context.Context, c net.Conn) {
	c.SetDeadline(p.Now().Add(30 * time.Second))
	head := &io.LimitedReader{R: c, N: maxHead}
	br := bufio.NewReader(head)
	req, err := http.ReadRequest(br)
	if err != nil {
		c.Close()
		return
	}
	head.N = 1<<63 - 1 // the head is read: a CONNECT tunnel relays without a limit
	host := req.Host
	t := p.auth(req.Header.Get("Proxy-Authorization"))
	plain := req.Method != http.MethodConnect
	if plain && (t == nil || t.Mode != "repo" || (req.Method != http.MethodGet && req.Method != http.MethodHead) ||
		req.URL == nil || req.URL.Scheme != "http" || req.URL.User != nil || req.URL.Host == "") {
		p.deny(c, nil, host, http.StatusBadRequest, "not_connect") // artifact mode: HTTPS only; repo mode: CONNECT or absolute http GET
		return
	}
	if t == nil {
		p.deny(c, nil, host, http.StatusProxyAuthRequired, "credentials")
		return
	}
	if plain {
		host = req.URL.Host
		if req.URL.Port() == "" {
			host += ":80"
		}
	}
	// Ownership (D26): the client socket must belong to the task's cgroup, or to its uid on old kernels.
	client, _ := c.RemoteAddr().(*net.TCPAddr)
	proxy, _ := c.LocalAddr().(*net.TCPAddr)
	cg, uid, has, err := p.Owner(client, proxy)
	p.mu.Lock()
	if t.cgroup == 0 {
		t.cgroup, _ = p.CgroupOf(t.Unit)
	}
	want := t.cgroup
	p.mu.Unlock()
	switch {
	case err != nil && !errors.Is(err, ErrNoCgroupAttr):
		p.deny(c, t, host, http.StatusForbidden, "owner_check_failed")
		return
	case has && (want == 0 || cg != want):
		p.deny(c, t, host, http.StatusForbidden, "wrong_owner")
		return
	case !has && uid != t.UID:
		p.deny(c, t, host, http.StatusForbidden, "wrong_owner_uid")
		return
	}
	name, port, ok := normalize(host)
	if !ok {
		p.deny(c, t, host, http.StatusForbidden, "host_invalid")
		return
	}
	hp := net.JoinHostPort(name, port)
	scheme := "https"
	if plain {
		scheme = "http"
	}
	learnedFrom := ""
	if t.Mode == "repo" {
		var why string
		if why, learnedFrom = p.repoAllowed(t, name, port, scheme); why != "" {
			p.deny(c, t, hp, http.StatusForbidden, why)
			return
		}
	} else if !contains(t.Hosts, hp) {
		p.deny(c, t, hp, http.StatusForbidden, "host_not_allowed")
		return
	}
	ips, err := p.Resolve(ctx, name)
	if err != nil || len(ips) == 0 {
		p.deny(c, t, hp, http.StatusBadGateway, "resolve")
		return
	}
	for _, ip := range ips {
		if why := blocked(ip, p.internalIP(name, ip)); why != "" {
			p.deny(c, t, hp, http.StatusForbidden, "destination_"+why)
			return
		}
	}
	p.mu.Lock()
	if t.conns >= MaxConnsPerTask {
		p.mu.Unlock()
		p.deny(c, t, hp, http.StatusTooManyRequests, "connection_limit")
		return
	}
	t.conns++
	p.mu.Unlock()
	defer func() { p.mu.Lock(); t.conns--; p.mu.Unlock() }()
	// Dial the checked address, never the name again (T14).
	up, err := p.Dial(ctx, net.JoinHostPort(ips[0].String(), port))
	if err != nil {
		p.deny(c, t, hp, http.StatusBadGateway, "connect")
		return
	}
	why := "ok"
	if learnedFrom != "" {
		why = "learned_redirect from " + learnedFrom
	}
	p.Log.Printf("allow run=%s host=%s reason=%s", t.RunID, hp, why)
	p.count("allowed", "ok")
	c.SetDeadline(time.Time{})
	if !plain {
		io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
		relay(c, br, up, p.idle())
		return
	}
	// Plain HTTP (repo mode): forward this one request to the checked address, learn from the response (7.3.1),
	// and close (one request per connection).
	defer c.Close()
	defer up.Close()
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")
	req.Header.Set("Connection", "close")
	req.RequestURI = ""
	tr := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) { return up, nil }, DisableKeepAlives: true,
		ResponseHeaderTimeout: p.idle()}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		reply(c, http.StatusBadGateway, http.StatusText(http.StatusBadGateway))
		return
	}
	defer resp.Body.Close()
	p.learnFrom(t, name, learnedFrom, req, resp)
	resp.Close = true
	c.SetDeadline(time.Now().Add(p.idle()))
	resp.Write(c)
}

func (p *Proxy) idle() time.Duration {
	if p.Idle > 0 {
		return p.Idle
	}
	return 120 * time.Second
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// normalize: lowercase, one trailing dot stripped, ASCII host names only (Common 5.4.2 origins are ASCII), no IP
// literals, no empty labels; the port defaults to 443 (7.3).
func normalize(hostport string) (string, string, bool) {
	h, port, err := net.SplitHostPort(hostport)
	if err != nil {
		h, port = hostport, "443"
	}
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if h == "" || net.ParseIP(h) != nil || strings.Contains(h, "..") || strings.HasPrefix(h, ".") {
		return "", "", false
	}
	for _, r := range h {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.') {
			return "", "", false
		}
	}
	return h, port, true
}

var cgnat = mustCIDR("100.64.0.0/10")

func mustCIDR(s string) *net.IPNet { _, n, _ := net.ParseCIDR(s); return n }

// blocked is the destination check (7.3): loopback, link-local (169.254.169.254 and fd00:ec2::254 included),
// multicast, unspecified and CGNAT always; private (RFC 1918, ULA) unless internal_repos allows that address.
func blocked(ip net.IP, internal bool) string {
	switch {
	case ip.IsLoopback():
		return "loopback"
	case ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast(), ip.Equal(net.ParseIP("fd00:ec2::254")):
		return "link_local"
	case ip.IsMulticast(), ip.IsUnspecified(), ip.IsInterfaceLocalMulticast():
		return "reserved"
	case cgnat.Contains(ip):
		return "cgnat"
	case ip.IsPrivate() && !internal:
		return "private"
	}
	return ""
}

func relay(c net.Conn, br *bufio.Reader, up net.Conn, idle time.Duration) {
	defer c.Close()
	defer up.Close()
	done := make(chan struct{}, 2)
	cp := func(dst net.Conn, src io.Reader, srcConn net.Conn) {
		buf := make([]byte, 32<<10)
		for {
			srcConn.SetReadDeadline(time.Now().Add(idle))
			n, err := src.Read(buf)
			if n > 0 {
				dst.SetWriteDeadline(time.Now().Add(idle))
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		if tc, ok := dst.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
		done <- struct{}{}
	}
	go cp(up, br, c)
	go cp(c, up, up)
	<-done
	<-done
}
