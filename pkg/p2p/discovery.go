package p2p

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"time"
)

const (
	maxKnown  = 512
	maxBook   = 128
	maxGossip = 32
	maxDials  = 8
)

type discovery struct {
	seeds, committee map[string]bool
	verified         map[string]time.Time
	dialing          map[string]bool
	retry            map[string]time.Time
	failures         map[string]int
	inbound          chan struct{}
	dirty            chan struct{}
	done             chan struct{}
	loopback         bool
}
type peerBook struct {
	Genesis string   `json:"genesis"`
	Network string   `json:"network"`
	Peers   []string `json:"peers"`
}

func parseEndpoint(addr string) (netip.AddrPort, bool) {
	p, err := netip.ParseAddrPort(addr)
	if err != nil || p.Port() < 1024 || p.Addr().Zone() != "" {
		return netip.AddrPort{}, false
	}
	ip := p.Addr().Unmap()
	if !ip.IsGlobalUnicast() && !ip.IsLoopback() {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip, p.Port()), true
}

var specialNets = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2001::/32"),
}

func (t *TCP) allowed(ip, source netip.Addr) bool {
	ip = ip.Unmap()
	source = source.Unmap()
	if ip.IsLoopback() {
		return t.discovery.loopback && source.IsLoopback()
	}
	if ip.IsPrivate() {
		return t.cfg.AllowLAN && (source.IsPrivate() || source.IsLoopback())
	}
	if !ip.IsGlobalUnicast() || ip.Is6() && ip.As16()[0]&0xe0 != 0x20 {
		return false
	}
	for _, prefix := range specialNets {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

func (t *TCP) initDiscovery() error {
	if t.cfg.MaxPeers == 0 {
		t.cfg.MaxPeers = 48
	}
	if t.cfg.MaxPeers < 2 || t.cfg.MaxPeers > 256 || len(t.cfg.Seeds) > maxBook {
		return errors.New("max-peers must be 2..256 and at most 128 seeds are supported")
	}
	listen, err := net.ResolveTCPAddr("tcp", t.cfg.ListenAddr)
	if err != nil {
		return err
	}
	d := &t.discovery
	*d = discovery{loopback: listen.IP.IsLoopback(), seeds: map[string]bool{}, committee: map[string]bool{}, verified: map[string]time.Time{}, dialing: map[string]bool{}, retry: map[string]time.Time{}, failures: map[string]int{}, inbound: make(chan struct{}, 32), dirty: make(chan struct{}, 1)}
	if t.cfg.AdvertiseAddr != "" {
		a, ok := parseEndpoint(t.cfg.AdvertiseAddr)
		if !ok || !t.allowed(a.Addr(), a.Addr()) || d.loopback != a.Addr().IsLoopback() {
			return errors.New("advertised IP:port must be a reachable address in the listener scope")
		}
		t.cfg.AdvertiseAddr = a.String()
	}
	t.refreshCommittee()
	for _, name := range t.cfg.Seeds {
		if name == "" {
			continue
		}
		host, port, err := net.SplitHostPort(name)
		if err != nil || host == "" {
			return fmt.Errorf("invalid seed %q", name)
		}
		p, err := net.LookupPort("tcp", port)
		if err != nil || p < 1024 {
			return fmt.Errorf("invalid seed port %q", port)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		cancel()
		if err != nil {
			log.Printf("seed %s unavailable: %v", name, err)
			continue
		}
		for _, ip := range ips {
			if len(d.seeds) >= maxBook {
				break
			}
			addr := netip.AddrPortFrom(ip.Unmap(), uint16(p)).String()
			if _, ok := parseEndpoint(addr); !ok {
				continue
			}
			d.seeds[addr] = true
			t.known[addr] = struct{}{}
		}
	}
	if t.cfg.PeerBookPath == "" {
		return nil
	}
	f, err := os.Open(t.cfg.PeerBookPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	var book peerBook
	raw, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil {
		return err
	}
	if len(raw) > 65536 || json.Unmarshal(raw, &book) != nil || book.Genesis != t.cfg.GenesisHash || book.Network != t.cfg.NetworkID || len(book.Peers) > maxBook {
		log.Print("ignoring invalid or unrelated peer cache")
		return nil
	}
	for _, s := range book.Peers {
		if a, ok := parseEndpoint(s); ok && t.allowed(a.Addr(), a.Addr()) {
			t.known[a.String()] = struct{}{}
			d.verified[a.String()] = time.Time{}
		}
	}
	return nil
}

func (t *TCP) peerAddress(conn net.Conn, outbound bool, claim string) (string, bool) {
	remote := conn.RemoteAddr().(*net.TCPAddr).AddrPort()
	ip := remote.Addr().Unmap()
	if outbound {
		return netip.AddrPortFrom(ip, remote.Port()).String(), t.allowed(ip, ip)
	}
	if a, ok := parseEndpoint(claim); ok && a.Addr() == ip && t.allowed(ip, ip) && a.String() != t.Addr() {
		return a.String(), true
	}
	return "inbound/" + remote.String(), false
}

func (t *TCP) refreshCommittee() {
	if t.cfg.CommitteeIDs == nil {
		return
	}
	active := make(map[string]bool)
	for _, id := range t.cfg.CommitteeIDs() {
		active[id] = true
	}
	t.mu.Lock()
	t.discovery.committee = active
	t.mu.Unlock()
}

func (t *TCP) ValidatorPeerCount() int {
	t.refreshCommittee()
	t.mu.RLock()
	defer t.mu.RUnlock()
	n := 0
	for _, p := range t.peers {
		if !p.syncOnly.Load() && !p.revoked.Load() && t.discovery.committee[p.id] {
			n++
		}
	}
	return n
}

func (t *TCP) allowPeerLocked(p *tcpPeer) bool {
	if t.discovery.committee[p.id] {
		return true
	}
	count, in := 0, 0
	for _, other := range t.peers {
		if t.discovery.committee[other.id] {
			continue
		}
		count++
		if !other.outbound {
			in++
		}
	}
	return count < t.cfg.MaxPeers && (p.outbound || in < t.cfg.MaxPeers-max(1, t.cfg.MaxPeers/4))
}

func (t *TCP) forgetLocked(addr string) {
	delete(t.known, addr)
	delete(t.discovery.retry, addr)
	delete(t.discovery.failures, addr)
	delete(t.discovery.verified, addr)
}
func (t *TCP) recordPeerLocked(addr string) {
	d := &t.discovery
	if addr == t.address {
		return
	}
	if len(d.verified) >= maxBook {
		if _, ok := d.verified[addr]; !ok {
			var victim string
			for a, seen := range d.verified {
				if t.peers[a] == nil && !d.seeds[a] && (victim == "" || seen.Before(d.verified[victim])) {
					victim = a
				}
			}
			if victim != "" {
				t.forgetLocked(victim)
			} else {
				return
			}
		}
	}
	if _, ok := t.known[addr]; !ok && len(t.known) >= maxKnown {
		for candidate := range t.known {
			_, pinned := d.verified[candidate]
			if !pinned && !d.seeds[candidate] && !d.dialing[candidate] {
				t.forgetLocked(candidate)
				break
			}
		}
		if len(t.known) >= maxKnown {
			return
		}
	}
	t.known[addr] = struct{}{}
	d.verified[addr] = time.Now()
	select {
	case d.dirty <- struct{}{}:
	default:
	}
}
func (t *TCP) learnFrom(peer *tcpPeer, names []string) {
	remote := peer.conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr()
	t.mu.Lock()
	defer t.mu.Unlock()
	if time.Since(peer.lastExchange) < time.Second {
		return
	}
	peer.lastExchange = time.Now()
	for _, s := range names[:min(len(names), maxGossip)] {
		p, ok := parseEndpoint(s)
		if !ok || !t.allowed(p.Addr(), remote) || p.String() == t.address || len(t.known) >= maxKnown {
			continue
		}
		t.known[p.String()] = struct{}{}
	}
}
func (t *TCP) shareWith(p *tcpPeer) []string {
	remote := p.conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr()
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]string, 0, maxGossip)
	for addr, seen := range t.discovery.verified {
		if addr == p.address || addr == t.address || seen.IsZero() {
			continue
		}
		a, ok := parseEndpoint(addr)
		if ok && t.allowed(a.Addr(), remote) {
			out = append(out, addr)
		}
		if len(out) == maxGossip {
			break
		}
	}
	return out
}
func (t *TCP) connectKnown(ctx context.Context) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	d := &t.discovery
	var batch []string
	now := time.Now()
	for tier := 0; tier < 3; tier++ {
		for addr := range t.known {
			if len(d.dialing) >= maxDials {
				break
			}
			if addr == t.address || t.peers[addr] != nil || d.dialing[addr] || now.Before(d.retry[addr]) {
				continue
			}
			_, verified := d.verified[addr]
			if (tier == 0 && !d.seeds[addr]) || (tier == 1 && !verified) {
				continue
			}
			if !d.seeds[addr] && len(t.peers)+len(d.dialing) >= t.cfg.MaxPeers+len(d.committee) {
				continue
			}
			d.dialing[addr] = true
			batch = append(batch, addr)
		}
	}
	t.mu.Unlock()
	for _, addr := range batch {
		go t.dial(ctx, addr)
	}
}
func (t *TCP) dial(ctx context.Context, addr string) {
	dialer := net.Dialer{Timeout: 2 * time.Second}
	if conn, err := dialer.DialContext(ctx, "tcp", addr); err == nil {
		t.handshake(ctx, conn, true)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	d := &t.discovery
	delete(d.dialing, addr)
	if t.peers[addr] != nil {
		delete(d.failures, addr)
		delete(d.retry, addr)
		return
	}
	if _, known := t.known[addr]; !known {
		return
	}
	n := min(d.failures[addr]+1, 8)
	if _, verified := d.verified[addr]; !verified && !d.seeds[addr] && n >= 3 {
		t.forgetLocked(addr)
		return
	}
	d.failures[addr] = n
	d.retry[addr] = time.Now().Add(min(time.Minute, t.cfg.ReconnectInterval<<min(n-1, 6)))
}

func (t *TCP) saveBook() error {
	if t.cfg.PeerBookPath == "" {
		return nil
	}
	book := peerBook{Network: t.cfg.NetworkID, Genesis: t.cfg.GenesisHash}
	t.mu.RLock()
	for addr := range t.discovery.verified {
		if addr != t.address {
			book.Peers = append(book.Peers, addr)
		}
	}
	t.mu.RUnlock()
	sort.Strings(book.Peers)
	raw, err := json.MarshalIndent(book, "", "  ")
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(t.cfg.PeerBookPath), ".peers-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err = file.Write(raw); err == nil {
		err = file.Sync()
	}
	if e := file.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(file.Name(), t.cfg.PeerBookPath)
}
func (t *TCP) exchange(ctx context.Context) {
	defer close(t.discovery.done)
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	flush := time.NewTicker(500 * time.Millisecond)
	defer flush.Stop()
	dirty := false
	save := func() {
		if dirty {
			if err := t.saveBook(); err != nil {
				log.Printf("peer cache: %v", err)
			} else {
				dirty = false
			}
		}
	}
	for {
		select {
		case <-ctx.Done():
			dirty = true
			save()
			return
		case <-t.discovery.dirty:
			dirty = true
		case <-flush.C:
			save()
		case <-ticker.C:
			t.refreshCommittee()
			t.mu.RLock()
			peers := make([]*tcpPeer, 0, len(t.peers))
			for _, p := range t.peers {
				peers = append(peers, p)
			}
			t.mu.RUnlock()
			for _, p := range peers {
				if t.cfg.AuthorizeNode != nil && !p.checkPossession(time.Now()) {
					p.close()
					continue
				}
				_ = p.send(wireMessage{Type: "peers", Peers: t.shareWith(p)})
			}
			if t.cfg.SyncFollower && t.handlers.Height != nil && len(peers) > 0 {
				_ = t.RequestFinalizedFrom(ctx, t.handlers.Height()+1)
			}
		}
	}
}
func (t *TCP) KnownPeerCount() int { t.mu.RLock(); defer t.mu.RUnlock(); return len(t.known) }
