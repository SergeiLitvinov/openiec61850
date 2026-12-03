// Standalone interoperability executable. Certificates and group keys exist only in memory.
package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"

	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	g "github.com/cB-Sigma/iec62351/gdoi"
	k "github.com/cB-Sigma/iec62351/keymgmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Observe the center's outgoing UDP bytes. The member still receives the original packet.
type observedCenter struct {
	net.PacketConn
	mu   sync.Mutex
	push []byte
}

func (s *observedCenter) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) >= 28 && p[18] == 33 {
		s.mu.Lock()
		s.push = append(s.push[:0], p...)
		s.mu.Unlock()
	}
	return s.PacketConn.WriteTo(p, addr)
}
func (s *observedCenter) reportPush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.push) == 0 || len(s.push) > 65535 {
		return fmt.Errorf("missing UDP push")
	}
	if err := binary.Write(os.Stdout, binary.BigEndian, uint16(len(s.push))); err != nil {
		return err
	}
	_, err := os.Stdout.Write(s.push)
	s.push = nil
	return err
}

func identity(name string, issuer *k.Identity) (*k.Identity, error) {
	return certificate(name, issuer, issuer == nil)
}

func certificate(name string, issuer *k.Identity, authority bool) (*k.Identity, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	c := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}
	parent, signer := c, key
	if authority {
		c.IsCA = true
		c.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}
	if issuer != nil {
		parent = issuer.Cert
		signer = issuer.Key.(*ecdsa.PrivateKey)
	}
	der, err := x509.CreateCertificate(rand.Reader, c, parent, key.Public(), signer)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return &k.Identity{Cert: cert, Key: key}, err
}

// Trusted provisioning for the disposable STM32 fixture, via a private pipe.
func boardContext(srv *g.Server, center *k.Identity, group g.GroupID, next uint32) error {
	raw, err := srv.ExportState()
	if err != nil {
		return err
	}
	var state struct {
		Groups []struct {
			KEK struct {
				SPI, Key, IV []byte
				Seq          uint32
			}
		}
	}
	if err = json.Unmarshal(raw, &state); err != nil || len(state.Groups) != 1 {
		return fmt.Errorf("missing board association")
	}
	kek := state.Groups[0].KEK
	if len(kek.SPI) != 16 || len(kek.Key) != 32 || len(kek.IV) != 16 {
		return fmt.Errorf("unsupported KEK")
	}
	oid, err := asn1.Marshal(group.OID)
	if err != nil {
		return err
	}
	groupBytes := append([]byte{byte(len(oid))}, oid...)
	groupBytes = binary.BigEndian.AppendUint16(groupBytes, uint16(len(group.Selector)))
	groupBytes = append(groupBytes, group.Selector...)
	if len(groupBytes) > 64 {
		return fmt.Errorf("fixture selector too long")
	}
	pub := center.Cert.PublicKey.(*ecdsa.PublicKey)
	data := append([]byte{}, kek.SPI...)
	data = append(data, kek.Key...)
	data = append(data, kek.IV...)
	data = append(data, elliptic.Marshal(pub.Curve, pub.X, pub.Y)...)
	data = binary.BigEndian.AppendUint32(data, kek.Seq)
	data = binary.BigEndian.AppendUint32(data, next)
	data = append(data, byte(len(groupBytes)))
	var selector [64]byte
	copy(selector[:], groupBytes)
	_, err = os.Stdout.Write(append(data, selector[:]...))
	return err
}

func denied(ctx context.Context, m *g.Member, group g.GroupID) error {
	_, err := m.Pull(ctx, group)
	var n *g.NotifyError
	if !errors.As(err, &n) || n.Type != g.NotifyAuthenticationFailed {
		return fmt.Errorf("expected explicit registration refusal, got %v", err)
	}
	return nil
}

// Only export key records from a successful member registration, over stdout's private pipe.
func record(t *g.TEK, group g.GroupID) error {
	if !t.Group.Equal(group) || t.SPI == 0 || t.AuthAlg != g.AuthHMACSHA256128 || t.EncAlg != g.EncNone || len(t.IntegrityKey) != 32 || t.Lifetime <= t.ATD {
		return fmt.Errorf("unexpected TEK policy")
	}
	b := binary.BigEndian.AppendUint32(nil, t.SPI)
	b = binary.BigEndian.AppendUint32(b, t.ATD)
	b = binary.BigEndian.AppendUint32(b, t.Lifetime)
	_, err := os.Stdout.Write(append(b, t.IntegrityKey...))
	return err
}

func waitEvent(ctx context.Context, ch <-chan g.PushEvent, match func(g.PushEvent) bool) error {
	for {
		select {
		case event := <-ch:
			if match(event) {
				return nil
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func replacementCenter(ctx context.Context, group g.GroupID, members []*k.Identity) error {
	root, err := identity("replacement root", nil)
	if err != nil {
		return err
	}
	center, err := identity("test KDC", root)
	if err != nil {
		return err
	}
	verify := &k.Verifier{Roots: []*x509.Certificate{root.Cert}}
	var subjects []string
	for _, member := range members {
		subjects = append(subjects, member.Cert.Subject.String())
	}
	srv, err := g.NewServer(g.ServerConfig{Identity: center, Verifier: verify, Groups1: []uint16{14},
		Groups: []g.GroupPolicy{{ID: group, AuthAlg: g.AuthHMACSHA256128, EncAlg: g.EncNone,
			KeyLifetime: time.Minute, Overlap: 10 * time.Second, Members: subjects}}})
	if err != nil {
		return err
	}
	sock, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer sock.Close()
	go srv.Serve(ctx, sock)
	pull := func(id *k.Identity) ([]*g.TEK, error) {
		m, err := g.NewMember(g.MemberConfig{KDC: sock.LocalAddr().String(), Identity: id, Verifier: verify,
			Groups: []uint16{14}, KDCSubjects: []string{center.Cert.Subject.String()}})
		if err != nil {
			return nil, err
		}
		defer m.Close()
		return m.Pull(ctx, group)
	}
	for _, old := range members {
		_, err := pull(old)
		var refusal *g.NotifyError
		if !errors.As(err, &refusal) || refusal.Type != g.NotifyInvalidCertificate {
			return fmt.Errorf("expected retired CA refusal, got %v", err)
		}
		fresh, err := identity(old.Cert.Subject.CommonName, root)
		if err != nil {
			return err
		}
		keys, err := pull(fresh)
		if err != nil {
			return err
		}
		if len(keys) == 0 || keys[0].ATD != 0 {
			return fmt.Errorf("missing active replacement key")
		}
		if err := record(keys[0], group); err != nil {
			return err
		}
	}
	return nil
}

func scenario(stream string, missed, rollover bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	oid := g.OIDUDPAddrGOOSE
	if stream == "sv" {
		oid = g.OIDUDPAddrSV
	} else if stream != "goose" {
		return fmt.Errorf("wrong stream")
	}
	selector, err := (g.UDPAddr{IP: netip.MustParseAddr("239.192.0.1"), DSRef: "IED/LLN0$" + stream}).Marshal()
	if err != nil {
		return err
	}
	group := g.GroupID{OID: oid, Selector: selector}
	ca, err := identity("test root", nil)
	if err != nil {
		return err
	}
	center, err := identity("test KDC", ca)
	if err != nil {
		return err
	}
	verify := &k.Verifier{Roots: []*x509.Certificate{ca.Cert}}
	var ids []*k.Identity
	var subjects []string
	for _, name := range []string{"publisher", "subscriber", "retired", "unlisted"} {
		id, err := identity(name, ca)
		if err != nil {
			return err
		}
		ids = append(ids, id)
		subjects = append(subjects, id.Cert.Subject.String())
	}
	base := time.Now()
	var seconds atomic.Int64
	now := func() time.Time { return base.Add(time.Duration(seconds.Load()) * time.Second) }
	srv, err := g.NewServer(g.ServerConfig{Identity: center, Verifier: verify, Groups1: []uint16{14}, Now: now, Groups: []g.GroupPolicy{{ID: group, AuthAlg: g.AuthHMACSHA256128, EncAlg: g.EncNone, KeyLifetime: time.Minute, Overlap: 10 * time.Second, Members: subjects[:3], Push: true}}})
	if err != nil {
		return err
	}
	sock, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer sock.Close()
	observed := &observedCenter{PacketConn: sock}
	go srv.Serve(ctx, observed)
	var members []*g.Member
	var events []chan g.PushEvent
	makeMember := func(i int, ch chan g.PushEvent) (*g.Member, error) {
		return g.NewMember(g.MemberConfig{KDC: sock.LocalAddr().String(), Identity: ids[i], Verifier: verify, Groups: []uint16{14}, KDCSubjects: []string{center.Cert.Subject.String()}, Now: now, OnPush: func(e g.PushEvent) {
			select {
			case ch <- e:
			case <-ctx.Done():
			}
		}})
	}
	var next uint32
	for i := range ids {
		ch := make(chan g.PushEvent, 16)
		m, err := makeMember(i, ch)
		if err != nil {
			return err
		}
		defer m.Close()
		if i == 3 {
			if err = denied(ctx, m, group); err != nil {
				return err
			}
			break
		}
		members = append(members, m)
		events = append(events, ch)
		keys, err := m.Pull(ctx, group)
		if err != nil {
			return err
		}
		if len(keys) != 2 || keys[0].ATD != 0 || keys[1].ATD != 50 {
			return fmt.Errorf("unexpected activation schedule")
		}
		if i < 2 {
			for _, t := range keys {
				if err = record(t, group); err != nil {
					return err
				}
			}
			next = keys[1].SPI
		}
	}
	board := os.Getenv("OPENIEC_BOARD_SIGNED_PUSH") == "1"
	if board {
		if err = boardContext(srv, center, group, next); err != nil {
			return err
		}
	}
	commands := bufio.NewReader(os.Stdin)
	command := func(expected string) error {
		s, err := commands.ReadString('\n')
		if err != nil {
			return err
		}
		if s != expected+"\n" {
			return fmt.Errorf("unexpected command")
		}
		return nil
	}
	if missed {
		// Tear down the subscriber's actual UDP socket before the server emits
		// its push. A fresh member must recover without the previous KEK.
		if err = members[1].Close(); err != nil {
			return err
		}
		if err = command("revoke"); err != nil {
			return err
		}
		srv.Revoke(subjects[2])
		if err = waitEvent(ctx, events[0], func(e g.PushEvent) bool { return e.Unknown }); err != nil {
			return err
		}
		fresh, err := members[0].Pull(ctx, group)
		if err != nil {
			return err
		}
		if len(fresh) != 2 || fresh[0].ATD != 0 {
			return fmt.Errorf("bad post-revocation policy")
		}
		if err = record(fresh[0], group); err != nil {
			return err
		}
		if err = command("reconnect"); err != nil {
			return err
		}
		joined, err := makeMember(1, make(chan g.PushEvent, 16))
		if err != nil {
			return err
		}
		defer joined.Close()
		got, err := joined.Pull(ctx, group)
		if err != nil {
			return err
		}
		if len(got) != 2 || got[0].SPI != fresh[0].SPI || got[0].ATD != 0 {
			return fmt.Errorf("reconnected member has stale policy")
		}
		return record(got[0], group)
	}
	if err = command("activate"); err != nil {
		return err
	}
	seconds.Store(50)
	srv.Tick()
	for _, ch := range events[:2] {
		err = waitEvent(ctx, ch, func(e g.PushEvent) bool {
			if e.Unknown || !e.Group.Equal(group) {
				return false
			}
			for _, t := range e.TEKs {
				if t.SPI == next && t.ATD == 0 {
					return true
				}
			}
			return false
		})
		if err != nil {
			return fmt.Errorf("verified rotation push: %w", err)
		}
	}
	if err = observed.reportPush(); err != nil {
		return err
	}
	if board {
		return nil
	}
	if err = command("revoke"); err != nil {
		return err
	}
	srv.Revoke(subjects[2])
	// An unrecognised KEK triggers authenticated refresh. It cannot authorise any key change.
	for _, ch := range events[:2] {
		if err = waitEvent(ctx, ch, func(e g.PushEvent) bool { return e.Unknown }); err != nil {
			return fmt.Errorf("revocation notification: %w", err)
		}
	}
	if err = observed.reportPush(); err != nil {
		return err
	}
	for _, m := range members[:2] {
		keys, err := m.Pull(ctx, group)
		if err != nil {
			return err
		}
		if len(keys) != 2 || keys[0].ATD != 0 || keys[0].SPI == next {
			return fmt.Errorf("old epoch survived withdrawal")
		}
		if err = record(keys[0], group); err != nil {
			return err
		}
	}
	retired, err := makeMember(2, make(chan g.PushEvent, 2))
	if err != nil {
		return err
	}
	defer retired.Close()
	if err := denied(ctx, retired, group); err != nil {
		return err
	}
	if rollover {
		return replacementCenter(ctx, group, ids[:2])
	}
	return nil
}

// Standalone center for a physical member. The commissioning record contains
// only the member identity, the center pin and selectors. No group keys.
// Only transient private pipes carry the successor process credentials.
type successorState struct{ CA, Board, Center, CenterKey, Publisher, PublisherKey []byte }

func sendBlob(b []byte) error {
	if len(b) > 65535 {
		return fmt.Errorf("fixture record too large")
	}
	if err := binary.Write(os.Stdout, binary.BigEndian, uint16(len(b))); err != nil {
		return err
	}
	_, err := os.Stdout.Write(b)
	return err
}
func restoreIdentity(cert, key []byte) (*k.Identity, error) {
	c, err := x509.ParseCertificate(cert)
	if err != nil {
		return nil, err
	}
	out := &k.Identity{Cert: c}
	if key != nil {
		out.Key, err = x509.ParseECPrivateKey(key)
	}
	return out, err
}
func nativeCenter(restarted, cold bool) error {
	var ca, issuing, center, board, publisher, successor *k.Identity
	var err error
	commands := bufio.NewReader(os.Stdin)
	if restarted {
		var n uint16
		if err = binary.Read(commands, binary.BigEndian, &n); err != nil {
			return err
		}
		blob := make([]byte, n)
		if _, err = io.ReadFull(commands, blob); err != nil {
			return err
		}
		var st successorState
		if err = json.Unmarshal(blob, &st); err != nil {
			return err
		}
		if ca, err = restoreIdentity(st.CA, nil); err != nil {
			return err
		}
		if board, err = restoreIdentity(st.Board, nil); err != nil {
			return err
		}
		if center, err = restoreIdentity(st.Center, st.CenterKey); err != nil {
			return err
		}
		if publisher, err = restoreIdentity(st.Publisher, st.PublisherKey); err != nil {
			return err
		}
	} else {
		if ca, err = identity("lab CA", nil); err != nil {
			return err
		}
		issuing = ca
		if cold {
			issuing, err = certificate("issuing CA", ca, true)
			if err != nil {
				return err
			}
		}
		if center, err = identity("lab center", issuing); err != nil {
			return err
		}
		if successor, err = identity("lab center", issuing); err != nil {
			return err
		}
		if board, err = identity("lab MCU", ca); err != nil {
			return err
		}
		if publisher, err = identity("lab publisher", ca); err != nil {
			return err
		}
	}
	verify := &k.Verifier{Roots: []*x509.Certificate{ca.Cert}}
	timeout := 2 * time.Minute
	if cold {
		verify.Intermediates = []*x509.Certificate{issuing.Cert}
		timeout = 7 * time.Hour
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	base := time.Now()
	var seconds atomic.Int64
	now := func() time.Time { return base.Add(time.Duration(seconds.Load()) * time.Second) }
	var policies []g.GroupPolicy
	for i, name := range []string{"goose", "sv"} {
		oid := g.OIDUDPAddrGOOSE
		if i == 1 {
			oid = g.OIDUDPAddrSV
		}
		selector, err := (g.UDPAddr{IP: netip.MustParseAddr("239.192.77.2"), DSRef: "IED/LLN0$" + name}).Marshal()
		if err != nil {
			return err
		}
		policies = append(policies, g.GroupPolicy{ID: g.GroupID{OID: oid, Selector: selector}, AuthAlg: g.AuthHMACSHA256128, EncAlg: g.EncNone, KeyLifetime: time.Minute, Overlap: 10 * time.Second, Members: []string{board.Cert.Subject.String(), publisher.Cert.Subject.String()}, Push: true})
	}
	srv, err := g.NewServer(g.ServerConfig{Identity: center, Verifier: verify, Groups1: []uint16{14}, Groups: policies, Now: now})
	if err != nil {
		return err
	}
	sock, err := net.ListenPacket("udp4", "192.168.77.1:12012")
	if err != nil {
		return err
	}
	defer sock.Close()
	if _, err = sock.WriteTo(nil, &net.UDPAddr{IP: net.IPv4(192, 168, 77, 2), Port: 12011}); err != nil {
		return err
	}
	serveCtx, stopServing := context.WithCancel(ctx)
	defer stopServing()
	stopped := make(chan error, 1)
	go func() { stopped <- srv.Serve(serveCtx, sock) }()
	gm, err := g.NewMember(g.MemberConfig{KDC: sock.LocalAddr().String(), Identity: publisher, Verifier: verify, Groups: []uint16{14}, Now: now})
	if err != nil {
		return err
	}
	defer gm.Close()
	for _, pol := range policies {
		keys, err := gm.Pull(ctx, pol.ID)
		if err != nil {
			return err
		}
		if len(keys) != 2 {
			return fmt.Errorf("publisher key count")
		}
		for _, key := range keys {
			if err = record(key, pol.ID); err != nil {
				return err
			}
		}
	}
	if cold {
		makeCRL := func(issuer *k.Identity, revoked *k.Identity, number int64) ([]byte, error) {
			list := &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: base.Add(-time.Minute), NextUpdate: base.Add(8 * time.Hour)}
			if revoked != nil {
				list.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: revoked.Cert.SerialNumber, RevocationTime: base.Add(-time.Minute)}}
			}
			return x509.CreateRevocationList(rand.Reader, list, issuer.Cert, issuer.Key)
		}
		rootList, err := makeCRL(ca, nil, 2)
		if err != nil {
			return err
		}
		issuingList, err := makeCRL(issuing, nil, 2)
		if err != nil {
			return err
		}
		var data []byte
		field := func(v []byte) { data = binary.BigEndian.AppendUint16(data, uint16(len(v))); data = append(data, v...) }
		for _, v := range [][]byte{board.Key.(*ecdsa.PrivateKey).D.FillBytes(make([]byte, 32)), board.Cert.Raw, board.Cert.RawSubject, center.Cert.RawSubject, ca.Cert.Raw, rootList, issuing.Cert.Raw, issuingList} {
			field(v)
		}
		for _, pol := range policies {
			gid, err := pol.ID.IDPayload()
			if err != nil {
				return err
			}
			field(gid[4:])
		}
		if err = sendBlob(data); err != nil {
			return err
		}
		updated, err := makeCRL(issuing, center, 3)
		if err != nil {
			return err
		}
		if err = sendBlob(updated); err != nil {
			return err
		}
		cmd, err := commands.ReadString('\n')
		if err != nil || cmd != "successor\n" {
			return fmt.Errorf("missing successor request")
		}
		state, err := srv.ExportState()
		if err != nil {
			return err
		}
		stopServing()
		if err = <-stopped; err != nil {
			return err
		}
		next, err := g.NewServer(g.ServerConfig{Identity: successor, Verifier: verify, Groups1: []uint16{14}, Groups: policies, Now: now, State: state})
		if err != nil {
			return err
		}
		nextSocket, err := net.ListenPacket("udp4", "192.168.77.1:12012")
		if err != nil {
			return err
		}
		defer nextSocket.Close()
		go next.Serve(ctx, nextSocket)
		cmd, err = commands.ReadString('\n')
		if err != nil || cmd != "finish\n" {
			return fmt.Errorf("cold acceptance interrupted")
		}
		return nil
	}
	if !restarted {
		crl := func(number int64, revoked bool) ([]byte, error) {
			list := &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: base.Add(-time.Minute), NextUpdate: base.Add(time.Hour)}
			if revoked {
				list.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: center.Cert.SerialNumber, RevocationTime: base.Add(-time.Second)}}
			}
			return x509.CreateRevocationList(rand.Reader, list, ca.Cert, ca.Key)
		}
		first, err := crl(1, false)
		if err != nil {
			return err
		}
		updated, err := crl(2, true)
		if err != nil {
			return err
		}
		data := board.Key.(*ecdsa.PrivateKey).D.FillBytes(make([]byte, 32))
		data = binary.BigEndian.AppendUint64(data, uint64(base.Unix()))
		field := func(b []byte) { data = binary.BigEndian.AppendUint16(data, uint16(len(b))); data = append(data, b...) }
		field(board.Cert.Raw)
		field(board.Cert.RawSubject)
		field(center.Cert.RawSubject)
		field(ca.Cert.Raw)
		crlOffset := len(data)
		field(first)
		tailOffset := len(data)
		for _, pol := range policies {
			gid, err := pol.ID.IDPayload()
			if err != nil {
				return err
			}
			field(gid[4:])
		}
		if err = sendBlob(data); err != nil {
			return err
		}
		if err = sendBlob(first); err != nil {
			return err
		}
		if err = sendBlob(updated); err != nil {
			return err
		}
		restartBundle := append([]byte{}, data[:crlOffset]...)
		restartBundle = binary.BigEndian.AppendUint16(restartBundle, uint16(len(updated)))
		restartBundle = append(restartBundle, updated...)
		restartBundle = append(restartBundle, data[tailOffset:]...)
		if err = sendBlob(restartBundle); err != nil {
			return err
		}
		sk, err := x509.MarshalECPrivateKey(successor.Key.(*ecdsa.PrivateKey))
		if err != nil {
			return err
		}
		pk, err := x509.MarshalECPrivateKey(publisher.Key.(*ecdsa.PrivateKey))
		if err != nil {
			return err
		}
		state, err := json.Marshal(successorState{ca.Cert.Raw, board.Cert.Raw, successor.Cert.Raw, sk, publisher.Cert.Raw, pk})
		if err != nil {
			return err
		}
		if err = sendBlob(state); err != nil {
			return err
		}
	}
	if cmd, err := commands.ReadString('\n'); err != nil || cmd != "activate\n" {
		return fmt.Errorf("missing activation")
	}
	seconds.Store(50)
	srv.Tick()
	if restarted {
		if cmd, err := commands.ReadString('\n'); err != nil || cmd != "offline-rotation\n" {
			return fmt.Errorf("missing offline rotation")
		}
		seconds.Store(125)
		srv.Tick()
		for _, pol := range policies {
			keys, err := gm.Pull(ctx, pol.ID)
			if err != nil {
				return err
			}
			if len(keys) != 2 || keys[0].ATD != 0 {
				return fmt.Errorf("missing fresh boot epoch")
			}
			if err = record(keys[0], pol.ID); err != nil {
				return err
			}
		}
	}
	if cmd, err := commands.ReadString('\n'); err != nil || cmd != "finish\n" {
		return fmt.Errorf("incomplete device test")
	}
	return nil
}

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "native-center" || os.Args[1] == "native-successor" || os.Args[1] == "cold-center") {
		if err := nativeCenter(os.Args[1] == "native-successor", os.Args[1] == "cold-center"); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	missed := len(os.Args) == 3 && os.Args[2] == "missed"
	rollover := len(os.Args) == 3 && os.Args[2] == "rollover"
	if len(os.Args) != 2 && !missed && !rollover {
		os.Exit(2)
	}
	if err := scenario(os.Args[1], missed, rollover); err != nil && err != io.EOF {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	} else if err != nil {
		os.Exit(1)
	}
}
