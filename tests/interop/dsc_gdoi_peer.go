// Standalone integration peer. Only this test executable imports the external GDOI module.
package main

import (
	"bufio"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/asn1"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/dscsystems/go-iec61850/gdoi"
	r "github.com/dscsystems/go-iec61850/rsession"
)

// Test-only stream identifiers, distinct from assigned IEC identifiers.
func groupID(kind string) (gdoi.GroupID, error) {
	n := 0
	switch kind {
	case "goose":
		n = 1
	case "sv":
		n = 2
	default:
		return gdoi.GroupID{}, fmt.Errorf("unknown stream")
	}
	return gdoi.GroupID{OID: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, n}}, nil
}

type state struct {
	Active  *gdoi.TEK
	Stream  string
	Expires time.Time
}

func issue(kind string, group gdoi.GroupID) (state, error) {
	tek, err := gdoi.NewTEK(group.OID, nil, gdoi.AuthHMACSHA256128, gdoi.EncNone, time.Hour)
	return state{&tek, kind, time.Now().Add(time.Hour)}, err
}

func save(path string, box cipher.AEAD, s state) error {
	plain, err := json.Marshal(s)
	if err != nil {
		return err
	}
	// NewGCMWithRandomNonce prepends its random nonce to the sealed state.
	if err = os.WriteFile(path+".next", box.Seal(nil, nil, plain, nil), 0600); err != nil {
		return err
	}
	return os.Rename(path+".next", path)
}

func serve(mode, kind, path string, psk []byte, group gdoi.GroupID) error {
	wrap := make([]byte, 32)
	if _, err := io.ReadFull(os.Stdin, wrap); err != nil {
		return err
	}
	block, err := aes.NewCipher(wrap)
	if err != nil {
		return err
	}
	box, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return err
	}
	var s state
	switch mode {
	case "create":
		if _, err = os.Stat(path); !os.IsNotExist(err) {
			return fmt.Errorf("state already exists or inaccessible")
		}
		s, err = issue(kind, group)
		if err != nil {
			return err
		}
		if err = save(path, box, s); err != nil {
			return err
		}
	case "resume":
		sealed, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		plain, err := box.Open(nil, nil, sealed, nil)
		if err != nil {
			return err
		}
		if err = json.Unmarshal(plain, &s); err != nil {
			return err
		}
		if s.Stream != kind {
			return fmt.Errorf("wrong restored group")
		}
	default:
		return fmt.Errorf("unknown authority mode")
	}
	keys := &gdoi.Group{}
	if s.Active != nil {
		s.Active.Lifetime = time.Until(s.Expires)
		if s.Active.Lifetime <= 0 {
			return fmt.Errorf("test lease expired")
		}
		if err = keys.Add(*s.Active); err != nil {
			return err
		}
	}
	server, err := gdoi.NewServer(gdoi.ServerConfig{PSK: func(a net.Addr) []byte {
		if a.(*net.UDPAddr).IP.IsLoopback() {
			return psk
		}
		return nil
	}, Authorize: func(_ gdoi.Peer, id gdoi.GroupID) bool { return id.OID.Equal(group.OID) && len(id.Selector) == 0 }})
	if err != nil {
		return err
	}
	server.AddGroup(group, keys)
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer socket.Close()
	go server.Serve(socket)
	fmt.Println(socket.LocalAddr())
	commands := bufio.NewScanner(os.Stdin)
	for commands.Scan() {
		if s.Active == nil {
			return fmt.Errorf("group is already withdrawn")
		}
		old := s.Active.SPI
		switch commands.Text() {
		case "rotate":
			s, err = issue(kind, group)
			if err != nil {
				return err
			}
			if err = keys.Add(*s.Active); err != nil {
				return err
			}
		case "withdraw":
			s.Active = nil
		default:
			return fmt.Errorf("unknown authority command")
		}
		keys.Remove(old)
		if err = save(path, box, s); err != nil {
			return err
		}
		fmt.Println("COMMITTED")
	}
	return commands.Err()
}

// Each invocation is a new GDOI member. Its sole result goes over a private
// pipe to its local Rust endpoint. No traffic key is taken from authority state.
func pull(address string, psk []byte, group gdoi.GroupID) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	reg, err := gdoi.Register(ctx, gdoi.MemberConfig{Server: address, Credentials: gdoi.Credentials{PSK: psk}}, group)
	if err != nil {
		var denial *gdoi.NotifyError
		if errors.As(err, &denial) && denial.Type == 18 {
			_, err = os.Stdout.Write([]byte{0})
			return err
		}
		return err
	}
	if len(reg.TEKs) != 1 {
		return fmt.Errorf("expected one authorised TEK")
	}
	tek := reg.TEKs[0]
	if !tek.OID.Equal(group.OID) || len(tek.Selector) != 0 || tek.ActivationDelay != 0 || tek.Lifetime <= 0 {
		return fmt.Errorf("unexpected TEK policy")
	}
	k, err := tek.RSessionKey()
	if err != nil {
		return err
	}
	if k.Sig != r.SigHMACSHA256_128 || k.Sec != r.SecNone || len(k.Material) != 32 {
		return fmt.Errorf("unexpected traffic algorithm")
	}
	result := binary.BigEndian.AppendUint32([]byte{1}, k.ID)
	_, err = os.Stdout.Write(append(result, k.Material...))
	return err
}

func run() error {
	if len(os.Args) != 4 {
		return fmt.Errorf("expected operation, stream and endpoint or state path")
	}
	group, err := groupID(os.Args[2])
	if err != nil {
		return err
	}
	psk := make([]byte, 32)
	if _, err = io.ReadFull(os.Stdin, psk); err != nil {
		return err
	}
	if os.Args[1] == "pull" {
		return pull(os.Args[3], psk, group)
	}
	return serve(os.Args[1], os.Args[2], os.Args[3], psk, group)
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
