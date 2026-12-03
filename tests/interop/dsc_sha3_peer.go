// Standalone test process. Only this executable imports the comparison module.
package main

import (
	"bytes"
	"fmt"
	"github.com/dscsystems/go-iec61850/ethernet"
	"github.com/dscsystems/go-iec61850/goose"
	"github.com/dscsystems/go-iec61850/sv"
	"io"
	"os"
	"strconv"
	"time"

	r "github.com/dscsystems/go-iec61850/rsession"
)

func exchange() error {
	if len(os.Args) != 4 && len(os.Args) != 5 {
		return fmt.Errorf("expected version, signature and session ID")
	}
	var args [3]int
	for i, arg := range os.Args[1:4] {
		n, err := strconv.Atoi(arg)
		if err != nil {
			return err
		}
		args[i] = n
	}
	key := r.Key{ID: 7, Material: bytes.Repeat([]byte{0x51}, 32), Sig: r.SigAlgorithm(args[1])}
	keys, err := r.NewKeyStore(key)
	if err != nil {
		return err
	}
	if len(os.Args) == 5 {
		return udpExchange(args, keys, os.Args[4])
	}
	packet, err := io.ReadAll(io.LimitReader(os.Stdin, 65508))
	if err != nil {
		return err
	}
	s, err := r.Unmarshal(packet, keys)
	if err != nil {
		return err
	}
	if !s.Signed || s.KeyID != 7 || int(s.Version) != args[0] || int(s.SI) != args[2] || s.Number != 42 || len(s.Payloads) != 1 {
		return fmt.Errorf("unexpected session")
	}
	p := s.Payloads[0]
	if int(p.Type) != args[2]-0x20 || p.AppID != 0x4001 || !p.Simulation || !bytes.Equal(p.APDU, []byte{1, 2, 3}) {
		return fmt.Errorf("unexpected payload")
	}
	packet[len(packet)-1] ^= 1
	if _, err := r.Unmarshal(packet, keys); err == nil {
		return fmt.Errorf("accepted damaged signature")
	}
	s.Number++
	reply, err := r.Marshal(s, &key, nil)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(reply)
	return err
}

// One continuous session per scenario. Receive performs key lookup and replay
// filtering before delivering a payload. Send uses the store's active key.
func udpExchange(args [3]int, keys *r.KeyStore, remote string) error {
	session, err := r.Open(r.Config{Listen: "127.0.0.1:0", Remote: remote, Version: args[0], Keys: keys, ReplayReset: -1})
	if err != nil {
		return err
	}
	defer session.Close()
	timer := time.AfterFunc(10*time.Second, func() { session.Close() })
	defer timer.Stop()
	fmt.Println(session.LocalAddr())
	for step := 0; step < 4; step++ {
		id := uint32(7 + step/2)
		if step == 2 {
			if err := keys.Add(r.Key{ID: id, Material: bytes.Repeat([]byte{0xa2}, 32), Sig: r.SigAlgorithm(args[1])}); err != nil {
				return err
			}
			if err := keys.SetActive(id); err != nil {
				return err
			}
			keys.Remove(7)
		}
		frame, err := session.ReadFrame()
		if err != nil {
			return err
		}
		switch r.SessionID(args[2]) {
		case r.SIGOOSE:
			msg, err := goose.Parse(frame.Payload)
			if err != nil {
				return err
			}
			if frame.EtherType != ethernet.EtherTypeGOOSE || msg.AppID != 0x1000 || msg.StNum != uint32(step+1) {
				return fmt.Errorf("unexpected GOOSE delivery at step %d", step)
			}
		case r.SISV:
			msg, err := sv.Parse(frame.Payload)
			if err != nil {
				return err
			}
			if frame.EtherType != ethernet.EtherTypeSV || msg.AppID != 0x4000 || len(msg.ASDUs) != 1 || msg.ASDUs[0].SmpCnt != uint16(step) {
				return fmt.Errorf("unexpected SV delivery at step %d", step)
			}
		default:
			return fmt.Errorf("unexpected SI")
		}
		if err := session.WriteFrame(frame); err != nil {
			return err
		}
	}
	counts := session.Stats()
	if counts != (r.Stats{Accepted: 4, Replayed: 2, UnknownKey: 1}) {
		return fmt.Errorf("wrong UDP counters: %+v", counts)
	}
	return nil
}

func main() {
	if err := exchange(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
