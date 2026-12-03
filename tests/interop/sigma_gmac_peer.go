// Standalone loopback peer built in the separately pinned cB-Sigma module.
package main

import (
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/cB-Sigma/iec61850/goose"
)

func main() {
	if err := exchange(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func exchange() error {
	if len(os.Args) != 3 {
		return fmt.Errorf("expected MAC name and public test key")
	}
	material, err := hex.DecodeString(os.Args[2])
	if err != nil || (len(material) != 16 && len(material) != 32) {
		return fmt.Errorf("invalid test key")
	}
	spec := goose.KeySpec{KeyID: 7, MAC: os.Args[1], Key: os.Args[2]}
	keys, err := goose.NewKeyStore(goose.KeyStoreOptions{Keys: []goose.KeySpec{spec}}, time.Now())
	if err != nil {
		return err
	}
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer sock.Close()
	fmt.Println(sock.LocalAddr())
	for index, kind := range []byte{goose.SIGOOSE, goose.SISV} {
		if err = sock.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			return err
		}
		var data [2048]byte
		n, source, err := sock.ReadFromUDP(data[:])
		if err != nil {
			return err
		}
		spdu, security, err := goose.OpenRoutable(data[:n], keys, time.Now())
		if err != nil {
			return err
		}
		if security == nil || security.Key == nil || spdu.SI != kind || spdu.Number != uint32(index) {
			return fmt.Errorf("unexpected authenticated session")
		}
		frames, err := spdu.Frames()
		if err != nil {
			return err
		}
		if len(frames) != 1 || !frames[0].Routable || (kind == goose.SIGOOSE && frames[0].GOOSE == nil) || (kind == goose.SISV && frames[0].SV == nil) {
			return fmt.Errorf("missing routed application frame")
		}
		spdu.Number += 100
		reply, err := goose.SealRoutable(*spdu, security.Key, 0, 0, nil)
		if err != nil {
			return err
		}
		if _, err = sock.WriteToUDP(reply, source); err != nil {
			return err
		}
	}
	return nil
}
