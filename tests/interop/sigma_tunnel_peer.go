// SPDX-License-Identifier: MIT OR Apache-2.0
// Standalone application using the pinned cB-Sigma encoder and frame subscriber.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/cB-Sigma/iec61850/goose"
	"github.com/cB-Sigma/iec61850/mms"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func fixture(s string) []byte {
	data, err := hex.DecodeString(s)
	check(err)
	return data
}

func main() {
	dest, err := net.ResolveUDPAddr("udp4", os.Args[1])
	check(err)
	if !dest.IP.IsLoopback() {
		panic("expected loopback")
	}
	sock, err := net.DialUDP("udp4", nil, dest)
	check(err)
	defer sock.Close()
	var keys *goose.KeyStore
	if len(os.Args) == 4 {
		keys, err = goose.NewKeyStore(goose.KeyStoreOptions{Keys: []goose.KeySpec{{KeyID: 7, MAC: os.Args[2], Key: os.Args[3]}}}, time.Now())
		check(err)
	}
	mac := net.HardwareAddr{1, 12, 205, 4, 0, 1}
	sv := goose.EncodeSV(goose.Frame{Dst: mac, Src: net.HardwareAddr{2, 0, 0, 0, 0, 1}, VLAN: -1, APPID: 0x4001,
		SV: &goose.SV{ASDUs: []goose.ASDU{{SvID: "MU", SmpCnt: 42, ConfRev: 3, SmpSynch: 2, SeqData: make([]byte, 8)}}}})
	g := goose.EncodeGOOSE(goose.Frame{Dst: mac, Src: net.HardwareAddr{2, 0, 0, 0, 0, 1}, VLAN: -1, APPID: 0x1001,
		GOOSE: &goose.GOOSE{GoCBRef: "LD0/LLN0$GO$cb", DatSet: "LD0/LLN0$ds", GoID: "lab", TAL: time.Second,
			T: time.Unix(1, 0), StNum: 3, SqNum: 4, ConfRev: 5, AllData: []mms.Data{mms.Boolean(true)}}})
	for _, si := range []byte{goose.SIMngt, goose.SITunnelled} {
		elements := []goose.Payload{{Tag: goose.PayloadMngt, Simulation: true, APPID: 7, APDU: fixture("601680010ca111a10f80024342a109020102020105020101")}, {Tag: goose.PayloadMngt, APPID: 8, APDU: fixture("601680010ca111a20f80024342a1091a01591a015a1a0158")}}
		if si == goose.SITunnelled {
			elements = []goose.Payload{{Tag: goose.PayloadTunnel, Simulation: true, APPID: 7, Dst: mac, TPIDTCI: 0x81008005, APDU: sv[12:]},
				{Tag: goose.PayloadTunnel, APPID: 8, Dst: mac, APDU: g[12:]}}
		}
		input := goose.SPDU{SI: si, Version: 2, Number: 19, TimeOfCurrentKey: 11, TimeOfNextKey: 2, Payloads: elements}
		var packet []byte
		if keys == nil {
			packet, err = goose.EncodeRoutable(input)
		} else {
			iv := make([]byte, 16)
			_, err = rand.Read(iv)
			check(err)
			iv[0] &= 0x7f // The test responder owns IVs with the high bit set.
			packet, err = goose.SealRoutable(input, keys.Keys()[0], 11, 2, iv)
		}
		check(err)
		check(sock.SetDeadline(time.Now().Add(8 * time.Second)))
		_, err = sock.Write(packet)
		check(err)
		var buf [2048]byte
		n, err := sock.Read(buf[:])
		check(err)
		reply, security, err := goose.OpenRoutable(buf[:n], keys, time.Now())
		check(err)
		if keys != nil && (security == nil || security.Key == nil || reply.KeyID != 7) {
			panic("expected authenticated response")
		}
		if reply.Number != 20 || reply.SI != si || reply.TimeOfCurrentKey != 11 || reply.TimeOfNextKey != 2 || len(reply.Payloads) != len(elements) {
			panic("session metadata")
		}
		for i, w := range elements {
			got := reply.Payloads[i]
			if si == goose.SIMngt {
				w.APDU = fixture([]string{"601f80010ca21aa11880024342810107a20f80024453a109810159820101810158", "601f80010ca21aa21880024342810107a20f80024453a109800102820101800101"}[i])
			}
			if got.Tag != w.Tag || got.Simulation != w.Simulation || got.APPID != w.APPID || !bytes.Equal(got.Dst, w.Dst) || got.TPIDTCI != w.TPIDTCI || !bytes.Equal(got.APDU, w.APDU) {
				panic("payload metadata")
			}
		}
		if si == goose.SITunnelled {
			frames, err := reply.Frames()
			check(err)
			if len(frames) != 2 {
				panic("missing frames")
			}
			sv, g := frames[0], frames[1]
			if !sv.Routable || sv.APPID != 0x4001 || sv.VLAN != 5 || sv.Priority != 4 || sv.SV == nil || len(sv.SV.ASDUs) != 1 || sv.SV.ASDUs[0].SmpCnt != 42 {
				panic("inner SV frame")
			}
			if !g.Routable || g.APPID != 0x1001 || g.VLAN != -1 || g.GOOSE == nil || g.GOOSE.StNum != 3 || g.GOOSE.SqNum != 4 {
				panic("inner GOOSE frame")
			}
		}
	}
	fmt.Println("management and tunnel accepted")
}
