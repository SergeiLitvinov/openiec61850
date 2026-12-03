// SPDX-License-Identifier: MIT OR Apache-2.0
// Public TASE.2 simulator model served over MMS.
package main

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"os"
	"reflect"
	"time"

	sim "github.com/cB-Sigma/iec61850-sim/tase2/sim"
	"github.com/cB-Sigma/iec61850/mms"
	"github.com/cB-Sigma/iec61850/tase2"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

// Exercise the installed client stack against the Rust server in the reverse direction.
func client(address string) {
	endpoint, err := netip.ParseAddrPort(address)
	check(err)
	if !endpoint.Addr().IsLoopback() {
		panic("loopback endpoint required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := mms.Dial(ctx, address, mms.DialOptions{})
	check(err)
	defer c.Close()
	parent := mms.DomainName("LD0", "LLN0$MX$values")
	list := mms.DomainName("LD0", "branches")
	spec := mms.VariableSpec{Vars: []mms.ObjectName{parent}, Alt: []mms.AlternateAccess{{
		{Kind: mms.AltIndex, Index: 2, Name: "last"}, {Kind: mms.AltIndex, Index: 0},
	}}}
	_, err = c.Call(ctx, mms.DefineNamedVariableListSpecRequest(list, spec), mms.SvcDefineNamedVariableList)
	check(err)
	stored, err := c.GetNamedVariableListSpec(ctx, list)
	check(err)
	if !reflect.DeepEqual(stored, spec) {
		panic(fmt.Sprintf("stored selectors: %+v", stored))
	}
	named := mms.VariableSpec{ListName: &list}
	verify := func(access mms.VariableSpec, want mms.Data) {
		results, err := c.Read(ctx, access)
		check(err)
		if len(results) != 1 || results[0].Err != nil || !reflect.DeepEqual(results[0].Data, want) {
			panic(fmt.Sprintf("read result: %+v, expected %+v", results, want))
		}
	}
	write := func(value mms.Data, want error) {
		response, err := c.Call(ctx, mms.WriteRequest(named, []mms.Data{value}), mms.SvcWrite)
		check(err)
		expected, _, err := mms.Parse(mms.WriteResponse([]error{want}))
		check(err)
		if response.Tag != expected.Tag || !bytes.Equal(response.Val, expected.Val) {
			panic(fmt.Sprintf("Write result %x, expected %x", response.Val, expected.Val))
		}
	}
	whole := mms.VariableSpec{Vars: []mms.ObjectName{parent}}
	initial := mms.Structure(mms.Integer(3), mms.Integer(1))
	verify(named, initial)
	write(mms.Structure(mms.Integer(8), mms.Boolean(true)), mms.ErrTypeInconsistent)
	verify(named, initial)
	verify(whole, mms.Array(mms.Integer(1), mms.Integer(2), mms.Integer(3)))
	replacement := mms.Structure(mms.Integer(9), mms.Integer(7))
	write(replacement, nil)
	verify(named, replacement)
	verify(whole, mms.Array(mms.Integer(7), mms.Integer(2), mms.Integer(9)))
	matched, deleted, err := c.DeleteNamedVariableList(ctx, list)
	check(err)
	if matched != 1 || deleted != 1 {
		panic("expected one deleted list")
	}
}

func main() {
	if len(os.Args) == 2 {
		client(os.Args[1])
		return
	}
	s := sim.New()
	s.AddDomain(sim.Domain{Name: "PeerLD0", BilateralTableID: "BT"})
	s.AddPoint("PeerLD0", "point", "discreteQ", tase2.Value{Discrete: 314})
	addr, err := s.Listen("127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer s.Close()
	fmt.Println(addr)
	var signal [1]byte
	if _, err = os.Stdin.Read(signal[:]); err != nil {
		panic(err)
	}
}
