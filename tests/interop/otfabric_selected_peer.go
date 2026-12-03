// SPDX-License-Identifier: MIT OR Apache-2.0
// Fixture storage only; selector interpretation and DataSet services belong to go-mms.
package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"time"

	mms "github.com/otfabric/go-mms"
	"github.com/otfabric/go-mms/transport/iso"
)

func checkConclude(address string) {
	endpoint, err := netip.ParseAddrPort(address)
	if err != nil || !endpoint.Addr().IsLoopback() {
		panic("expected a loopback endpoint")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := iso.Dial(ctx, address)
	if err != nil {
		panic(err)
	}
	if _, err := c.Identify(ctx); err != nil {
		panic(err)
	}
	err = c.Close(ctx)
	var refusal *mms.ServiceError
	if !errors.As(err, &refusal) || refusal.Class != mms.ErrorClassConclude || refusal.Code != 1 || refusal.InvokeID != 0 {
		panic(fmt.Sprintf("expected Conclude refusal 9/1 without invoke ID, got %v", err))
	}
	if _, err := c.Identify(ctx); !errors.Is(err, mms.ErrClosed) {
		panic(fmt.Sprintf("expected closed client, got %v", err))
	}
	fmt.Println("CONCLUDE REFUSAL PASS")
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "--conclude" {
		checkConclude(os.Args[2])
		return
	}
	s := mms.NewServer(mms.ServerOptions{})
	if err := s.RegisterDomain("PeerLD0"); err != nil {
		panic(err)
	}
	val := mms.NewArray([]*mms.Value{mms.NewInteger(10), mms.NewInteger(20), mms.NewInteger(30), mms.NewInteger(40)})
	var mu sync.Mutex
	scalar := mms.TypeSpec{Type: mms.ValueTypeInteger, Size: 32}
	err := s.RegisterVariable(mms.Variable{Name: mms.ObjectName{Scope: mms.ObjectScopeDomain, Domain: "PeerLD0", ItemID: "vector"},
		TypeSpec: mms.TypeSpec{Type: mms.ValueTypeArray, Count: 4, Element: &scalar},
		Read:     func(context.Context) (*mms.Value, error) { mu.Lock(); defer mu.Unlock(); return val.Clone(), nil },
		Write:    func(_ context.Context, v *mms.Value) error { mu.Lock(); defer mu.Unlock(); val = v.Clone(); return nil }})
	if err != nil {
		panic(err)
	}
	ln, err := iso.Listen("127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	fmt.Println(ln.Addr())
	go func() {
		if err := s.ListenAndServe(context.Background(), ln); err != nil {
			panic(err)
		}
	}()
	var signal [1]byte
	if _, err = os.Stdin.Read(signal[:]); err != nil {
		panic(err)
	}
	mu.Lock()
	defer mu.Unlock()
	elements, ok := val.ArrayElements()
	if !ok || len(elements) != 4 {
		panic("parent shape")
	}
	for i, want := range []int64{10, 222, 30, 444} {
		v, ok := elements[i].Int64()
		if !ok || v != want {
			panic("parent value")
		}
	}
	fmt.Println("SERVER PARENT PASS")
}
