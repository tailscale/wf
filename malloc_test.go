// Copyright (c) 2026 The Inet.Af AUTHORS. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build windows

package wf

import (
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestArenaAlignment(t *testing.T) {
	var a arena
	defer a.Dispose()
	for _, size := range []uintptr{1, 2, 3, 7, 8, 9, 15, 16, 17, 30, 4000, 5, 100} {
		p := uintptr(a.Alloc(size))
		if p%allocAlign != 0 {
			t.Errorf("Alloc(%d) = %#x, not aligned to %d bytes", size, p, allocAlign)
		}
	}
}

// TestToFilter0DuringGC checks that building a filter does not crash
// while the garbage collector's write barrier is enabled.
// Without aligned allocations, it fails with
// "fatal error: bulkBarrierPreWrite: unaligned arguments".
func TestToFilter0DuringGC(t *testing.T) {
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case <-done:
				return
			default:
				runtime.GC()
			}
		}
	}()

	lt := layerTypes{
		LayerALEAuthConnectV4: fieldTypes{FieldALEAppID: typeString},
	}
	guid, err := windows.GenerateGUID()
	if err != nil {
		t.Fatal(err)
	}
	// Vary the length of the application ID,
	// as it determines where the filter is allocated.
	for i := 0; i < 20000; i++ {
		var a arena
		r := &Rule{
			ID:    RuleID(guid),
			Name:  "test",
			Layer: LayerALEAuthConnectV4,
			Conditions: []*Match{{
				Field: FieldALEAppID,
				Op:    MatchTypeEqual,
				Value: `\device\harddiskvolume1\` + strings.Repeat("x", i%8),
			}},
			Action: ActionPermit,
		}
		f, err := toFilter0(&a, r, lt)
		if err != nil {
			t.Fatal(err)
		}
		if p := uintptr(unsafe.Pointer(f)); p%allocAlign != 0 {
			t.Fatalf("filter at %#x is not aligned to %d bytes", p, allocAlign)
		}
		a.Dispose()
	}
}

func TestArenaLargeAlloc(t *testing.T) {
	var a arena
	defer a.Dispose()
	small := uintptr(a.Alloc(8))
	const size = 3*slabSize + 1
	large := unsafe.Slice((*byte)(a.Alloc(size)), size)
	for i := range large {
		if large[i] != 0 {
			t.Fatalf("byte %d is not zero", i)
		}
		large[i] = 0xff
	}
	if got, want := uintptr(a.Alloc(8)), small+allocAlign; got != want {
		t.Errorf("Alloc after a large allocation = %#x, want %#x in the same slab", got, want)
	}
}
