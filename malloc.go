// Copyright (c) 2021 The Inet.Af AUTHORS. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package wf

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// arena is a bump allocation arena that returns memory from the non-Go heap.
// It exists because calling into the WFP API requires allocating
// structs on the C heap and knitting them into nested structs, and
// tracking individual allocations and their matching frees dirties
// the APIs. Instead, top-level API functions create an arena, and all
// subordinate allocations come out of that managed-lifetime pool.
type arena struct {
	slabs     []uintptr
	next      uintptr
	remaining uintptr
}

const slabSize = 4096

// allocAlign is what [arena.Alloc] rounds allocation sizes up to,
// so that the memory it returns stays as aligned as the slab from LocalAlloc,
// which is 16 bytes on 64-bit Windows and 8 bytes on 32-bit Windows.
const allocAlign = 2 * unsafe.Sizeof(uintptr(0))

// grow adds a new slab to the allocator and handles future calls to
// alloc/calloc out of it.
func (a *arena) grow() {
	slab := a.allocSlab(slabSize)
	a.slabs = append(a.slabs, slab)
	a.next = slab
	a.remaining = slabSize
}

// allocSlab returns a zeroed slab of the given size.
func (a *arena) allocSlab(size uintptr) uintptr {
	slab, err := windows.LocalAlloc(windows.LPTR, uint32(size))
	if err != nil {
		panic(fmt.Sprintf("memory allocation failed: %v", err))
	}
	return slab
}

// Alloc returns an unsafe.Pointer to a zeroed range of length bytes,
// aligned to [allocAlign] bytes.
func (a *arena) Alloc(length uintptr) unsafe.Pointer {
	if length == 0 {
		panic("can't allocate zero bytes")
	}
	if length > slabSize {
		// Give it a slab of its own, and keep using the current one.
		slab := a.allocSlab(length)
		a.slabs = append(a.slabs, slab)
		return *(*unsafe.Pointer)(unsafe.Pointer(&slab))
	}
	// Keep a.next aligned. The Go runtime crashes on writing a struct with pointers
	// to an unaligned address while the garbage collector is running.
	length = (length + allocAlign - 1) &^ (allocAlign - 1)
	if length > a.remaining {
		a.grow()
	}

	// Cast from *uintptr rather than plain uintptr to avoid the go
	// vet unsafe.Pointer safety check. This pattern is safe because
	// a.next never points into the Go heap.
	ret := *(**struct{})(unsafe.Pointer(&a.next))
	a.next += length
	a.remaining -= length
	return unsafe.Pointer(ret)
}

// Dispose frees all the memory returned by prior Alloc calls.
// The arena can continue to be used after a call to Dispose.
func (a *arena) Dispose() {
	for _, slab := range a.slabs {
		if _, err := windows.LocalFree(windows.Handle(slab)); err != nil {
			panic(fmt.Sprintf("free failed: %v", err))
		}
	}
	a.slabs = a.slabs[:0]
	a.next = 0
	a.remaining = 0
}
