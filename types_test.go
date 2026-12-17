// Copyright (c) 2026 The Inet.Af AUTHORS. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package wf

import (
	"testing"
	"unsafe"
)

func TestFilter0Layout(t *testing.T) {
	// The offsets in FWPM_FILTER0 on 64-bit and 32-bit Windows.
	wantContext, wantFilterID := uintptr(152), uintptr(176)
	if unsafe.Sizeof(uintptr(0)) == 4 {
		wantContext, wantFilterID = 112, 136
	}
	var f fwpmFilter0
	if got := unsafe.Offsetof(f.Context); got != wantContext {
		t.Errorf("offset of Context = %d, want %d", got, wantContext)
	}
	if got := unsafe.Offsetof(f.FilterID); got != wantFilterID {
		t.Errorf("offset of FilterID = %d, want %d", got, wantFilterID)
	}
}

func TestNetEvent1Layout(t *testing.T) {
	// The offsets in FWPM_NET_EVENT1 on 64-bit and 32-bit Windows.
	wantType, wantDrop := uintptr(144), uintptr(152)
	if unsafe.Sizeof(uintptr(0)) == 4 {
		wantType, wantDrop = 128, 132
	}
	var e fwpmNetEvent1
	if got := unsafe.Offsetof(e.Type); got != wantType {
		t.Errorf("offset of Type = %d, want %d", got, wantType)
	}
	if got := unsafe.Offsetof(e.Drop); got != wantDrop {
		t.Errorf("offset of Drop = %d, want %d", got, wantDrop)
	}
}
