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
