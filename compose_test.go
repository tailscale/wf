// Copyright (c) 2025 The Inet.Af AUTHORS. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package wf

import (
	"bytes"
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestSecurityDescriptorValue(t *testing.T) {
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatal(err)
	}
	// The absolute descriptor points to admins.
	defer runtime.KeepAlive(admins)
	abs, err := windows.NewSecurityDescriptor()
	if err != nil {
		t.Fatal(err)
	}
	if err := abs.SetOwner(admins, false); err != nil {
		t.Fatal(err)
	}
	if err := abs.SetGroup(admins, false); err != nil {
		t.Fatal(err)
	}
	rel, err := abs.ToSelfRelative()
	if err != nil {
		t.Fatal(err)
	}
	want := unsafe.Slice((*byte)(unsafe.Pointer(rel)), rel.Length())

	for name, sd := range map[string]*windows.SECURITY_DESCRIPTOR{
		"absolute":      abs,
		"self-relative": rel,
	} {
		t.Run(name, func(t *testing.T) {
			var a arena
			defer a.Dispose()
			typ, val, err := toValue0(&a, sd, typeSecurityDescriptor)
			if err != nil {
				t.Fatal(err)
			}
			if typ != dataTypeSecurityDescriptor {
				t.Errorf("got type %v, want %v", typ, dataTypeSecurityDescriptor)
			}
			got := fromByteBlob(*(**fwpByteBlob)(unsafe.Pointer(&val)))
			if !bytes.Equal(got, want) {
				t.Errorf("got %d bytes %x, want %d bytes %x", len(got), got, len(want), want)
			}
		})
	}
}

func TestNilValue(t *testing.T) {
	var a arena
	defer a.Dispose()
	if _, _, err := toValue0(&a, (*windows.SID)(nil), typeSID); err == nil {
		t.Error("got no error for a nil SID")
	}
	if _, _, err := toValue0(&a, (*windows.SECURITY_DESCRIPTOR)(nil), typeSecurityDescriptor); err == nil {
		t.Error("got no error for a nil security descriptor")
	}
}
