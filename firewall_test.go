// Copyright (c) 2021 The Inet.Af AUTHORS. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package wf

import (
	"encoding/binary"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"golang.org/x/sys/windows"
)

func skipIfUnprivileged(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		if os.Getenv("CI") != "" {
			t.Fatal("test requires admin privileges")
		}
		t.Skipf("skipping test that requires admin privileges")
	}
}

func TestSession(t *testing.T) {
	skipIfUnprivileged(t)

	tests := []struct {
		name string
		opts *Options
	}{
		{
			name: "nil",
			opts: nil,
		},
		{
			name: "name_only",
			opts: &Options{
				Name: "test",
			},
		},
		{
			name: "name_and_desc",
			opts: &Options{
				Name:        "test2",
				Description: "unit test session",
			},
		},
		{
			name: "dynamic",
			opts: &Options{
				Name:    "test2",
				Dynamic: true,
			},
		},
		{
			name: "tx_timeout",
			opts: &Options{
				Name:                    "test2",
				TransactionStartTimeout: 5 * time.Minute,
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			sess, err := New(test.opts)
			if err != nil {
				t.Fatalf("failed to open session: %v", err)
			}
			if err := sess.Close(); err != nil {
				t.Errorf("closing session: %v", err)
			}
		})
	}
}

func TestLayers(t *testing.T) {
	skipIfUnprivileged(t)

	s, err := New(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	layers, err := s.Layers()
	if err != nil {
		t.Fatalf("getting layers: %v", err)
	}

	// Try to find a couple of the well-known layers that Windows
	// should definitely have.
	wantLayers := map[LayerID]*Layer{
		LayerALEAuthRecvAcceptV4: {
			ID:              LayerALEAuthRecvAcceptV4,
			KernelID:        44,
			Name:            "ALE Receive/Accept v4 Layer",
			DefaultSublayer: guidSublayerUniversal,
			Fields: []*Field{
				{FieldALEAppID, typeString},
				{FieldALENAPContext, typeUint32},
				{FieldALEPackageID, typeSID},
				{FieldALERemoteMachineID, typeSecurityDescriptor},
				{FieldALERemoteUserID, typeSecurityDescriptor},
				{FieldALESecurityAttributeFqbnValue, typeBytes},
				{FieldALESioFirewallSystemPort, typeUint32},
				{FieldALEUserID, typeSecurityDescriptor},
				{FieldArrivalInterfaceIndex, typeUint32},
				{FieldArrivalInterfaceType, typeUint32},
				{FieldArrivalTunnelType, typeUint32},
				{FieldCompartmentID, typeUint32},
				{FieldCurrentProfileID, typeUint32},
				{FieldFlags, typeUint32},
				{FieldInterfaceIndex, typeUint32},
				{FieldInterfaceQuarantineEpoch, typeUint64},
				{FieldInterfaceType, typeUint32},
				{FieldIPArrivalInterface, typeUint64},
				{FieldIPLocalAddress, typeIP},
				{FieldIPLocalAddressType, typeUint8},
				{FieldIPLocalInterface, typeUint64},
				{FieldIPLocalPort, typeUint16},
				{FieldIPNexthopInterface, typeUint64},
				{FieldIPProtocol, typeUint8},
				{FieldIPRemoteAddress, typeIP},
				{FieldIPRemotePort, typeUint16},
				{FieldNexthopInterfaceIndex, typeUint32},
				{FieldNexthopInterfaceType, typeUint32},
				{FieldNexthopSubInterfaceIndex, typeUint32},
				{FieldNexthopTunnelType, typeUint32},
				{FieldOriginalICMPType, typeUint16},
				{FieldOriginalProfileID, typeUint32},
				{FieldReauthorizeReason, typeUint32},
				{FieldSubInterfaceIndex, typeUint32},
				{FieldTunnelType, typeUint32},
			},
		},
		LayerStreamV4Discard: {
			ID:              LayerStreamV4Discard,
			KernelID:        21,
			Name:            "Stream v4 Discard Layer",
			DefaultSublayer: guidSublayerUniversal,
			Fields: []*Field{
				{FieldCompartmentID, typeUint32},
				{FieldDirection, typeUint32},
				{FieldFlags, typeUint32},
				{FieldIPLocalAddress, typeIP},
				{FieldIPLocalAddressType, typeUint8},
				{FieldIPLocalPort, typeUint16},
				{FieldIPRemoteAddress, typeIP},
				{FieldIPRemotePort, typeUint16},
			},
		},
	}

	for guid, want := range wantLayers {
		found := false
		for _, got := range layers {
			if got.ID != guid {
				continue
			}
			found = true
			// Ignore the reserved fields, which only some versions of Windows have.
			var gotFields []*Field
			for _, f := range got.Fields {
				if f.ID == FieldALEPackageFamilyName || strings.HasPrefix(f.ID.String(), "RESERVED") {
					continue
				}
				gotFields = append(gotFields, f)
			}
			got.Fields = gotFields
			sort.Slice(got.Fields, func(i, j int) bool {
				return got.Fields[i].ID.String() < got.Fields[j].ID.String()
			})
			fieldCmp := func(a, b *Field) bool {
				return a.ID == b.ID && a.Type == b.Type
			}
			if diff := cmp.Diff(got, want, cmp.Comparer(fieldCmp)); diff != "" {
				t.Errorf("unexpected layer def (-got+want):\n%s", diff)
			}
			break
		}
		if !found {
			t.Errorf("layer %s (%s) not found", guid, windows.GUID(guid))
		}
	}
}

func TestSublayers(t *testing.T) {
	skipIfUnprivileged(t)

	s, err := New(&Options{
		Dynamic: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	guid, err := windows.GenerateGUID()
	if err != nil {
		t.Fatal(err)
	}

	sl := &Sublayer{
		ID:           SublayerID(guid),
		Name:         "test sublayer",
		Description:  "a test sublayer",
		ProviderData: []byte("byte blob"),
		Weight:       0x4242,
	}
	if err := s.AddSublayer(sl); err != nil {
		t.Fatalf("add sublayer failed: %v", err)
	}

	sublayers, err := s.Sublayers(ProviderID{})
	if err != nil {
		t.Fatalf("get sublayers failed: %v", err)
	}

	found := false
	for _, got := range sublayers {
		if got.ID != sl.ID {
			continue
		}
		found = true
		if diff := cmp.Diff(got, sl); diff != "" {
			t.Fatalf("sublayer is wrong (-got+want):\n%s", diff)
		}
		break
	}
	if !found {
		t.Fatal("sublayer added but not found")
	}

	if err := s.DeleteSublayer(sl.ID); err != nil {
		t.Fatalf("delete sublayer failed: %v", err)
	}

	sublayers, err = s.Sublayers(ProviderID{})
	if err != nil {
		t.Fatalf("get sublayers failed: %v", err)
	}
	for _, got := range sublayers {
		if got.ID == sl.ID {
			t.Fatalf("deleted sublayer but it's still there: %#v", got)
		}
	}
}

func TestProviders(t *testing.T) {
	skipIfUnprivileged(t)

	s, err := New(&Options{
		Dynamic: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	guid, err := windows.GenerateGUID()
	if err != nil {
		t.Fatal(err)
	}

	p := &Provider{
		ID:          ProviderID(guid),
		Name:        "test provider",
		Description: "a test provider",
		Data:        []byte("byte blob"),
	}
	if err := s.AddProvider(p); err != nil {
		t.Fatalf("add provider failed: %v", err)
	}

	providers, err := s.Providers()
	if err != nil {
		t.Fatalf("get providers failed: %v", err)
	}

	found := false
	for _, got := range providers {
		if got.ID != p.ID {
			continue
		}
		found = true
		if diff := cmp.Diff(got, p); diff != "" {
			t.Fatalf("provider is wrong (-got+want):\n%s", diff)
		}
		break
	}
	if !found {
		t.Fatal("provider added but not found")
	}

	if err := s.DeleteProvider(p.ID); err != nil {
		t.Fatalf("delete provider failed: %v", err)
	}

	providers, err = s.Providers()
	if err != nil {
		t.Fatalf("get providers failed: %v", err)
	}
	for _, got := range providers {
		if got.ID == p.ID {
			t.Fatalf("deleted provider but it's still there: %#v", got)
		}
	}
}

func TestRules(t *testing.T) {
	skipIfUnprivileged(t)

	s, err := New(&Options{
		Dynamic: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	guid, err := windows.GenerateGUID()
	if err != nil {
		t.Fatal(err)
	}

	r := &Rule{
		ID:       RuleID(guid),
		Name:     "test rule",
		Layer:    LayerALEAuthConnectV4,
		Sublayer: guidSublayerUniversal,
		Weight:   0x4242,
		Conditions: []*Match{{
			Field: FieldIPRemotePort,
			Op:    MatchTypeEqual,
			Value: uint16(4242),
		}},
		Action: ActionBlock,
	}
	if err := s.AddRule(r); err != nil {
		t.Fatalf("add rule failed: %v", err)
	}

	rules, err := s.Rules()
	if err != nil {
		t.Fatalf("get rules failed: %v", err)
	}

	found := false
	for _, got := range rules {
		if got.ID != r.ID {
			continue
		}
		found = true
		if got.KernelID == 0 {
			t.Error("rule has no kernel ID")
		}
		got.KernelID = 0
		if diff := cmp.Diff(got, r); diff != "" {
			t.Fatalf("rule is wrong (-got+want):\n%s", diff)
		}
		break
	}
	if !found {
		t.Fatal("rule added but not found")
	}

	if err := s.DeleteRule(r.ID); err != nil {
		t.Fatalf("delete rule failed: %v", err)
	}
}

func TestRuleWithSecurityDescriptor(t *testing.T) {
	skipIfUnprivileged(t)

	s, err := New(&Options{
		Dynamic: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	guid, err := windows.GenerateGUID()
	if err != nil {
		t.Fatal(err)
	}
	// Match a random SID that no user has,
	// in the resource manager authority (S-1-9).
	sidGUID, err := windows.GenerateGUID()
	if err != nil {
		t.Fatal(err)
	}
	sddl := fmt.Sprintf("D:(A;;CC;;;S-1-9-%d-%d-%d-%d)",
		sidGUID.Data1,
		uint32(sidGUID.Data2)<<16|uint32(sidGUID.Data3),
		binary.LittleEndian.Uint32(sidGUID.Data4[:4]),
		binary.LittleEndian.Uint32(sidGUID.Data4[4:]))
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}

	r := &Rule{
		ID:       RuleID(guid),
		Name:     "test rule",
		Layer:    LayerALEAuthConnectV4,
		Sublayer: guidSublayerUniversal,
		Conditions: []*Match{{
			Field: FieldALEUserID,
			Op:    MatchTypeEqual,
			Value: sd,
		}},
		Action: ActionBlock,
	}
	if err := s.AddRule(r); err != nil {
		t.Fatalf("add rule failed: %v", err)
	}

	rules, err := s.Rules()
	if err != nil {
		t.Fatalf("get rules failed: %v", err)
	}
	for _, got := range rules {
		if got.ID != r.ID {
			continue
		}
		if len(got.Conditions) != 1 {
			t.Fatalf("got %d conditions, want 1", len(got.Conditions))
		}
		gotSD, ok := got.Conditions[0].Value.(*windows.SECURITY_DESCRIPTOR)
		if !ok {
			t.Fatalf("condition value is a %T, want a security descriptor", got.Conditions[0].Value)
		}
		if gotSD.String() != sddl {
			t.Errorf("got security descriptor %q, want %q", gotSD, sddl)
		}
		return
	}
	t.Fatal("rule added but not found")
}

func TestTransaction(t *testing.T) {
	skipIfUnprivileged(t)

	s, err := New(&Options{
		Dynamic: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	guid, err := windows.GenerateGUID()
	if err != nil {
		t.Fatal(err)
	}
	sl := &Sublayer{
		ID:   SublayerID(guid),
		Name: "test sublayer",
	}
	hasSublayer := func() bool {
		t.Helper()
		sublayers, err := s.Sublayers()
		if err != nil {
			t.Fatalf("get sublayers failed: %v", err)
		}
		for _, got := range sublayers {
			if got.ID == sl.ID {
				return true
			}
		}
		return false
	}

	tx, err := s.BeginTransaction()
	if err != nil {
		t.Fatalf("begin transaction failed: %v", err)
	}
	if _, err := s.BeginTransaction(); err == nil {
		t.Error("began a second transaction in the session")
	}
	if err := s.AddSublayer(sl); err != nil {
		t.Fatalf("add sublayer failed: %v", err)
	}
	if err := tx.Abort(); err != nil {
		t.Fatalf("abort transaction failed: %v", err)
	}
	if hasSublayer() {
		t.Error("sublayer is there after the transaction was aborted")
	}
	if err := tx.Commit(); err == nil {
		t.Error("committed an aborted transaction")
	}

	tx, err = s.BeginTransaction()
	if err != nil {
		t.Fatalf("begin transaction failed: %v", err)
	}
	if err := s.AddSublayer(sl); err != nil {
		t.Fatalf("add sublayer failed: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit transaction failed: %v", err)
	}
	if err := tx.Abort(); err != nil {
		t.Errorf("abort after commit failed: %v", err)
	}
	if !hasSublayer() {
		t.Error("sublayer is not there after the transaction was committed")
	}
}
