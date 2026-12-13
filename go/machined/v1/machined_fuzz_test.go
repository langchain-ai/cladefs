// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package machinedv1_test

import (
	"testing"

	machinedv1 "github.com/semistrict/cladefs/go/machined/v1"
	"google.golang.org/protobuf/proto"
)

func mustMarshal(msg proto.Message) []byte {
	b, err := proto.Marshal(msg)
	if err != nil {
		panic(err)
	}
	return b
}

func newMachinedMessage(kind uint8) proto.Message {
	switch kind % 10 {
	case 0:
		return &machinedv1.MachineSpec{}
	case 1:
		return &machinedv1.CreateMachineRequest{}
	case 2:
		return &machinedv1.Machine{}
	case 3:
		return &machinedv1.ListMachinesResponse{}
	case 4:
		return &machinedv1.StreamConsoleRequest{}
	case 5:
		return &machinedv1.StreamConsoleResponse{}
	case 6:
		return &machinedv1.SnapshotMachineRequest{}
	case 7:
		return &machinedv1.SnapshotMachineResponse{}
	case 8:
		return &machinedv1.RestoreMachineRequest{}
	default:
		return &machinedv1.RestoreMachineResponse{}
	}
}

// FuzzMachinedProtoWire exercises protobuf decoding, size accounting, and canonical round-trip
// re-encoding across machined.v1 wire messages.
func FuzzMachinedProtoWire(f *testing.F) {
	spec := &machinedv1.MachineSpec{
		Vcpus:       4,
		MemoryBytes: 2 << 30,
		Root:        &machinedv1.Cell{Tenant: 1, Cell: 100},
		Boot:        &machinedv1.Boot{Kernel: "vmlinux", CommandLine: "console=hvc0"},
		Network: &machinedv1.Network{
			Egress: []*machinedv1.EgressRule{{
				Action: machinedv1.EgressAction_EGRESS_ACTION_ALLOW,
			}},
		},
		ExtraDisks: []*machinedv1.ExtraDisk{{
			Cell: &machinedv1.Cell{Tenant: 1, Cell: 101},
		}},
	}
	f.Add(uint8(0), mustMarshal(spec))
	f.Add(uint8(1), mustMarshal(&machinedv1.CreateMachineRequest{Name: "vm-0", Spec: spec}))
	f.Add(uint8(2), mustMarshal(&machinedv1.Machine{
		Name:        "vm-0",
		Spec:        spec,
		VsockSocket: "/run/machined/vm-0.vsock",
	}))
	f.Add(uint8(3), mustMarshal(&machinedv1.ListMachinesResponse{
		Machines: []*machinedv1.Machine{{Name: "vm-0", Spec: spec}},
	}))
	f.Add(uint8(4), mustMarshal(&machinedv1.StreamConsoleRequest{Name: "vm-0"}))
	f.Add(uint8(5), mustMarshal(&machinedv1.StreamConsoleResponse{Data: []byte("Linux version 6.x\n")}))
	f.Add(uint8(6), mustMarshal(&machinedv1.SnapshotMachineRequest{Name: "vm-0"}))
	f.Add(uint8(7), mustMarshal(&machinedv1.SnapshotMachineResponse{}))
	f.Add(uint8(8), mustMarshal(&machinedv1.RestoreMachineRequest{Name: "vm-1"}))
	f.Add(uint8(9), mustMarshal(&machinedv1.RestoreMachineResponse{}))
	// Empty and malformed wire seeds.
	f.Add(uint8(0), []byte{})
	f.Add(uint8(1), []byte{0x0a, 0x05, 0x61, 0x62})
	f.Add(uint8(2), []byte{0xff, 0xff, 0xff, 0xff, 0x0f})

	f.Fuzz(func(t *testing.T, kind uint8, wire []byte) {
		msg := newMachinedMessage(kind)
		if err := proto.Unmarshal(wire, msg); err != nil {
			return
		}
		size := proto.Size(msg)
		encoded, err := proto.Marshal(msg)
		if err != nil {
			t.Fatalf("Marshal failed after successful Unmarshal (kind=%d): %v", kind, err)
		}
		if len(encoded) != size {
			t.Fatalf("proto.Size=%d != len(Marshal)=%d (kind=%d)", size, len(encoded), kind)
		}
		roundTrip := newMachinedMessage(kind)
		if err := proto.Unmarshal(encoded, roundTrip); err != nil {
			t.Fatalf("round-trip Unmarshal failed (kind=%d): %v", kind, err)
		}
		if !proto.Equal(msg, roundTrip) {
			t.Fatalf("round-trip proto mismatch (kind=%d)", kind)
		}
	})
}
