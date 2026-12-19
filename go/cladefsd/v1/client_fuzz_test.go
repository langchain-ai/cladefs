// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package cladefsdv1

import (
	"context"
	"errors"
	"math"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// FuzzWithErrnoInterceptor exercises the client's unary gRPC errno trailer interceptor against
// arbitrary status codes, error descriptions, and cladefs-errno metadata trailers.
func FuzzWithErrnoInterceptor(f *testing.F) {
	// Valid Linux errnos across common and OS-divergent values (ESTALE=116, EUCLEAN=117).
	f.Add(uint32(codes.NotFound), "ENOENT", true, uint8(1), "2", "")
	f.Add(uint32(codes.FailedPrecondition), "ESTALE", true, uint8(1), "116", "")
	f.Add(uint32(codes.DataLoss), "EUCLEAN", true, uint8(1), "117", "")
	f.Add(uint32(codes.ResourceExhausted), "ENOSPC", true, uint8(1), "28", "")
	f.Add(uint32(codes.InvalidArgument), "EINVAL", true, uint8(1), "22", "")
	f.Add(uint32(codes.Internal), "max u32", true, uint8(1), "4294967295", "")
	// No trailer / success responses.
	f.Add(uint32(codes.Unimplemented), "no errno", true, uint8(0), "", "")
	f.Add(uint32(codes.OK), "", false, uint8(1), "2", "")
	f.Add(uint32(codes.OK), "", false, uint8(2), "ENOENT", "0")
	// Malformed trailers: zero, negative, >32-bit, non-numeric, whitespace, multiple entries.
	f.Add(uint32(codes.NotFound), "zero", true, uint8(1), "0", "")
	f.Add(uint32(codes.NotFound), "neg", true, uint8(1), "-2", "")
	f.Add(uint32(codes.NotFound), "wide", true, uint8(1), "4294967296", "")
	f.Add(uint32(codes.NotFound), "overflow", true, uint8(1), "18446744073709551615", "")
	f.Add(uint32(codes.NotFound), "text", true, uint8(1), "ENOENT", "")
	f.Add(uint32(codes.NotFound), "spaces", true, uint8(1), " 2 ", "")
	f.Add(uint32(codes.NotFound), "empty", true, uint8(1), "", "")
	f.Add(uint32(codes.NotFound), "two", true, uint8(2), "2", "2")
	f.Add(uint32(codes.NotFound), "two-bad", true, uint8(2), "2", "116")

	f.Fuzz(func(t *testing.T, codeRaw uint32, desc string, hasErr bool, entryCount uint8, entry0, entry1 string) {
		code := codes.Code(codeRaw % 17)
		if code == codes.OK {
			code = codes.Unknown
		}
		var baseErr error
		if hasErr {
			baseErr = status.Error(code, desc)
		}

		var values []string
		switch entryCount % 3 {
		case 0:
			values = nil
		case 1:
			values = []string{entry0}
		default:
			values = []string{entry0, entry1}
		}

		invoker := func(
			_ context.Context,
			_ string,
			_, _ any,
			_ *grpc.ClientConn,
			opts ...grpc.CallOption,
		) error {
			md := metadata.MD{}
			if len(values) > 0 {
				md.Append(ErrnoKey, values...)
			}
			for _, opt := range opts {
				if tr, ok := opt.(grpc.TrailerCallOption); ok && tr.TrailerAddr != nil {
					*tr.TrailerAddr = md
				}
			}
			return baseErr
		}

		err := withErrno(context.Background(), "/cladefs.cladefsd.v1.Cladefsd/StatCell", nil, nil, nil, invoker)
		if !hasErr {
			if err != nil {
				t.Fatalf("withErrno returned %v when invoker succeeded", err)
			}
			return
		}
		if err == nil {
			t.Fatalf("withErrno returned nil when invoker failed with %v", baseErr)
		}
		if gotCode := status.Code(err); gotCode != code {
			t.Fatalf("status.Code(%v) = %v, want %v", err, gotCode, code)
		}

		if len(values) == 0 {
			if got, ok := ErrnoOf(err); ok {
				t.Fatalf("ErrnoOf(%v) = (%d, true) with no trailer", err, got)
			}
			return
		}

		parsed, parseErr := strconv.ParseUint(values[0], 10, 32)
		valid := len(values) == 1 && parseErr == nil && parsed != 0

		gotErrno, ok := ErrnoOf(err)
		if valid {
			if !ok || gotErrno != uint32(parsed) {
				t.Fatalf("ErrnoOf(%v) = (%d, %v), want (%d, true)", err, gotErrno, ok, parsed)
			}
			if local, hasLocal := localErrno(uint32(parsed)); hasLocal {
				if !errors.Is(err, local) {
					t.Fatalf("errors.Is(%v, %v) = false for valid errno %d", err, local, parsed)
				}
			}
			return
		}

		if ok {
			t.Fatalf("ErrnoOf(%v) = (%d, true) for invalid trailer %q", err, gotErrno, values)
		}
		var sysErrno syscall.Errno
		if errors.As(err, &sysErrno) {
			t.Fatalf("errors.As(%v) unexpectedly matched syscall.Errno %v for invalid trailer %q", err, sysErrno, values)
		}
		if !strings.Contains(err.Error(), "is no errno") {
			t.Fatalf("err.Error() = %q, expected invalid errno diagnostic", err.Error())
		}
	})
}

// FuzzLocalErrnoMapping verifies OS-portable Linux errno translation and callError unwrapping.
func FuzzLocalErrnoMapping(f *testing.F) {
	for _, seed := range []uint32{
		0, 1, EPERM, ENOENT, EIO, EAGAIN, ENOMEM, EINVAL, ENOSPC,
		ERANGE, ENAMETOOLONG, ENOTSUP, ESTALE, EUCLEAN, 133, 255, math.MaxUint32,
	} {
		f.Add(seed, uint32(codes.NotFound), "err")
	}

	f.Fuzz(func(t *testing.T, linux uint32, codeRaw uint32, msg string) {
		code := codes.Code(codeRaw % 17)
		if code == codes.OK {
			code = codes.Internal
		}
		ce := &callError{err: status.Error(code, msg), errno: linux}

		got, ok := ErrnoOf(ce)
		if !ok || got != linux {
			t.Fatalf("ErrnoOf = (%d, %v), want (%d, true)", got, ok, linux)
		}
		if ce.GRPCStatus().Code() != code {
			t.Fatalf("GRPCStatus().Code() = %v, want %v", ce.GRPCStatus().Code(), code)
		}

		local, hasLocal := localErrno(linux)
		unwrapped := ce.Unwrap()
		if runtime.GOOS == "linux" {
			if !hasLocal || local != syscall.Errno(linux) {
				t.Fatalf("on linux localErrno(%d) = (%v, %v)", linux, local, hasLocal)
			}
		} else {
			want, wantOK := linuxErrnos[linux]
			if hasLocal != wantOK || (hasLocal && local != want) {
				t.Fatalf("localErrno(%d) = (%v, %v), want (%v, %v)", linux, local, hasLocal, want, wantOK)
			}
		}

		if hasLocal {
			if len(unwrapped) != 2 || !errors.Is(ce, local) {
				t.Fatalf("Unwrap() = %v did not expose local errno %v", unwrapped, local)
			}
		} else if len(unwrapped) != 1 {
			t.Fatalf("Unwrap() = %v, want length 1 when no local errno exists", unwrapped)
		}
	})
}

func mustMarshal(msg proto.Message) []byte {
	b, err := proto.Marshal(msg)
	if err != nil {
		panic(err)
	}
	return b
}

func newCladefsdMessage(kind uint8) proto.Message {
	switch kind % 11 {
	case 0:
		return &CreateCellRequest{}
	case 1:
		return &CreateCellResponse{}
	case 2:
		return &ForkCellRequest{}
	case 3:
		return &StatCellResponse{}
	case 4:
		return &ListCellsResponse{}
	case 5:
		return &GetStatsResponse{}
	case 6:
		return &GrantRequest{}
	case 7:
		return &SetPeersRequest{}
	case 8:
		return &MakeVersionRequest{}
	case 9:
		return &ServeVmCellsRequest{}
	default:
		return &ServeVmCellsResponse{}
	}
}

// FuzzCladefsdProtoWire exercises protobuf decoding, size calculation, and canonical round-trip
// re-encoding across cladefsd v1 control-plane wire messages.
func FuzzCladefsdProtoWire(f *testing.F) {
	tok := uint64(42)
	f.Add(uint8(0), mustMarshal(&CreateCellRequest{Capacity: 64 << 20, Token: &tok, Tenant: 7, Cell: 99, Kind: CellKind_CELL_KIND_DISK}))
	f.Add(uint8(1), mustMarshal(&CreateCellResponse{Tenant: 7, Cell: 99}))
	f.Add(uint8(2), mustMarshal(&ForkCellRequest{Version: 3, Tenant: 7, Cell: 99, Token: &tok}))
	f.Add(uint8(3), mustMarshal(&StatCellResponse{Tenant: 7, Cell: 99, Capacity: 64 << 20, PlacementToken: 42}))
	f.Add(uint8(4), mustMarshal(&ListCellsResponse{Stores: []*ListedCell{{Cell: 1, DiskId: "disk-0"}}}))
	f.Add(uint8(5), mustMarshal(&GetStatsResponse{Vms: []*VmStats{{Connection: 1, Build: "test"}}}))
	f.Add(uint8(6), mustMarshal(&GrantRequest{Tenant: 42}))
	f.Add(uint8(7), mustMarshal(&SetPeersRequest{
		Peers: []*PeerEndpoint{
			{Address: "10.0.0.1:7001", Site: "site-a"},
			{Address: "10.0.0.2:7001"},
		},
	}))
	f.Add(uint8(8), mustMarshal(&MakeVersionRequest{Tenant: 7, Cell: 99, KeepLast: 5}))
	f.Add(uint8(9), mustMarshal(&ServeVmCellsRequest{}))
	f.Add(uint8(10), mustMarshal(&ServeVmCellsResponse{}))
	// Truncated/corrupt wire seeds.
	f.Add(uint8(0), []byte{})
	f.Add(uint8(0), []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01})
	f.Add(uint8(3), []byte{0x0a, 0x7f, 0x01, 0x02})

	f.Fuzz(func(t *testing.T, kind uint8, wire []byte) {
		msg := newCladefsdMessage(kind)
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
		roundTrip := newCladefsdMessage(kind)
		if err := proto.Unmarshal(encoded, roundTrip); err != nil {
			t.Fatalf("round-trip Unmarshal failed (kind=%d): %v", kind, err)
		}
		if !proto.Equal(msg, roundTrip) {
			t.Fatalf("round-trip proto mismatch (kind=%d)", kind)
		}
	})
}
