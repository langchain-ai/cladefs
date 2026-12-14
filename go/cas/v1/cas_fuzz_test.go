// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package casv1_test

import (
	"crypto/sha256"
	"testing"

	casv1 "github.com/semistrict/cladefs/go/cas/v1"
	"google.golang.org/protobuf/proto"
)

func mustMarshal(msg proto.Message) []byte {
	b, err := proto.Marshal(msg)
	if err != nil {
		panic(err)
	}
	return b
}

func newCasMessage(kind uint8) proto.Message {
	switch kind % 12 {
	case 0:
		return &casv1.Digest{}
	case 1:
		return &casv1.PutBlobRequest{}
	case 2:
		return &casv1.PutBlobResponse{}
	case 3:
		return &casv1.BatchPutBlobsRequest{}
	case 4:
		return &casv1.BatchPutBlobsResponse{}
	case 5:
		return &casv1.GetBlobRequest{}
	case 6:
		return &casv1.GetBlobResponse{}
	case 7:
		return &casv1.BatchGetBlobsRequest{}
	case 8:
		return &casv1.BatchGetBlobsResponse{}
	case 9:
		return &casv1.FindMissingBlobsRequest{}
	case 10:
		return &casv1.GetActionResultRequest{}
	default:
		return &casv1.PutActionResultRequest{}
	}
}

// FuzzCasProtoWire exercises protobuf decoding, size accounting, and canonical round-trip
// re-encoding across cladefs.cas.v1 wire messages.
func FuzzCasProtoWire(f *testing.F) {
	payload := []byte("cladefs-cas-blob-payload")
	sum := sha256.Sum256(payload)
	digest := &casv1.Digest{Sha256: sum[:], Size: uint64(len(payload))}

	f.Add(uint8(0), mustMarshal(digest))
	f.Add(uint8(1), mustMarshal(&casv1.PutBlobRequest{Digest: digest, Data: payload}))
	f.Add(uint8(2), mustMarshal(&casv1.PutBlobResponse{}))
	f.Add(uint8(3), mustMarshal(&casv1.BatchPutBlobsRequest{
		Blobs: []*casv1.PutBlobRequest{{Digest: digest, Data: payload}},
	}))
	f.Add(uint8(4), mustMarshal(&casv1.BatchPutBlobsResponse{
		Statuses: []*casv1.BlobStatus{{Digest: digest, Code: 0}},
	}))
	f.Add(uint8(5), mustMarshal(&casv1.GetBlobRequest{Digest: digest, HintPeer: "10.0.0.2:7001"}))
	f.Add(uint8(6), mustMarshal(&casv1.GetBlobResponse{Data: payload}))
	f.Add(uint8(7), mustMarshal(&casv1.BatchGetBlobsRequest{Digests: []*casv1.Digest{digest}}))
	f.Add(uint8(8), mustMarshal(&casv1.BatchGetBlobsResponse{
		Blobs: []*casv1.BlobData{{Status: &casv1.BlobStatus{Digest: digest, Code: 0}, Data: payload}},
	}))
	f.Add(uint8(9), mustMarshal(&casv1.FindMissingBlobsRequest{Digests: []*casv1.Digest{digest}}))
	f.Add(uint8(10), mustMarshal(&casv1.GetActionResultRequest{Action: sum[:]}))
	f.Add(uint8(11), mustMarshal(&casv1.PutActionResultRequest{
		Action:  sum[:],
		Result:  payload,
		Outputs: []*casv1.Digest{digest},
	}))
	// Empty and malformed wire seeds.
	f.Add(uint8(0), []byte{})
	f.Add(uint8(1), []byte{0x0a, 0x80, 0x80, 0x80, 0x80, 0x80})
	f.Add(uint8(3), []byte{0x0a, 0x04, 0x0a, 0x02, 0xff, 0xff})

	f.Fuzz(func(t *testing.T, kind uint8, wire []byte) {
		msg := newCasMessage(kind)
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
		roundTrip := newCasMessage(kind)
		if err := proto.Unmarshal(encoded, roundTrip); err != nil {
			t.Fatalf("round-trip Unmarshal failed (kind=%d): %v", kind, err)
		}
		if !proto.Equal(msg, roundTrip) {
			t.Fatalf("round-trip proto mismatch (kind=%d)", kind)
		}
	})
}
