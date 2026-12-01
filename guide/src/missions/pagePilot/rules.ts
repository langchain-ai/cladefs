// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// The guest's past bugs (guest/mutants) that each DaxCow rule's absence stands for, where one
// exists: the same mistake in dax.c, put back, and the guest/sim scenario that catches it. The
// spec's own header says where none does (keepUntilSealed, rebindAfterSeal).

export const ruleMutants: Record<string, string[]> = {};
