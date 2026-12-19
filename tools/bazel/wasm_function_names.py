# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Copies a Wasm module, keeping of its "name" section the function names alone (subsection 1).

A test's wasm2c build names its C functions after the module's (unkernel_fused_w2c): backtraces
then say where. A fused module's link writes a function-name count larger than the names it
writes (wasm-ld: 23146 for 23018 names in cladefs-guest), so a reader runs into the next
subsection and wasm2c refuses the module. The names are copied with the count of those present,
the other subsections dropped, and the module otherwise copied unchanged.

    wasm_function_names.py IN OUT
"""

import sys


def uleb(data, pos):
    result = shift = 0
    while True:
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if byte < 0x80:
            return result, pos


def put_uleb(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def function_names(data, body, end):
    """The function-names subsection's body at data[body:end] (its size first), counted anew."""
    _, pos = uleb(data, body)  # the count written, which may be past what follows
    entries = bytearray()
    count = 0
    while pos < end:
        index_at = pos
        _, pos = uleb(data, pos)
        length, pos = uleb(data, pos)
        pos += length
        if pos > end:
            sys.exit(f"function name {count} at {index_at:#x} runs past its subsection")
        entries += data[index_at:pos]
        count += 1
    payload = put_uleb(count) + bytes(entries)
    return put_uleb(len(payload)) + payload


def main(src, dst):
    data = open(src, "rb").read()
    if data[:4] != b"\0asm":
        sys.exit(f"{src}: not a Wasm module")
    out = bytearray(data[:8])
    pos = 8
    while pos < len(data):
        start = pos
        section_id = data[pos]
        size, body = uleb(data, pos + 1)
        end = body + size
        if section_id == 0:
            name_len, name_at = uleb(data, body)
            if data[name_at:name_at + name_len] == b"name":
                sub = name_at + name_len
                kept = bytearray()
                while sub < end:
                    sub_id = data[sub]
                    sub_size, sub_body = uleb(data, sub + 1)
                    sub_end = sub_body + sub_size
                    if sub_id == 1:
                        kept += b"\x01" + function_names(data, sub_body, sub_end)
                    sub = sub_end
                payload = put_uleb(4) + b"name" + bytes(kept)
                out += b"\0" + put_uleb(len(payload)) + payload
                pos = end
                continue
        out += data[start:end]
        pos = end
    open(dst, "wb").write(bytes(out))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
