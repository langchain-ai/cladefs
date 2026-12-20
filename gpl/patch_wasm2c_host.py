#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
"""Applies cladefs's build-time patches to gpl/unkernel/unikernel/tools/wasm2c-host.c."""

import pathlib
import sys

PATCHES = [
    (
        "DAX mem.pages initialization",
        "\t\tvm->env.mem.pages = pages;\n"
        "\t\tvm->env.mem.max_pages = pages;\n"
        "\t\tvm->env.mem.size = ram_bytes;",
        "\t\tu64 total_pages = vm->dax_total_bytes / 65536ULL;\n"
        "\t\tvm->env.mem.pages = total_pages;\n"
        "\t\tvm->env.mem.max_pages = total_pages;\n"
        "\t\tvm->env.mem.size = ram_bytes;",
    ),
    (
        "fiber struct call_stack_depth field",
        "\tWASM_RT_UNWIND_TARGET *unwind;\n"
        "\tint used;",
        "\tWASM_RT_UNWIND_TARGET *unwind;\n"
        "#if WASM_RT_STACK_DEPTH_COUNT\n"
        "\tuint32_t call_stack_depth;\n"
        "#endif\n"
        "\tint used;",
    ),
    (
        "fiber_trampoline call_stack_depth reset",
        "\twasm_rt_set_unwind_target(NULL);\n"
        "\treap_dead_fibers(vm);",
        "\twasm_rt_set_unwind_target(NULL);\n"
        "#if WASM_RT_STACK_DEPTH_COUNT\n"
        "\twasm_rt_call_stack_depth = 0;\n"
        "#endif\n"
        "\treap_dead_fibers(vm);",
    ),
    (
        "wasm_switch_to save call_stack_depth",
        "\tint prev_idx = vm->cur_fiber;\n"
        "\tvm->fibers[prev_idx].unwind = wasm_rt_get_unwind_target();",
        "\tint prev_idx = vm->cur_fiber;\n"
        "\tvm->fibers[prev_idx].unwind = wasm_rt_get_unwind_target();\n"
        "#if WASM_RT_STACK_DEPTH_COUNT\n"
        "\tvm->fibers[prev_idx].call_stack_depth = wasm_rt_call_stack_depth;\n"
        "#endif",
    ),
    (
        "wasm_switch_to restore call_stack_depth",
        "\twasm_rt_set_unwind_target(vm->fibers[vm->cur_fiber].unwind);\n"
        "\treap_dead_fibers(vm);",
        "\twasm_rt_set_unwind_target(vm->fibers[vm->cur_fiber].unwind);\n"
        "#if WASM_RT_STACK_DEPTH_COUNT\n"
        "\twasm_rt_call_stack_depth = vm->fibers[vm->cur_fiber].call_stack_depth;\n"
        "#endif\n"
        "\treap_dead_fibers(vm);",
    ),
    (
        "kw_w2c_run save and reset call_stack_depth",
        "\tstruct kw_w2c_vm *prev_tls = tls_vm;\n"
        "\ttls_vm = vm;\n"
        "\tvm->trap_code = 0;",
        "\tstruct kw_w2c_vm *prev_tls = tls_vm;\n"
        "\ttls_vm = vm;\n"
        "\tvm->trap_code = 0;\n"
        "#if WASM_RT_STACK_DEPTH_COUNT\n"
        "\tuint32_t prev_call_stack_depth = wasm_rt_call_stack_depth;\n"
        "\tuint32_t prev_saved_call_stack_depth = wasm_rt_saved_call_stack_depth;\n"
        "\twasm_rt_call_stack_depth = 0;\n"
        "\twasm_rt_saved_call_stack_depth = 0;\n"
        "#endif",
    ),
    (
        "kw_w2c_run restore call_stack_depth",
        "done:\n"
        "\tfree_all_fibers(vm);\n"
        "\ttls_vm = prev_tls;",
        "done:\n"
        "\tfree_all_fibers(vm);\n"
        "#if WASM_RT_STACK_DEPTH_COUNT\n"
        "\twasm_rt_call_stack_depth = prev_call_stack_depth;\n"
        "\twasm_rt_saved_call_stack_depth = prev_saved_call_stack_depth;\n"
        "#endif\n"
        "\ttls_vm = prev_tls;",
    ),
]


def patch_text(text: str) -> str:
    for name, old, new in PATCHES:
        count = text.count(old)
        if count != 1:
            raise SystemExit(
                f"expected 1 occurrence of {name} in wasm2c-host.c, found {count}"
            )
        text = text.replace(old, new, 1)
    return text


def main(argv: list[str]) -> int:
    if len(argv) not in (2, 3):
        raise SystemExit(f"usage: {argv[0]} <src> [dst]")
    src = pathlib.Path(argv[1])
    dst = pathlib.Path(argv[2]) if len(argv) == 3 else src
    patched = patch_text(src.read_text(encoding="utf-8"))
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(patched, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
