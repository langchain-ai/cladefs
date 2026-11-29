# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
v=12.1.0; zip=target/UCD-$v.zip; mkdir -p target; [ -f "$zip" ] || curl -fsSL -o "$zip" "https://www.unicode.org/Public/$v/ucd/UCD.zip"; echo "25ba51a0d4c6fa41047b7a5e5733068d4a734588f055f61e85f450097834a0a6  $zip" | sha256sum -c - >/dev/null
