# Reuse a private arena mapping solely by slab offset

**Tried:** 2026-12-16, board 18475, 4fcb0a83bc.
**Idea:** A slab grows as a unit and each guest mapping pins its own bytes. Share the
host mapping until the last guest unit releases it.
**Result:** In [macOS workspace CI](https://github.com/semistrict/cladefs/actions/runs/49802944048/job/153441960474)
the interleaved fault test read 0 for unit 1 after writing 1.
**Why it's dead:** Darwin can preserve old bytes in a private mapping. A live pin on
one range says nothing about writes to another range since that mapping was made.
**Reopen if:** The daemon can prove the entire slab immutable for that lifetime or
supply a generation covering every write. Until then compare the requested bytes.
