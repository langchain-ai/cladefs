# Mapping an executable assembler buffer directly into an HVF guest

**Tried:** 2026-12-17, board 18710, temporary guest-read probe in workspace
wb3ek2rv. The probe was never committed.

**Idea:** Check guest loads after refreshing a private disk mapping by running a
small assembled program. The probe passed the assembler's finalized executable
buffer directly to Hypervisor.framework.

**Result:** Four macOS 27.2.1 host kernel panics at 05:25, 05:28, 05:30 and
05:33 local time. All four panic reports identify the test process and an SPTM
illegal mapping of an XNU_USER_DEBUG page at the probe's code address. This
happened before creating the vCPU or mapping any disk data.

**Why it's dead:** A host executable buffer can have a page type that the host
rejects in a guest page table with a kernel panic. A disposable VM cannot contain
that failure. Never replay the guest-read probe. A lost worker can mean a host
crash. Check boot history and panic reports before considering another run.

**Reopen if:** There is a supported guest memory allocation with a documented
page type suitable for HVF. Keep assembled bytes separate from host executable
memory and use the VMM's guest memory path on dedicated test hardware.
