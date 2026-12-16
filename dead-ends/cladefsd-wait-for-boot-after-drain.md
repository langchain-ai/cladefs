# Waiting for boot's outcome after a signal-driven drain to set cladefsd's exit status

**Tried:** 2026-12-15, board 17689, commit 6b7f11f687 on `t3/find-langsmith-critical-issue`
(reverted by 79aacfa160).
**Idea:** A SIGTERM during boot drains the daemon. A boot that failed on its own (a legacy WAL
refusal) should still exit 1, so the signal thread waited for boot's outcome after the drain,
treating `EINTR` as the drain's interruption.
**Result:** Review found that drain releases the WAL volume locks before boot's later steps finish
(discovery, description upgrades, FUSE mount, socket binding). Waiting kept boot writing after
the locks were released, so a replacement daemon could take the volume meanwhile. `EINTR` also
marked only one of the drain's admission points and could come from unrelated errors (FUSE).
**Why it's dead:** The drain does not count boot as work it waits for, so anything that keeps the
process alive past the drain extends boot's unowned window. Once a signal arrives, cladefsd exits
with the drain's status and logs boot's error.
**Reopen if:** Boot becomes tracked, cancellable drain work, so that the drain completes only once
boot has unwound (board 17818).
