# Review: Move the seam one layer down (`bathtub-xfs-dax`)

## Creative calls
- Matched `bathtub-encryption` directly in camera angle (40° elevated hotel bubble bath), fictional presenter identity, right-rail `#171513` / `#D7B56D` brass visual grammar, Leanne `en-AU` voice (`31001ed1e3e54c79a88458cb03ca123a`), dedicated HeyGen lipsync pass, and voiceover-carved cocktail jazz bed.
- Edited `presenter-white.png` into `presenter-bubbles-v2.png` with a modest high-neck white top and deep opaque white bubble mounds covering her torso and legs completely (zero bare legs).
- Rewrote the voice script after transcription caught two TTS pitfalls (`stock X-F-S` normalized to `10FS`, `virtqueue` read as `virtue`); final v2 narration transcribed cleanly word-for-word (`CladeFS`, `FXFS`, `XFS`, `DAX`, `FUSE`, `POSIX`, `100 VMs`, `commit queue`, `Postgres`, and `"Got it? Good. Now fuck off."`).
- Did not build alternative cutaway or multi-character concepts because the user asked for the same single-shot comic bubble-bath format.

## Measured vs looked at
- **Measured:** `hyperframes check --json` passed with 0 errors and 0 warnings across lint (7 files), runtime, layout (9 samples + 40 face checks), contrast (28/28), craft (504 samples, 0 dead stretches / unread lines / below-floor text), and audio; transcription verified all 156 spoken words over 62.98 s; `ffprobe` confirmed 1920×1080 and 63.00 s video duration.
- **Looked at:** `presenter-bubbles-v2.png`, start/middle/end avatar frames, full `snapshot --review` beat/seam/phone sheets, and a second pass at `5.8s`, `31.5s`, `45.5s`, and `62.75s` after fixing `s1` arrow clearance and `s3` seam spacing.
- **Not heard directly:** sound was verified via transcription and `hyperframes audio` / dynamic carve measurements, not by human ear.

## Fixes applied from review
- `t=5.8s · s1 · Fxfs subtitle wrapped to 2 lines and kissed the downward brass arrow → shortened to "Fuchsia's Rust FS · in guest kernel" and shifted arrow/lower card down · kept timing and styling`.
- `t=31.5s · s3 · THE SEAM dashed divider sat slightly close to the XFS card → raised top card to y=280px and spaced divider and /dev/vext0 cleanly · kept strike-through reveal`.

## Weakest shot & future polish
- The cut seams (`s3 -> s4` and `s5 -> s6`) wipe cleanly in on a blank rail for 2–3 frames (`0.08 s`); adding a short 4-frame fade-out at the end of each outgoing scene would soften the rail transition slightly further.
- Warnings kept on purpose: none (`0` warnings).
