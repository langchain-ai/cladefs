# SPEC: Move the seam one layer down

GOAL:    the viewer enjoys the same polished comic performance and leaves knowing why cladefs retired
         its custom kernel Fxfs port (209,669 lines deleted) and moved the seam down to a custom DAX
         block device (`/dev/vext0`) running stock Linux XFS — keeping one shared host-memory copy
         across VMs while gaining full Linux XFS semantics and much faster Postgres init.
OUTPUT:  HyperFrames, 1920 x 1080, 30 fps, finished MP4; one photorealistic HeyGen Avatar presenter,
         not a real celebrity, with exact scripted speech in Leanne's female en-AU voice
         (`31001ed1e3e54c79a88458cb03ca123a`) and a dedicated HeyGen lipsync pass.
TIME:    ~55 s at 30 fps; final duration follows the generated narration exactly, with no freeze
         or padding. Understated cocktail jazz carved under the avatar's voice, plus a subtle glass
         clink on the closing toast.
LOOK:    the same luxury high-rise hotel bathroom from `bathtub-encryption`: white Calacatta marble,
         polished brass faucet, warm daylight through floor-to-ceiling windows overlooking a city
         skyline, 40-degree elevated camera angle looking down as the presenter looks up into the lens,
         holding one thin champagne flute in her right hand. Thick, billowy opaque white soap bubbles
         are piled much higher across the tub, deeply covering her torso, chest and legs so only her
         head, neck, arms and champagne flute emerge from the dense foam (tasteful comedy editorial,
         no nudity). Right rail at `left: 1120px`, `width: 800px`, `rgba(23, 21, 19, 0.94)` with a
         `2px solid #D7B56D` brass border.
         Overlay ink `#FFFFFF`; brass accent `#D7B56D`; secondary `#E8E3DC`.
         Display sans-serif 760, 64 px; labels sans-serif 750, 40-44 px; monospace code 28-31 px.
         No colour filter or CSS grade on the footage. Flat typography, thin brass strokes and crisp
         architectural diagrams — never cartoons or floating glass panels.
OBJECTS: stack layers (`Fxfs` in guest kernel vs stock `XFS -o dax=always` over `/dev/vext0`),
         cost rows (`guest kernel`, `host mounts`, `simulations`, `footprint`), shared-RAM diagram
         (`100 VMs` → 1 brass-bordered `host memfd`), CoW write path (`private CoW` → `dirty bitmap` →
         `F_COMMIT_VQ` → `sealed extent`), and payoff metrics (`-209,669 lines`, `stock XFS`,
         `46.5 s → 17.2 s`).
MOTION:  graphics enter with 10-16-frame `power2.out` clip-path wipes or 12-frame `back.out(1.4)`
         reveals; only one hero move per beat. The live-action presenter supplies continuous facial
         and hand motion. No digital camera move, no looping graphic idle, no drifting text.
SHOTS:   s1: hook — Clade FS started by porting Fuchsia's Rust Fxfs into the Linux kernel (guest
             metadata, shared host RAM over DAX).
         s2: cost — owning a custom Linux filesystem: custom kernel FS, host FUSE, `guest/sim`,
             209k lines, chasing POSIX edge cases forever.
         s3: pivot — strike through custom Fxfs, move the seam one layer down: stock Linux XFS
             (`-o dax=always`) over `/dev/vext0` custom DAX block device.
         s4: mechanics — (a) reads map sealed extents straight from host memory (`100 VMs`, one copy,
             zero guest page cache); (b) writes hit private CoW pages, tracked in a bitmap and
             flushed over a direct commit virtqueue (`F_COMMIT_VQ`).
         s5: payoff — `-209,669` lines deleted (`726 files`), full stock XFS out of the box,
             `pgbench -i -s 50` init `46.5 s → 17.2 s` (`2.7× faster`).
         s6: closing — "Zero custom filesystem." / "Same shared-memory superpower." + legible
             AI-generated-presenter disclosure; final toast and sign-off.
SCRIPT:  "Let's talk about your filesystem. Clade FS started by porting Fuchsia's Rust filesystem,
         F-X-F-S, into the Linux kernel. Guest metadata, shared host memory over DAX. Clever — except
         now you own a whole Linux filesystem: two hundred thousand lines of custom kernel and FUSE
         code, chasing POSIX edge cases forever. So we moved the seam one layer down. Why build a
         filesystem when Linux already has X-F-S? Now Clade FS gives the guest a custom DAX block
         device and runs stock X-F-S right on top. Reads still map sealed extents straight from host
         memory — one copy across a hundred VMs, zero guest page cache. Writes land on private
         copy-on-write pages, tracked in a bitmap and flushed straight over a direct virtqueue.
         Result? Two hundred and nine thousand lines deleted. Full stock X-F-S out of the box. And
         Postgres init dropped from forty-six seconds to seventeen. Same shared-memory magic. Zero
         custom filesystem. Got it? Good. Now fuck off."
SOURCES: README.md ("Why", "How it works", historical note); CONTEXT.md; commit `89fd7dbe4d`
         (726 files, 209,669 deletions); commit `5e986a4f8b` (guest dirty bitmap + 2 MiB THP);
         commit `6dd8951510` (`F_COMMIT_VQ` direct commit virtqueue); `pgbench -i -s 50` comparison
         (46.5 s on Fxfs vs 17.20 s on XFS DAX, 2.7x faster).
BANNED:  a real celebrity's name, face or cloned voice; nudity or sexualised framing; cartoon
         critters; felt textures; dark void, glow, gradients, glass cards, purple grading, bullet
         lists, icons in circles, floating particles, three cards in a row, a logo docked in a
         corner, captions repeating every spoken word.
QA:      inspect `presenter-bubbles.png` for identity, generous bubble coverage, one intact flute and
         right-rail clearance; verify narration pronunciation via transcription; inspect avatar
         lip-sync frames at start, middle and end; run `check --json` and `snapshot --review`;
         verify rendered MP4 picture, duration and audio loudness/carve.
