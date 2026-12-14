# CVE-2025-10948 — libjson trailing-backslash OOB read (root-cause via patch diff)

**Product:** MikroTik RouterOS 7 · **Component:** `libjson.so` (JSON parser) ·
**Class:** out-of-bounds read (CWE-125) · **Vector:** HTTP `/rest/...` ·
**Fixed in:** RouterOS 7.20.1 · **Analyzed builds:** 7.20 (vuln) vs 7.20.8 (fixed), `arm`.

This root cause was recovered by **patch-diffing** the two `libjson.so` builds
(same size, different hash) with the project's Ghidra headless pipeline, then
diffing the decompiled C. After filtering register-allocation / label-address
noise, the patch is **one semantic change**.

Demo Video ![DOS](./mikroTikDoS.mp4)

## The patch delta

Function `FUN_0001269c` (`0x0001269c`), the JSON string escape handler:

```c
  iVar13 = __str_find(pcVar15, (uint)pcVar17, '\\', 0);   // index of next '\' in segment
  string::append(&local_54, pcVar15);
  if (iVar13 == -1) goto done;                            // no backslash -> done
  uVar5 = (int)pcVar17 - iVar13;                          // bytes left after the '\'

- if (uVar5 == 0) {        //  7.20   VULNERABLE: only bails on exactly 0 left
+ if (uVar5 < 2)  {        //  7.20.8 FIXED: bail when < 2 bytes remain
      string::push_back(cVar3);                           // emit the literal '\'
      goto done;
  }
  pcVar18 = pcVar15 + iVar13;                             // pcVar18 -> the '\'
  bVar1 = pcVar18[1];                                     // <-- OOB READ (line 1838)
  switch (bVar1) { ... \n \r \t \u ... }                 // dispatch on escaped char
```

## Root cause

`uVar5` is the number of bytes remaining **after** a backslash found at the end of
a string segment. When a JSON string ends in a **lone trailing backslash**, one
byte remains (`uVar5 == 1`): the vulnerable build does **not** take the early-out
and executes `bVar1 = pcVar18[1]`, reading **one byte past the end of the parse
buffer**, then dispatches control flow on that out-of-bounds byte (and, for a
`\u` escape, would read up to 4 more at `pcVar18+2`, though that path has its own
`uVar5 < 6` guard). The fix bails whenever fewer than 2 bytes remain.

**Trigger:** a JSON string whose content's final byte is `\`, located at the exact
end of a buffer with no readable byte after it (CWE-125 read, controllable
branch target from adjacent memory).

## Why it needs the raw /rest buffer (not the StreamParser harness)

`json::StreamParser::feed(char const*, uint)` **copies** the fed bytes into an
internal growing buffer (`FUN_000119d0(dest, …, data, data+len)`), which carries
slack / a terminator. So a 1-byte over-read lands on that in-bounds slack and does
**not** fault when driven through `feed()/read()` — confirmed empirically with a
guard-page harness (`emu/cve_poc.py`): 0/7 trailing-`\` payloads crashed on 7.20.

The real crash occurs on the code path that parses the **HTTP `/rest` request
body in place** — a length-exact, non-NUL-padded buffer — so `pcVar18[1]` reads
unmapped/adjacent memory. Reproducing it therefore needs either:
1. the live `/rest` path on a vulnerable build (7.20.x < 7.20.1) with a request
   body ending in a lone backslash inside a JSON string; or
2. a function-level harness that sets the parser state's buffer pointers
   (`param_1[4]/[5]`) directly at a **guarded, non-terminated** buffer and calls
   `FUN_0001269c` — bypassing `feed()`'s slack-adding copy.

## Instruction-level pinpoint (asm) & deterministic harness

Disassembling `libjson.so` (Ghidra based the `.so` at `0x10000`, so `FUN_0001269c`
= **file offset `0x269c`**):

- The OOB read is `ldrb r1, [r8, #1]` at **file offset `0x2c18`** (Ghidra `0x12c18`),
  immediately before `cmp r1, #0x75` (the `\u` check) — i.e. it dispatches on the
  escaped char `bVar1`.
- This instruction is **byte-identical in 7.20 and 7.20.8**; the patch is purely
  the **upstream guard** that decides whether control reaches `0x2c18` when only a
  lone backslash remains.

`emu/cve_diff.py` is a deterministic differential harness (qemu-user `bth` host +
gdb breakpoint at `0x2c18`): it drives `StreamParser` and reports whether the OOB
read is reached.

**Findings:**
- ✅ Harness validated: a normal escape `{"a":"x\n y"}` **reaches** `0x2c18` on 7.20.
- ⚠️ Simple trailing-backslash inputs (`{"a":"A\`, `["A\`, escaped-quote variants)
  do **not** reach `0x2c18` via `StreamParser` — they error before the escape
  handler (an unterminated tail is not scanned as a completed string segment).
- Consequently the live `/rest` fuzzer (20k+ cases, size-swept) saw **0 crashes**:
  the vulnerable `uVar5 == 1` state at `0x2c18` is not reached by those inputs.

**Differential result (emu/cve_diff.py, 7.20 vs 7.20.8):** every reachable escape
payload (`\n`, raw `0x0A`, `\r`, `\t`, backslash-before-raw-newline, etc.) reaches
`0x2c18` **identically in both builds** → they are all `uVar5 >= 2` (normal
escapes), never the vulnerable `uVar5 == 1`. The patch's differential only shows
at `uVar5 == 1` = a backslash that is the **last byte of the scanned segment**.

**Why `StreamParser` cannot fire it:** the escape handler only runs on a
well-formed *closed* string, and a closed JSON string's content cannot end in a
lone backslash (it would be `\"`, escaping the quote → string stays open → the
parser errors out *before* the handler; confirmed — all unterminated / trailing-
backslash inputs returned `reach0x2c18=False`). So through `feed()/read()` the
`uVar5 == 1` state is unreachable.

**Conclusion / next vector:** the bug is real and pinned (C + asm), but it is NOT
firable via `StreamParser`. CVE-2025-10948's live trigger must use a **different
parse entry** — most likely the raw `/rest` request-body path where the body is a
length-exact buffer segment (so a lone trailing backslash *is* possible at the
segment end) rather than a quote-delimited `StreamParser` string. That raw path is
the remaining RE lead for a firing PoC. This is consistent with the live `/rest`
fuzzer (20k+ cases) and the `StreamParser` emulation both showing 0 crashes.

## Deterministic crash proof (Unicorn, emu/emu_pageboundary.py)

Emulating the exact instructions with the vulnerable register state:

```
0x12c14  add  r8, r7, r8     ; r8 = segment_base + backslash_index
0x12c18  ldrb r1, [r8, #1]   ; OOB read of the byte after the lone backslash
```

- **vuln run** — segment ends in a lone `\` as the **last mapped byte** (length-exact
  buffer, next page unmapped): the `ldrb` reads the guard page → **FAULT / crash CONFIRMED**.
- **control run** — same segment placed with slack after it: read stays mapped → no fault.

=> The OOB read is a **real crash primitive** when the JSON string buffer is
length-exact and the lone backslash lands at a page boundary. This is the crash
CVE-2025-10948 describes, proven at the instruction level.

## Why it doesn't fire live through /rest on this build

`www`/`StreamParser` copy the request body into a `std::string` (NUL-terminated,
with capacity slack). So the lone backslash is never the *last byte before unmapped
memory* — the 1-byte over-read lands on the terminator/slack, not a guard page.
Live firing would require the body to reach the parser as a **length-exact buffer
with no terminator** AND the backslash to align to a page boundary — not arranged
by the quote-delimited StreamParser path. The one live "crash" observed (n=2537,
chunked) did **not** reproduce on a fresh full-memory device (5000x, 0 crashes), so
it was **memory pressure**, not this OOB read.

## Separately: a bounded unauth memory-drain (characterised, not a reliable DoS)

Independent of the OOB read, sustained unauthenticated `/rest` requests do visibly
drain the device's free memory, and a bogus `Authorization` header is enough to
reach the path. Early runs looked alarming: from a fresh boot, free memory fell
steadily and roughly linearly (on a 512&nbsp;MiB hEX&nbsp;S, from ~366&nbsp;MiB
downward at ~0.27&nbsp;MiB/s with a stable ~20-minute projection to exhaustion),
and one early run did drive `www` to the point of becoming unreachable. Taken alone
that suggested a clean unauthenticated denial-of-service.

A controlled calibration, however, substantially downgrades that conclusion, and it
is recorded here in full so the writeup does not overclaim. The calibration
(`cve-2025-10948-live.py --calibrate`) measured the drain rate at four request-body
sizes while reading `free-memory` over SSH before and after each fifteen-second
phase, with the following result:

| body size | req/s | drain | bytes leaked / request |
|---|---|---|---|
| 1,024   | 702 | **0.48 MiB/s** | 720 |
| 8,192   | 639 | 0.17 MiB/s | 284 |
| 65,536  | 353 | 0.15 MiB/s | 458 |
| 262,144 | 571 | **−0.02 MiB/s** (memory *recovered*) | −41 |

Three facts follow directly from those numbers. First, the per-request cost is
**fixed and small** (on the order of a few hundred bytes) and is **not scaled by the
body size** — making the body 256&nbsp;times larger did not increase the drain, it
decreased it. Second, the drain is therefore **bound by request rate**, and the rate
is itself capped at roughly 800&nbsp;requests per second by RouterOS's limit on
concurrent `www` connections, so the smallest body (which permits the most requests
per second) is paradoxically the fastest drainer, at a ceiling of about
0.48&nbsp;MiB/s. Third, and most importantly, at the largest body the measured drain
was **negative**: the device's reclaimer was freeing memory faster than the load
consumed it, which is exactly the behaviour that produced the ~150&nbsp;MiB "floor"
seen in longer runs rather than a slide to zero.

The honest characterisation is therefore a **minor, bounded, self-healing
per-request allocation** rather than a dependable denial-of-service. It can be
pushed harder only by defeating the request-rate cap with HTTP keep-alive
(`cve-2025-10948-live-stream.py` does exactly this, reusing each TCP connection to
exceed the ~800&nbsp;req/s ceiling), and whether that is sufficient to beat the
reclaimer all the way to out-of-memory on a given model depends on how much RAM the
device has and how aggressively it reclaims under pressure. On the 512&nbsp;MiB
hEX&nbsp;S it is marginal: reachable from a fresh boot with sustained effort, but not
a quick or guaranteed outage. The earlier single observation of `www` becoming
unreachable is consistent with reaching that margin once under favourable timing, not
with an unconditional OOM primitive.

Drivers for this finding are `leak_test.py` (malformed-vs-valid comparison),
`leak_max.py` (max-pressure connection-per-request load), `cve-2025-10948-live.py
--dos`/`--calibrate` (the measurements above), and `cve-2025-10948-live-stream.py`
(the keep-alive high-rate variant).

## Validation status / what this proves

- ✅ The toolchain (pull → extract → decompile → **patch-diff**) **located a real
  CVE's exact root cause and fix** from stripped firmware alone.
- ✅ Confirmed the semantic delta is isolated to one comparison in one function.
- ⏳ A faulting PoC via `StreamParser` is absorbed by its internal buffer; the
  outstanding step is path (1) or (2) above.

## Live test (own device)

To get the full `nv::` IPC chain the emulation lacked, the lab hEX S was
**downgraded 7.20.8 → 7.20** (`/system package downgrade`; reversible — upgrade
back after). `poc_live.py` then sends an authenticated `/rest/ip/address/print`
request whose JSON body ends in a lone backslash (Content-Length exact, so the
body buffer has no trailing byte). Expected: the `www` worker segfaults on the
OOB read and RouterOS respawns it — a **soft crash** (service PID change / brief
port-80 drop); repeated → DoS. `/rest` authenticates, so creds are supplied at
runtime (never stored); the flaw triggers even with a bogus password, the credentials
is only to show the monitor the Out Of Memory Exhaustion Rate (decreasing Available RAM).


Current device state at time of writing: **running vulnerable 7.20** (restore to
7.20.8 with a package upgrade when testing is done).
