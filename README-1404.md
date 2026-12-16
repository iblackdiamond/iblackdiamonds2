# FW 14.04 - one-button nexHEN

Press **JB** on the console. That is the whole operating procedure.

    python serve_1404.py

then on the PS4 browser open `http://<this-pc>:1992/index.html`, wait for the
button to say **JB**, and press it.

`--port N` runs it beside `serve_zrm.py` instead of fighting it for 1992.

## What the button actually does

Nothing new in the wiring. It is the session of **2026-12-05** turned into
a button: the same seven commands, in the same order, with the same gates,
and the gate text is checked against **the console's own answer** rather
than assumed from the absence of an error. The one deliberate change:
steps 3-7 now load **nexHEN** (`payload.bin`, official `nexHEN-PS4.bin`
v1.10) instead of the GoldHEN blob - same `H4` calls, same gates, a
different image behind `H4.load()`, with its own measured allowlist.

| # | step | sent | gate the answer must contain |
|---|------|------|------------------------------|
| 1 | kernel chain + .text patches | `stages/01_fire_bh.js` | `SAFE-TO-DIE` |
| 2 | safe-exit gate | a one-line read of `window.__SR_SAFE` | `"safe":true` |
| 3 | nexHEN loader | `stages/02_hen_def.js` | `H4 ready` |
| 4 | payload allowlist | `H4.load()` | `"passed":true` |
| 5 | map RWX + copy | `H4.mapit()` | `"spotBad":0` |
| 6 | byte read-back | `H4.check()` | `"ready":true` |
| 7 | launch | `H4.go('LAUNCH')` | `"started":true` |

**A failed gate stops the run.** Verified by injection, not by reading the
code: forcing step 2 to answer wrong leaves the transcript at

    step 2 (safe-exit gate): the console's answer does not contain '"safe":true'
    -- stopping before the next step

and steps 3-7 are never sent, so the loader is never even defined. The happy
path was verified the same way: all 7 gates present, `JB-DONE`, and a second
press refused with `already done`.

## Why it is wired through the server and not into the bootstrap

`chain_afunix.js` here is the **byte-identical** copy that ran the 14.04 chain
on hardware. It long-polls `GET /cmd`, evals what it gets with the exploit
primitive in scope, and POSTs the answer to `/result` - and `/cmd` already
refuses to hand out a second command while one is in flight. So a run is just
"push a stage, wait for its result, check its gate, push the next", which the
server does in `jb_thread()`.

The 14.02 package did this differently: its `chain_afunix.js` carries a
`window.__RUN` hook that fetches `/auto1400.js`. **That hook does not exist in
the 14.04 bootstrap**, and the standing rule here is *never reimplement the
bootstrap*. Driving it from the server needs no edit to it at all.

The button arms only once `GET /jbstat` reports `page_alive` - i.e. once the
console's own REPL is long-polling `/cmd`. Arming on anything else would queue
work that nothing is listening for.

## Step 1, the part that was hard

The post-HEN panic `failed to free DMEM: 2` is fixed by **two bytes** in
kernel `.text`, carried as the 25th entry of the kexec patch table:

    rva 0x427df0   (VA 0xffffffff82627df0)
      stock : 0f 8e 2d 01 00 00    jle  82627F23
      patch : 90 e9 2d 01 00 00    nop ; jmp 82627F23

The displacement is untouched: a `jcc rel32` is 6 bytes and a `jmp rel32` is
5, so a `90` in front leaves the jump ending at the same address the `jcc` did
and it resolves to the same target. Taking it unconditionally skips **only**
the blockpool destructor's DMEM release walk - `82627F23` onward is still the
complete teardown (`mtx_lock`, `LIST_REMOVE` with both sanity checks,
`dec dword_FFFFFFFF844CD270[idx]`, `mtx_unlock`, `free(pool)`). Cost: DMEM
blocks leak until reboot.

If that patch ever fails to verify, step 1 falls back to pinning `f_count` at
`struct file + 0x28` on each open pool, which needs no page-table walk because
`struct file` is a UMA object. Offsets are measured from `finit` (`822C5680`)
and `blockpool_create` (`82628050`), not assumed.

## Contents

| file | bytes | sha256 (first 16) | origin |
|------|-------|-------------------|--------|
| `index.html` / `h.html` | 6181 | `b7bce409f2098482` | new; ES5 only |
| `chain_afunix.js` | 1239689 | `6382c9490bea8a58` | verbatim from `zrm`, ran on 14.04 |
| `int64.js` | 2787 | `a79a3334a3f2c75b` | verbatim |
| `mem.js` | 28202 | `4a1b688e8061372b` | verbatim |
| `rpc_worker.js` | 6534 | `b3b0e3ee54284764` | verbatim |
| `stages/01_fire_bh.js` | 236374 | `5c4dd0da8bebb05a` | fire BH, as it ran |
| `stages/02_hen_def.js` | 13832 | `81df8cf3d9851373` | the H4 loader, nexHEN allowlist |
| `payload.bin` | 1730928 | `0fc404c5ab432fc5` | nexHEN-PS4.bin v1.10 (official release asset) |
| `patches/hen_1404_v2.bin` | 574464 | `15bcd0bb546e2164` | legacy GoldHEN 2.2.0 blob - rollback only, not fetched |
| `serve_1404.py` | 32716 | `ff6ae8ae746e5e8f` | `serve_zrm.py` + `/jb` + `/jbstat` |

Rows for files the nexHEN switch touched (page, loader, server,
`payload.bin`) were re-measured on 2026-12-16 against the files on disk.

`payload.bin`'s full sha256 is
`0fc404c5ab432fc5260c738617875e86af4d4d92f60071185484504fe0eee9aa`
(the digest published on the nexHEN v1.10 GitHub release), and
`H4.load()` refuses to proceed unless its own structural gates pass on it:
exact size, entry-at-offset-0 head bytes, chunk count, byte-sum, the
`"platform":"PS4","version":"v1.10","build":"75"` tag, the XZ header,
the `[nexHEN stub]` strings and `/data/payload.bin.tmp` at their measured
offsets, and no `GoldHEN` string anywhere. Re-measuring after an update
is covered below.

The legacy blob's full sha256 is
`15bcd0bb546e2164e2640bcded2fa8835d4f769b5043288c9636bc7ec37210fe`.

## Touching payload.bin (updating nexHEN)

`payload.bin` is the only nexHEN copy: an official `nexHEN-PS4.bin`
release asset from [ItsJokerZz/nexHEN](https://github.com/ItsJokerZz/nexHEN/releases),
the file nexHEN's docs say to load from the exploit host on PS4. To
update nexHEN: download the new release's `nexHEN-PS4.bin`, verify its
sha256 against the digest on the release page, replace `payload.bin`,
then re-measure the allowlist in `stages/02_hen_def.js` and update, in
one edit: `WANT_BYTES`, `WANT_SHA`, `WANT_SUM` (sum of all bytes mod
2^32), `WANT_ENTRY` (0 while the stub stays at offset 0), the chunk
count `ceil(bytes / 0x10000)`, and the offsets of the version/build
JSON, the XZ header (`fd 37 7a 58 5a 00`), the `[nexHEN stub]` strings
and `/data/payload.bin.tmp`. Until then the gates fail closed -
`H4.load()` answers `"passed":false` and `H4.mapit()` refuses - which
is intended: an unmeasured blob must not be mapped.

Two more things when touching it:

- The mapping is 4 MiB (`H.size` in `stages/02_hen_def.js`). If a
  future nexHEN image outgrows that (plus `H.check()`'s 0x4000
  read-back slack), raise `H.size` or the copy will overrun the map.
- Keep `h1=1` in the page query (`index.html`). Under `H1_SAFE` the
  bootstrap fetches neither `payload.bin` nor the kpatch blob, so H4
  is the only fetcher/launcher. Without `h1=1` the bootstrap's own
  stage 10 would also launch `payload.bin` - a double launch.

Rollback to GoldHEN: point `URL4` in `stages/02_hen_def.js` back at
`/patches/hen_1404_v2.bin` and restore that loader's previous
GoldHEN gates (entry 0x5990, 9 chunks, 1404 dispatcher arms) from
history; the blob itself is still on disk, sha256 above.

## Operating notes, learned the hard way

- **One press per boot.** A second run in the same boot cannot work: the cred
  gate sees a cred it does not recognise and takes the no-write branch, and
  the kexec stage sees the kernel already patched. Cold boot between attempts.
- **Do not Refresh and do not go Back.** Reloading a page that is driving the
  exploit kills it.
- nexHEN takes over SceShellUI itself, so the screen blinks and this page
  closes. That is step 7 succeeding, not a crash.
- Nothing on the console is deleted: `/data/hen`, `hen.ini`, plugins and
  settings are left as they are.
- The run leaks DMEM blocks and some VA until reboot. Harmless in a HEN
  session.

## What is NOT claimed here

The button itself has been exercised against a **fake console** (both the
happy path and a forced gate failure), not yet against the PS4. Steps 1-2
and the `H4` call sequence of steps 3-7 are exactly what succeeded on
hardware on 2026-12-05, but the image behind `H4.load()` is now nexHEN
instead of GoldHEN, and that combination - this loader launching the
nexHEN stub on 14.04 - has not driven a real run yet. The first real
press is the test.
