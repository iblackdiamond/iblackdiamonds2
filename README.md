# 1404hen - one-button nexHEN for PS4 firmware 14.04

Serves one page to the PS4 browser. Press **JB** and the host walks the
console through seven gated commands, stopping at the first gate the console's
own answer fails.

    python serve_1404.py

then open `http://<this-pc>:1992/index.html` on the PS4, wait for the button to
say **JB**, and press it. That is the whole operating procedure.

## Requirements

- A PS4 on firmware **14.04**
- Python 3 (standard library only) on the PC
- PC and console on the same network

## How it works

`chain_afunix.js` is the 14.04 bootstrap, not edited for this project: it
builds the exploit primitive, then long-polls the host for commands and evals
them with that primitive in scope. `serve_1404.py` pushes one stage, waits for
the console's answer, and checks it against a gate before sending the next.

| # | step | gate the answer must contain |
|---|------|------------------------------|
| 1 | kernel chain + `.text` patches | `SAFE-TO-DIE` |
| 2 | safe-exit gate | `"safe":true` |
| 3 | nexHEN loader | `H4 ready` |
| 4 | payload allowlist | `"passed":true` |
| 5 | map RWX + copy | `"spotBad":0` |
| 6 | byte read-back | `"ready":true` |
| 7 | launch | `"started":true` |

The HEN behind steps 3-7 is **nexHEN** (`payload.bin` = official
`nexHEN-PS4.bin` v1.10). To update it, replace `payload.bin` and
re-measure the allowlist gates in `stages/02_hen_def.js` - see
[README-1404.md](README-1404.md#touching-payloadbin-updating-nexhen).

**A failed gate stops the run.** The reasoning behind each step, the exact
commands and the operating notes are in [README-1404.md](README-1404.md).

## Status, as recorded in README-1404.md

- The seven commands are the ones that succeeded on hardware, in the
  session of 2026-12-05, with the HEN behind steps 3-7 since swapped from
  GoldHEN to nexHEN (same `H4` calls and gates, differently measured
  allowlist). The nexHEN-through-this-loader combination is not yet
  hardware-verified.
- The **button** itself (this page plus the `/jb` runner) has been exercised
  against a fake console - the happy path and a forced gate failure - not yet
  against a PS4. The first real press is the test.
- **One press per boot.** A second run in the same boot cannot work. Cold boot
  between attempts.
- **Do not Refresh and do not go Back** while a run is in progress.
- nexHEN takes over SceShellUI itself (toolbox in Settings / quick menu),
  so the screen blinks and the page closes. That is step 7 succeeding,
  not a crash.

## Repository layout

| path | what it is |
|------|------------|
| `index.html`, `h.html` | the one-button page (same file under two names) |
| `serve_1404.py` | host: static server, the 7-step `/jb` runner, `/jbstat` progress, a live REPL and transcript |
| `chain_afunix.js`, `core.js`, `mem.js`, `int64.js`, `ps4_offsets.js`, `rpc_worker.js` | the bootstrap |
| `stages/01_fire_bh.js` | step 1 - kernel chain + `.text` patches |
| `stages/02_hen_def.js` | step 3 - the `H4` loader (fetches and launches nexHEN) |
| `payload.bin` | the nexHEN image: official `nexHEN-PS4.bin` v1.10 from ItsJokerZz/nexHEN, fetched by `H4.load()` |
| `fw14_patch_kexec_1404.js`, `patches/1404patch.bin` | the kernel patch set ported from 14.02 |
| `patches/hen_1404_v2.bin` | legacy GoldHEN 2.2.0 blob, kept only as a rollback artefact - no longer fetched |
| `kpayload.bin` | build output of the 14.04 port (not fetched by the JB page) |

## Verifying the files

[README-1404.md](README-1404.md#contents) lists the size and sha256 of every
file the console runs. The repository stores files byte-for-byte
(`.gitattributes` turns off line-ending conversion), so a checkout on any OS
hashes the same:

    sha256sum chain_afunix.js stages/01_fire_bh.js stages/02_hen_def.js payload.bin

## Documents

| file | subject |
|------|---------|
| [README-1404.md](README-1404.md) | how the button works, the seven gates, hashes, operating notes |

## Before you run the server

`serve_1404.py` binds `0.0.0.0:1992`, serves this directory, and evals on the
console whatever is POSTed to `/send`. Run it only on a network you trust.

## Credits

- **Mansour** - [x.com/iiMansourrr](https://x.com/iiMansourrr), `mansourr_`
- **SiSTRo** - [ko-fi.com/sistro/shop](https://ko-fi.com/sistro/shop)
- **nexHEN** - [github.com/ItsJokerZz/nexHEN](https://github.com/ItsJokerZz/nexHEN)
- **GoldHEN** - [github.com/GoldHEN](https://github.com/GoldHEN/) (previous HEN; blob kept for rollback)
- **Scene-Collective/ps4-hen** - [github.com/Scene-Collective/ps4-hen](https://github.com/Scene-Collective/ps4-hen/tree/main)

And to everyone who stood by me and helped along the way.

## Disclaimer

This repository is published for educational and research purposes.
Research and homebrew on your own console, at your own risk. Kernel patches
can panic the console. Nothing here is affiliated with or endorsed by Sony.
