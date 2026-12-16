(function () {
  // ===================================================================
  // H4 -- the 14.04 nexHEN loader for the zrm page.
  //
  // H4 is only this file's handle name (the JB runner in serve_1404.py
  // calls H4.load/mapit/check/go); the HEN it loads is nexHEN, not
  // GoldHEN. The blob is /payload.bin at the server root -- the file
  // nexHEN's own docs say to load "from your exploit host" on PS4 --
  // i.e. ItsJokerZz/nexHEN's official release asset nexHEN-PS4.bin.
  // Updating nexHEN is therefore: replace payload.bin with the new
  // release asset, then re-measure the gates below (see TOUCHING
  // payload.bin in README-1404.md). There is no second copy to drift.
  //
  // nexHEN-PS4.bin is a binldr-style payload.bin: a small flat stub at
  // offset 0 (55 48 89 e5 ... = push rbp; mov rbp,rsp) followed by an
  // XZ-packed ELF image. The stub unpacks the ELF itself and hands it
  // to an ELF loader on port 9021 (starting one if none answers), so
  // mapping the flat image and calling offset 0 -- exactly what
  // H4.mapit()/H4.go() do -- is the intended launch, the same slot a
  // binldr host uses. This differs from the old GoldHEN blob
  // (patches/hen_1404_v2.bin, kept only as a rollback artefact, no
  // longer fetched): that one began with an e9 jump to an entry at
  // 0x5990 and had its own 1404 dispatcher arms measured gate by gate.
  //
  // MEASURED offline against payload.bin itself (nexHEN v1.10,
  // build 75), 1,730,928 B (0x1a6970), sha256
  // 0fc404c5ab432fc5260c738617875e86af4d4d92f60071185484504fe0eee9aa
  // (the digest published on the v1.10 GitHub release), 27 chunks:
  //      0x00000  55 48 89 e5 41 57 41 56   entry is AT offset 0
  //      0x02b20  "platform":"PS4","version":"v1.10","build":"75"
  //      0x02b50  fd 37 7a 58 5a 00 00 01   XZ stream header, packed ELF
  //      0x192754 "[nexHEN stub] cannot map the unpack buffers"
  //      0x1927d9 "/data/payload.bin.tmp"  (where the stub stages it)
  //      0x1928f6 "[nexHEN stub] entering the unpacked image"
  //   no "GoldHEN" anywhere; byte-sum (mod 2^32) 0x0d227beb.
  //
  // These gates are pinned to v1.10/build 75 on purpose: a nexHEN
  // update MUST fail them until it is re-measured, exactly as a wrong
  // GoldHEN build failed the old allowlist. Refusing to map an
  // unmeasured blob is the correct answer.
  //
  // The bootstrap does not also launch this file: index.html runs the
  // chain with h1=1, and chain_afunix.js fetches neither payload.bin
  // nor the kpatch blob under H1_SAFE. H4 is the only fetcher.
  // Dropping h1=1 from the page query would double-launch nexHEN.
  //
  // NOTHING IS LAUNCHED HERE. H4.go() is a separate call.
  // ===================================================================
  // 4 MiB mapping: the nexHEN image is 1,730,928 B and the stub
  // unpacks its ELF into buffers it maps itself, so the window only
  // has to hold the flat image plus the read-back slack H.check()
  // probes after it. 2 MiB (the GoldHEN size) would fit this build
  // but leave almost no headroom for the next nexHEN release.
  var H = { bin: null, map: null, fd: -1, size: 0x400000, done: 0,
            ready: false, started: false, entry: 0, chunks: 0 };
  window.H4 = H;

  var URL4 = "/payload.bin";
  var WANT_BYTES = 1730928, WANT_ENTRY = 0, CH = 0x10000;
  var WANT_SHA = "0fc404c5ab432fc5260c738617875e86af4d4d92f60071185484504fe0eee9aa";
  var WANT_SUM = 0x0d227beb;

  function L(tag, d){
    try {
      var x = new XMLHttpRequest();
      x.open("POST", "/t", false);
      x.setRequestHeader("Content-Type", "application/x-www-form-urlencoded");
      x.send("tag=" + encodeURIComponent("H4-" + tag)
           + "&detail=" + encodeURIComponent(String(d)));
    } catch (e) { }
  }
  function hx2(v){ return (v < 16 ? "0" : "") + v.toString(16); }
  function E(){ var r = callAddr(libkernelBase.add32(off.k__error));
                return p.read4(new int64(r.lo, r.hi)) | 0; }
  function at(b, o, pat){
    if (o + pat.length > b.length) return false;
    for (var i = 0; i < pat.length; i++) if (b[o + i] !== pat[i]) return false;
    return true;
  }
  function findB(b, pat, from){
    for (var i = from || 0; i + pat.length <= b.length; i++) {
      var k = 0; while (k < pat.length && b[i + k] === pat[k]) k++;
      if (k === pat.length) return i;
    }
    return -1;
  }
  function A(s){ var a = []; for (var i = 0; i < s.length; i++)
                   a.push(s.charCodeAt(i) & 0xff); return a; }

  H.load = function () {
    var x = new XMLHttpRequest();
    x.open("GET", URL4 + "?v=" + (+new Date()), false);
    x.overrideMimeType("text/plain; charset=x-user-defined");
    x.send(null);
    var t = x.responseText, n = t.length;
    var b = new Uint8Array(n);
    for (var i = 0; i < n; i++) b[i] = t.charCodeAt(i) & 0xff;
    H.bin = b;
    // nexHEN's stub is the entry: a flat payload.bin starts with its
    // entry function, not with a jump over a header. Keep the e9
    // case so the reported entry stays honest for either shape.
    if (b[0] === 0xe9) {
      var rel = (b[1] | (b[2] << 8) | (b[3] << 16) | (b[4] << 24)) | 0;
      H.entry = (5 + rel) >>> 0;
    } else {
      H.entry = 0;
    }
    H.chunks = Math.ceil(n / CH);
    var sum = 0; for (var j = 0; j < n; j++) sum = (sum + b[j]) >>> 0;
    var head = ""; for (var k = 0; k < 6; k++) head += hx2(b[k]);

    var g = {
      bytes:      (n === WANT_BYTES),
      headEntry:  at(b, 0, [0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56]),
      entry:      (H.entry === WANT_ENTRY),
      chunks:     (H.chunks === 27),
      sumMatch:   (sum === WANT_SUM),
      verTag:     (findB(b, A('"platform":"PS4","version":"v1.10","build":"75"'))
                     === 0x2b20),
      xzHdr:      at(b, 0x2b50, [0xfd,0x37,0x7a,0x58,0x5a,0x00,0x00,0x01]),
      stubTag:    (findB(b, A("[nexHEN stub] cannot map the unpack buffers"))
                     === 0x192754),
      stubEnter:  (findB(b, A("[nexHEN stub] entering the unpacked image"))
                     === 0x1928f6),
      dataTmp:    (findB(b, A("/data/payload.bin.tmp")) === 0x1927d9),
      noGold:     (findB(b, A("[GoldHEN]")) < 0
                     && findB(b, A("GoldHEN")) < 0)
    };
    var fails = [];
    for (var kk in g) if (!g[kk]) fails.push(kk);
    H.gates = g; H.gatesPassed = (fails.length === 0);
    H.sum = sum;
    L("LOAD", "len " + n + " head " + head + " entry 0x" + H.entry.toString(16)
      + " chunks " + H.chunks + " sum 0x" + sum.toString(16)
      + " gates " + (Object.keys(g).length - fails.length) + "/"
      + Object.keys(g).length
      + (fails.length ? ("  FAILED: " + fails.join(",")) : "  ALL PASS"));
    return JSON.stringify({ step: "load", bytes: n, head: head,
      entry: "0x" + H.entry.toString(16), chunks: H.chunks,
      sum: "0x" + sum.toString(16), gates: g, failed: fails,
      passed: H.gatesPassed, sha_expected: WANT_SHA });
  };

  // NOTE: the METHOD is mapit(); H.map stays the ADDRESS.
  // Naming both `map` made H.check() dereference a function
  // whenever it ran before the mapping existed.
  H.mapit = function () {
    if (!H.bin) return "run H4.load() first";
    if (H.map) return "already mapped at " + H.map;
    if (!H.gatesPassed) return "the allowlist did not pass -- refusing to map";
    // jitshm_create (533) answers EPERM at uid 1 -- MEASURED this boot, this
    // process: rc -1 errno 1. Also MEASURED this boot, same process:
    //   mmap(0, 0x4000, RWX, MAP_ANON|MAP_PRIVATE, -1, 0) -> 0x2007fc000 errno 0
    //   mmap(0, 0x4000, RW , MAP_ANON|MAP_PRIVATE, -1, 0) -> ok, then
    //   mprotect(addr, 0x4000, 7) -> rc 0, and 48 31 c0 c3 written into the
    //   +X page read back byte-exact.
    // So allocate anonymously. Resolve the veneers exactly the way the probe
    // did -- a real libkernel veneer through callAddr, never scRaw/scAny.
    function veneerAt(rva) {
      var ad = libkernelBase.add32(rva >>> 0), v = p.read8(ad);
      if ((v.low & 0x00ffffff) !== 0xc0c748 || (v.hi >>> 24) !== 0x49) return null;
      if (!(p.read1(ad.add32(12)) === 0x72 && p.read1(ad.add32(13)) === 0x01
            && p.read1(ad.add32(14)) === 0xc3)) return null;
      return { num: ((v.low >>> 24) | ((v.hi & 0x00ffffff) << 8)) >>> 0, addr: ad };
    }
    var V = { 477: null, 74: null };
    for (var rv = 0x10000; rv < 0x80000; rv += 8) {
      var vv = veneerAt(rv);
      if (vv && V.hasOwnProperty(vv.num) && V[vv.num] === null) V[vv.num] = vv;
    }
    if (!V[477]) { L("MAP", "no plain mmap veneer in libkernel");
                   return "no mmap veneer"; }
    var fd = -1, how = "anon-rwx", ZERO = new int64(0, 0);
    var mr = callAddr(V[477].addr, ZERO, H.size, 7, 0x1002, -1, ZERO);
    var a = new int64(mr.lo >>> 0, mr.hi >>> 0);
    if ((a.hi >>> 0) === 0xffffffff) {
      var e1 = E();
      if (!V[74]) { L("MAP", "RWX mmap errno " + e1 + ", no mprotect veneer");
                    return "rwx mmap errno=" + e1; }
      how = "anon-rw+mprotect";
      mr = callAddr(V[477].addr, ZERO, H.size, 3, 0x1002, -1, ZERO);
      a = new int64(mr.lo >>> 0, mr.hi >>> 0);
      if ((a.hi >>> 0) === 0xffffffff) {
        var e2 = E();
        L("MAP", "both forms failed: rwx errno " + e1 + ", rw errno " + e2);
        return "mmap failed rwx=" + e1 + " rw=" + e2; }
      var pr = callAddr(V[74].addr, a, H.size, 7).i32 | 0;
      if (pr !== 0) { var e3 = E();
        L("MAP", "mprotect +X rc " + pr + " errno " + e3);
        return "mprotect rc=" + pr + " errno=" + e3; }
    }
    p.write4(a.add32(0x1000), 0x5a5a5a5a);
    var w = (p.read4(a.add32(0x1000)) >>> 0) === 0x5a5a5a5a;
    p.write4(a.add32(0x1000), 0);
    if (!w) { L("MAP", "mapping not writable at " + a); return "not writable"; }
    H.map = a; H.fd = fd; H.done = 0;
    // dirty every page from USERLAND first, so no page is first written
    // from ring 0 later.
    var touched = 0;
    for (var o = 0; o < H.size; o += 0x1000) {
      var ad = a.add32(o); p.write4(ad, p.read4(ad) >>> 0); touched++;
    }
    // copy every chunk
    var b = H.bin, bad = 0;
    for (var ci = 0; ci < H.chunks; ci++) {
      var o0 = ci * CH, nn = Math.min(CH, b.length - o0);
      var base = a.add32(o0), k = 0;
      for (; k + 4 <= nn; k += 4)
        p.write4(base.add32(k), (b[o0+k] | (b[o0+k+1] << 8)
                 | (b[o0+k+2] << 16) | (b[o0+k+3] << 24)) >>> 0);
      for (; k < nn; k++) p.write1(base.add32(k), b[o0 + k]);
      for (var j = 0; j < nn; j += 997)
        if ((p.read1(base.add32(j)) & 0xff) !== b[o0 + j]) bad++;
      if ((p.read1(base.add32(nn - 1)) & 0xff) !== b[o0 + nn - 1]) bad++;
      H.done = o0 + nn;
    }
    L("MAP", how + " RWX " + a + " size 0x" + H.size.toString(16)
      + " prefaulted " + touched + " pages, copied " + H.done + "/" + b.length
      + " spot-check bad " + bad);
    return JSON.stringify({ step: "map", how: how, fd: fd, map: String(a),
      size: "0x" + H.size.toString(16), prefaulted: touched,
      copied: H.done, total: b.length, spotBad: bad });
  };

  H.check = function () {
    if (!H.map || !H.bin) return "nothing mapped";
    var b = H.bin, bad = 0, first = -1;
    for (var i = 0; i < b.length; i++)
      if ((p.read1(H.map.add32(i)) & 0xff) !== b[i]) {
        bad++; if (first < 0) first = i; }
    var nz = 0;
    for (var q = b.length; q < b.length + 0x4000; q += 8)
      if ((p.read4(H.map.add32(q)) >>> 0) !== 0) nz++;
    var head = ""; for (var h = 0; h < 6; h++)
      head += hx2(p.read1(H.map.add32(h)) & 0xff);
    H.ready = (bad === 0 && nz === 0 && H.done === b.length);
    L("CHECK", "compared " + b.length + " bytes: mismatch " + bad
      + (first >= 0 ? (" first 0x" + first.toString(16)) : "")
      + ", BSS non-zero " + nz + ", head " + head
      + " => READY=" + H.ready);
    return JSON.stringify({ step: "check", bytes: b.length, mismatch: bad,
      first: first, bssNonZero: nz, head: head, ready: H.ready });
  };

  H.go = function (confirm) {
    if (!H.ready) return "H4.check() has not passed";
    if (confirm !== "LAUNCH") return "pass the string LAUNCH to start it";
    // ⛔ Loading the HEN restarts SceShellUI, which kills this process, which runs
    // fdescfree, which runs the blockpool destructor 82627DA0 on every pool
    // the fire left open. On 2026-12-05 that panicked the console with
    // "failed to free DMEM: 2" AFTER a completely successful install. The
    // fire's SAFE RELEASE stage zeroes pool+0x48/+0x4C so 82627df0 takes its
    // jle and the destructor never calls 82478320. Refuse to launch until it
    // has reported SAFE-TO-DIE.
    if (window.__SR_SAFE !== true) {
      var srv = (window.__SR && window.__SR.VERDICT) || "never ran";
      L("GO", "REFUSED: safe release is " + srv);
      return "REFUSED -- the safe-release stage says " + srv
           + ". Launching now would panic the kernel at process exit.";
    }
    var pthr = libkernelBase.add32(off.k_pthread_create);
    var pb = p.read1(pthr) & 0xff;
    if (pb !== 0x55 && pb !== 0xf3)
      return "pthread_create prologue 0x" + hx2(pb) + " -- refusing";
    var hbuf = alloc(64); hbuf.u8.fill(0);
    var rc = callAddr(pthr, hbuf.addr, new int64(0, 0),
                      H.map, new int64(0, 0)).i32 | 0;
    var handle = new int64(hbuf.dv.getUint32(0, true),
                           hbuf.dv.getUint32(4, true));
    H.started = (rc === 0);
    L("GO", "pthread_create @" + pthr + " prologue 0x" + hx2(pb)
      + " rc " + rc + " handle " + handle + " entry 0x"
      + H.entry.toString(16) + " STARTED=" + H.started);
    return JSON.stringify({ step: "go", rc: rc, handle: String(handle),
      pthread: String(pthr), entry: "0x" + H.entry.toString(16),
      started: H.started, errno: rc ? E() : 0 });
  };

  return "H4 ready: H4.load() -> H4.mapit() -> H4.check() -> H4.go('LAUNCH')";
})()
