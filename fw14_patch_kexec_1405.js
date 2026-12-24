// fw14_patch_kexec_1405.js -- PS4 14.05 HEN kernel patch table (GOLDHEN-1405 port).
//
// 14.05 .text patch sites taken from PSFree's 14.05 kpatch (do_patch), the
// public 14.05 kernel patch file. 24 text sites + sysent[11] = 27 writes.
// (The 1405KEX author's private table had 25 text sites; the extra one is not
// in the PSFree set. The count checks in routeoob1405.js accept 24 or 25.)
//
// stock_hex is the byte prefix that must be at the site before the write
// (prefix of the original instruction, e.g. "0f85" for jne rel32). patch_hex
// is exactly the bytes written (same bytes as the PSFree write calls).
//
// Table schema consumed by routeoob1405.js acceptHenTable():
//   fw "14.05", KEXEC_GADGET 0x171066, TEXT_SITES, 3 SYSENT_SITES,
//   3 INVARIANTS, verifyStatic(rd), verifyRuntimeSysent(rd).
(function () {
  "use strict";

  /* ---- 14.05 kernel constants (1405KEX PoC + PSFree 14.05) ------------- */
  var KEXEC_GADGET = 0x171066;   // ff 26 = jmp qword ptr [rsi] (14.05)
  var SYSENT       = 0x1102b70;  // sv_table (same rva as 14.04)
  var SYSENT_SZ    = 0x30;
  var KEXEC_SLOT   = 11;
  var SYSENT661    = 0x110a760;  // sysent + 661*0x30 (same rva as 14.04)

  var INVARIANTS = [
    [0x1c0, "0f01f86548892425"],   // XFAST_SYSCALL
    [0x1c8, "a8020000"],
    [0x171066, "ff26"]             // the kexec gadget
  ];

  /* SYSENT_SITES: verified 14.05 values (same rvas/stock as 14.04).
     [rva, stock_hex, patched_hex]; null stock = dynamic sy_call. */
  var SYSENT_SITES = [
    [0x1102d80, "00000000", "02000000"],  // sysent[11].sy_narg = 2
    [0x1102d88, null,       null],        // sysent[11].sy_call = kbase+KEXEC_GADGET
    [0x1102dac, "04000000", "01000000"]   // sysent[11].sy_thrcnt 4 -> 1
  ];

  /* TEXT_SITES: [rva, stock_hex, patch_hex] -- PSFree 14.05 do_patch. */
  var TEXT_SITES = [
    // amd64_syscall() caller checks (rvas unchanged since 14.04)
    [0x490,    "ffffffff", "00000000"],   // is_invalid_syscall: mov [k+0x490], 0
    [0x4b5,    "7213",     "eb00"],       // libkernel range check: jb  -> jmp
    [0x4b9,    "750f",     "eb00"],       // ... jne -> jmp
    [0x4c2,    "72",       "eb"],         // ... jb  -> jmp
    // copy bounds guards (bcopy + bzero/pagezero/memcpy/pagecopy/copyin/
    // copyinstr/copystr)
    [0xacd,    "76",       "eb"],
    [0x2be1fd, "76",       "eb"],         // bzero
    [0x2be241, "76",       "eb"],         // pagezero
    [0x2be2bd, "76",       "eb"],         // memcpy
    [0x2be301, "76",       "eb"],         // pagecopy
    [0x2be4ad, "76",       "eb"],         // copyin
    [0x2be95d, "76",       "eb"],         // copyinstr
    [0x2bea2d, "76",       "eb"],         // copystr
    // sys_dynlib_load_prx / sys_dynlib_dlsym checks
    [0x1b7cb4, "0f84",     "90e9"],       // load_prx: nop + jmp
    [0x1b81f3, "0f85",     "eb04"],       // dlsym skip check 1
    [0x1b8203, "0f84",     "eb04"],       // dlsym skip check 2
    [0x1b8223, "0f84",     "90e9"],       // dlsym: nop + jmp
    [0x1b8268, "0f82",     "90e93c01"],   // dlsym: jb -> nop + jmp
    [0x3bf230, "554889e5", "4831c0c3"],   // dlsym helper -> xor eax,eax; ret
    // sys_mmap / sys_mprotect: allow RWX
    [0x1fb63a, "33",       "37"],         // sys_mmap max prot 0x33 -> 0x37
    [0x1fb63d, "33",       "37"],
    [0x2fd6bc, "0f85",     "eb04"],       // vm_map_protect check: jnz -> jmp
    // sys_setuid: allow changing euid
    [0x392dd6, "74",       "eb"],         // privilege check je -> jmp
    // sysVeri: no delayed panic
    [0x629d24, "7407",     "eb00"],       // veriPatch (delayedPanicCb)
    [0x62a60f, "7541",     "eb00"]        // delayedPanicSuspend
  ];

  function hexToBytes(h) {
    var a = [];
    for (var i = 0; i < h.length; i += 2) a.push(parseInt(h.substr(i, 2), 16));
    return a;
  }
  function bytesToHex(b) {
    var s = "";
    for (var i = 0; i < b.length; i++) s += (b[i] < 16 ? "0" : "") + (b[i] & 255).toString(16);
    return s;
  }

  /* rd(rva, n) -> array of n bytes read from kernel base + rva. */
  function verifyStatic(rd) {
    var inv = INVARIANTS.map(function (x) {
      var got = bytesToHex(rd(x[0], x[1].length / 2));
      return { rva: "0x" + x[0].toString(16), got: got, want: x[1], pass: got === x[1] };
    });
    var rows = TEXT_SITES.map(function (x) {
      var nn = Math.max(x[1].length, x[2].length) / 2;
      var got = bytesToHex(rd(x[0], nn));
      return { rva: "0x" + x[0].toString(16), got: got, pre: x[1], post: x[2],
               stock: got.slice(0, x[1].length) === x[1],
               patched: got.slice(0, x[2].length) === x[2] };
    });
    return {
      rows: rows, inv: inv,
      invariants: inv.every(function (x) { return x.pass; }),
      stock: rows.every(function (r) { return r.stock; }),
      patched: rows.every(function (r) { return r.patched; }),
      mixed: rows.filter(function (r) { return !r.stock && !r.patched; })
                 .map(function (r) { return r.rva; })
    };
  }

  /* Live sysent[11] check: the two static fields must hold the patched
     values. sy_call is compared by the caller (dynOk). */
  function verifyRuntimeSysent(rd) {
    var rows = SYSENT_SITES.map(function (x) {
      if (x[1] === null) {
        return { rva: "0x" + x[0].toString(16), dynamic: true, pass: true };
      }
      var got = bytesToHex(rd(x[0], x[2].length / 2));
      return { rva: "0x" + x[0].toString(16), got: got, pre: x[1], post: x[2],
               stock: got === x[1], patched: got === x[2], pass: got === x[2] };
    });
    return { rows: rows, patched: rows.every(function (r) { return r.pass; }) };
  }

  window.__HEN1405 = {
    fw: "14.05",
    ported: true,
    portNote: "24 text sites from PSFree 14.05 kpatch (do_patch) + sysent[11]; same 14.05 kernel",
    KEXEC_GADGET: KEXEC_GADGET,
    SYSENT: SYSENT, SYSENT_SZ: SYSENT_SZ, SYSENT661: SYSENT661,
    KEXEC_SLOT: KEXEC_SLOT,
    TEXT_SITES: TEXT_SITES,
    SYSENT_SITES: SYSENT_SITES,
    INVARIANTS: INVARIANTS,
    hexToBytes: hexToBytes, bytesToHex: bytesToHex,
    verifyStatic: verifyStatic,
    verifyRuntimeSysent: verifyRuntimeSysent
  };
})();
