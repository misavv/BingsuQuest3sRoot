# This exploit is patched on the newest kernel (upd. 25 Dec 2026)
# Quest 3S (`panther`) Runtime Root via CVE-2026-143204

This package is a one-click root for a Meta Quest 3S on the `g3da5` kernel.
It is a Quest 3S port of the `Bingsu-Quest-3-Root` exploit harness, with an
extra step at the end that restarts `adbd` as root so a normal `adb shell
whoami` prints `root`.

Everything happens at runtime. No partition is formatted, flashed, or
remounted. Reboot the headset and root is gone.

| Item | Value |
|---|---|
| Target | Meta Quest 3S (`ro.product.device=panther`) |
| Kernel | `5.10.252-g3da587732ff5` |
| System build | `4183210024500610` or newer (same kernel) |
| Vulnerability | CVE-2026-143204, Linux 5.10 TCP Use-After-Rebirth |
| Goal | Real kernel `uid 0` in `adb shell` |
| Persistence | None, reboot resets everything |

---

## Credit where it is due

None of this started here. The Quest 3S port stands on a lot of work from
other people:

- **Bingsu-Quest-3-Root** by **Jamman101213**:
  <https://github.com/Jamman101213/Bingsu-Quest-3-Root>
  This repo gave us the race harness (`uar_exp.c`, plus the prebuilt
  `uar_exp_er` and `uar_exp_m16` binaries), the credential holder
  (`bingsu_hold_fast`), the KASLR probe (`filterprobe2`), the on-device retry
  scripts (`bingsu_gate.sh`, `bingsu_chain.sh`), and the whole SELinux to
  credential chain idea. The original repo targets Quest 3 (`eureka`).
- **Hyunwoo Kim**: public Use-After-Rebirth proof of concept. The race stage
  in `uar_exp.c` is adapted from that PoC.
- **HorizonX-Quest-Root**: provided the `asuid` binary that runs the payload
  with real UID 0 and the capability sets recomputed on exec.
- **AOSP Android 14 adbd**: `packages/modules/adb/daemon/main.cpp` shows how
  `ro.secure`, `ro.debuggable`, and `service.adb.root` control the adbd
  privilege drop. The last step in the payload is built around that logic.

What changed for Quest 3S:

- New static addresses for the `panther` image (`_ctype`, `selinux_state`,
  and `stub15`).
- Device checks for `ro.product.device == panther`, kernel
  `5.10.252-g3da587732ff5`, and build `>= 4183210024500610`.
- Display sleep handling and KASLR parsing tuned for this device.
- `q3s_adbprop`, which edits `ro.secure` in the live property area.
- Payload restarts `adbd` through init, and the host script checks for root
  through a normal `adb shell`.

If you copy or fork this package, please keep the Bingsu repo and its author
credited.

---

## The bug: CVE-2026-143204

CVE-2026-143204 is a Use-After-Rebirth in the Linux 5.10 TCP stack. The short
version is that an out-of-order skb can be left in a socket's rb tree after
the owner is freed. The exploit uses that to get a controlled 32-bit kernel
decrement.

The race harness does this:

1. Wins the listener/connected-socket conversion race, leaving a shallow
   copied skb (`skb2`) in the rb tree.
2. Purges the rb tree, which frees the `skbuff_fclone_cache` object.
3. Reclaims that object with a `kmalloc-512` `cmsg` spray.
4. Triggers another purge through `connect(AF_UNSPEC)` ->
   `tcp_disconnect()` -> `skb_rbtree_purge()`.

The fake skb has `users = 1` and a CFI-compatible destructor. On release,
`sock_rmem_free()` runs:

```c
atomic_sub(skb->truesize, &sk->sk_rmem_alloc);
```

The fake object sets `skb->sk = target - 0xe8`, so the subtraction lands on
`target`. `skb->truesize` is the value being subtracted. That gives us a
32-bit decrement at an arbitrary kernel address.

Some kernel offsets used by the fake skb on 5.10:

| Field | Offset/value |
|---|---|
| `sizeof(struct sk_buff)` | `0xf0` |
| second fclone skb | object `+0xf0` |
| `skb->sk` | `+0x18` |
| `skb->destructor` | `+0x60` |
| fclone flags byte | `+0x7e` |
| `skb->head` | `+0xd0` |
| `skb->truesize` | `+0xe0` |
| `skb->users` | `+0xe4` |
| `fclone_ref` | object `+0x1e0` |
| `sock::sk_rmem_alloc` | `+0xe8` |

The working settings from Bingsu are one exploit process per attempt,
`users=1`, destructor mode, `spin=150`, `hot=620`, and
`BINGSU_EARLY_RETRY=300`.

---

## Quest 3S addresses

The Quest 3S kernel is not the same image as Quest 3 (`eureka`), so the
Bingsu addresses do not transfer. These are the Quest 3S `panther` base
addresses, before the per-boot KASLR slide:

| Symbol | Base address |
|---|---|
| `_ctype` (leak anchor) | `0xffffffc009edf1b8` |
| `selinux_state` | `0xffffffc00a9431d8` |
| `stub15` (destructor stub) | `0xffffffc00943ffc0` |

Slide calculation:

```text
slide = leaked_x28 - 0xffffffc009edf1b8
```

Sanity checks: the slide should be 2 MiB aligned and under
`0x100000000000`. Live addresses are just base + slide:

```text
live selinux_state = 0xffffffc00a9431d8 + slide
live stub15        = 0xffffffc00943ffc0 + slide
```

The slide changes on every boot, so the host script always leaks it fresh.
Never reuse an old slide.

---

## How the chain works

### 1. Leak the KASLR slide

`q3s_filterprobe2` sets up a perf tracepoint filter that triggers a kernel
WARN through `process_preds`. The warning prints registers into the kernel log,
including `x28`. `klogread.sh` pulls out the `x28` value and the host script
turns it into the slide.

If the tracepoint fails or the leaked value does not pass the alignment check,
the script retries in the same cycle and then moves to another boot if needed.

### 2. Flip SELinux to Permissive

The script targets `selinux_state + slide` and subtracts 1 from the enforcing
byte:

```text
0x01010001 -> 0x01010000
```

`bingsu_gate.sh` runs one fresh exploit process per attempt and checks
`getenforce` after each hit. The display gets put to sleep first. The race is
much more reliable and much faster with the screen off. Once SELinux reads
`Permissive`, the chain moves on.

### 3. Leak the holder's credential

`q3s_bingsu_hold_fast` opens the `kmem:kmem_cache_alloc` tracepoint and calls
`setuid(getuid())` a few times. Each call allocates a new `cred` through
`prepare_creds()`. The holder matches allocations with `bytes_req == 0xa8`
and `bytes_alloc == 0xc0`, reads the pointer from the event, and prints:

```text
BINGSU_CRED=0x... site=0x... pid=...
```

It then stays alive so that credential stays allocated. The kernel `struct
cred` layout for this tree:

| Field | Offset |
|---|---|
| `usage` | `0x00` |
| `uid` | `0x04` |
| `gid` | `0x08` |
| `suid` | `0x0c` |
| `sgid` | `0x10` |
| `euid` | `0x14` |
| `egid` | `0x18` |
| `fsuid` | `0x1c` |
| `fsgid` | `0x20` |
| `securebits` | `0x24` |
| `cap_inheritable` | `0x28` |
| `cap_permitted` | `0x30` |
| `cap_effective` | `0x38` |
| `cap_bset` | `0x40` |
| `cap_ambient` | `0x48` |

### 4. Three-field credential chain

`bingsu_chain.sh` does three verified subtractions on the holder's cred:

| Step | Target | Value change | Subtract |
|---|---|---|---|
| 1 | `cred + 0x14` (`euid`) | `2000 -> 0` | `2000` |
| 2 | `cred + 0x24` (`securebits`) | `47 -> 0` | `47` |
| 3 | `cred + 0x40` (`cap_bset`) | `0xc0 -> 0xffffffff` | `0xc1` |

Every field is retried until the holder reports the right value locally. The
`euid` step uses a 50 ms pre-sleep. `securebits` and `cap_bset` keep the 1 s
pre-sleep from the original harness. Once all three values are read back and
verified, the chain touches `/data/local/tmp/bingsu_go`.

### 5. Release the payload

The holder sees the marker, checks that the IDs are zero and the securebits
and bounding set match, then runs:

```text
/data/local/tmp/asuid 0 /system/bin/sh /data/local/tmp/q3s_payload.sh fast
```

Since `cap_bset` is now full and `SECURE_NOROOT` is clear, the next exec as
euid 0 makes Linux 5.10 recompute the capability sets in
`handle_privileged_root()`. The payload runs as real UID 0 with full
capabilities.

### 6. Make `adb shell` root

A Quest 3S is a user build. `ro.secure` is `1`, `ro.debuggable` is `0`, and
Android 14 `adbd` normally decides to drop privileges and become UID 2000
(`shell`). The payload handles that in three steps:

1. `q3s_adbprop ro.secure 0` edits the live property area under
   `/dev/__properties__`. It changes only the one-byte value `1` to `0`, so
   the record stays the same length. `setprop ro.secure 0` is refused by init,
   which is why this helper exists.
2. `setprop service.adb.root 1` sets the standard adb root marker.
3. `setprop ctl.restart adbd` asks init to restart the stock `adbd` service.

When `adbd` starts again, it reads `ro.secure=0`, so
`should_drop_privileges()` returns false and it stays UID 0. Its shell
children inherit that, so `adb shell whoami` prints `root`.

If `ro.secure` cannot be changed, the payload falls back to setting
`ro.debuggable=1` together with `service.adb.root=1`, which also makes
`should_drop_privileges()` return false.

None of these property changes survive a reboot. `ro.secure` lives in the
RAM-backed property area, and the payload does not touch any partition.

---

## Supported device scope

The script only runs on a Quest 3S that matches all of these:

- `getprop ro.product.device` is `panther`
- `uname -r` is `5.10.252-g3da587732ff5`
- `getprop ro.build.version.incremental` is `4183210024500610` or higher

Anything else is refused. The Quest 3 (`eureka`) build uses different kernel
addresses, and other kernel builds need fresh offsets.

Host and device requirements:

- Windows 10 or 11 with a USB cable. `adb.exe` is included in `bin\`.
- Quest 3S with Developer Mode and USB debugging enabled, and the host ADB
  key already authorized.
- Battery above 10%.
- No Magisk or other root solution needed.

---

## Running it

1. Plug the Quest 3S into the PC and check ADB:

   ```bat
   bin\adb.exe devices
   ```

   Accept the USB debugging prompt in the headset if it appears.

2. Double-click `ROOT.bat`, or run:

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\src\quest3s_oneclick.ps1
   ```

3. Let it run. It will:
   - find the Quest 3S and check the device model, kernel, and build
   - push the local assets into `/data/local/tmp`
   - sleep the display (unless you pass `-KeepAwake`)
   - leak the KASLR slide and win the SELinux gate
   - start the holder and run the three-field chain
   - wait for the payload to release and for root `adbd` to come back
   - check root through a regular `adb shell` and wake the display

4. Check from any terminal:

   ```bat
   bin\adb.exe shell whoami
   root
   bin\adb.exe shell id
   uid=0(root) gid=0(root) groups=0(root) context=u:r:shell:s0
   ```

5. Reboot the headset when you want root gone.

### Options

| Option | Default | What it does |
|---|---|---|
| `-Serial <serial>` | auto-detect | Pick a device when more than one is connected |
| `-Attempts N` | `250` | Retry budget per race field |
| `-MaxCycles N` | `4` | Boot cycles to try, including auto recovery reboots |
| `-KeepAwake` | off | Leave the display on. Slower and less reliable |
| `-NoAutoReboot` | off | Never reboot automatically. Stop instead |

Examples:

```bat
ROOT.bat -Serial YOUR_SERIAL_HERE -Attempts 300
ROOT.bat -KeepAwake -NoAutoReboot
```

### What happens on failure

- If the headset panics or reboots during the gate or chain, the script treats
  that as a failed cycle and starts over on the new boot.
- If a holder from an earlier run is still alive, the script reboots first.
  The subtract is not safe to repeat on the same cred, so a second run must
  start from a fresh boot.
- If the chain aborts after the holder started, the script reboots before
  trying again, unless `-NoAutoReboot` was passed.
- If `adbd` does not come back right away after the payload restarts it, the
  script calls `adb reconnect`, waits for the device, and checks `whoami` and
  `id` again.

---

## Files

```text
ROOT.bat                       Double-click launcher
README.md                      This file
bin\adb.exe                    Bundled Windows ADB
bin\AdbWinApi.dll
bin\AdbWinUsbApi.dll
assets\q3s_uar_exp_er          SELinux gate race harness
assets\q3s_uar_exp_m16         Credential chain race harness
assets\q3s_bingsu_hold_fast    Credential holder
assets\q3s_filterprobe2        KASLR leak probe
assets\asuid                   UID/GID exec helper
assets\q3s_adbprop             Runtime property edit helper
assets\q3s_rootd               Optional root command daemon
assets\q3s_rootctl             Client for q3s_rootd
src\quest3s_oneclick.ps1       Host orchestrator
src\q3s_payload.sh             UID 0 payload and adbd handoff
src\bingsu_gate.sh             On-device gate retry loop
src\bingsu_chain.sh            On-device three-field chain
src\q3s_cleanup.sh             Stops stale racers
src\klogread.sh                Reads x28 out of the kernel log
src\q3s_adbprop.c              Source for q3s_adbprop
src\q3s_rootd.c                Source for q3s_rootd
src\q3s_rootctl.c              Source for q3s_rootctl
vendor\bingsu\                 Original Bingsu exploit sources
```

Asset SHA-256 values for this build:

| File | Size | SHA-256 |
|---|---:|---|
| `q3s_uar_exp_er` | 1,901,528 | `9075282e66ca18861f55d93caf3382dce216f7d39a17f655055ffce513098f74` |
| `q3s_uar_exp_m16` | 1,891,144 | `48c904c78595011db3644ef33283ec4c3dfab649d0da3fc9741499d9c6c5f5b6` |
| `q3s_bingsu_hold_fast` | 1,609,736 | `6018be0175b16ea9ad20e5f9c5fe972ab9f8c9811acd3ef138bbeddbf777653d` |
| `q3s_filterprobe2` | 38,336 | `343771e9a7429ce899b42a13d004155a143fc460fdcccaeffcfca0a144013b82` |
| `asuid` | 2,219,768 | `fa951279fb7f4aa598664a1813bc90e9b0116d00305cc625907e2d9c5df00df5` |
| `q3s_adbprop` | 9,920 | `548b19bb4b1e66f96d225b3883624c603f5c927793fef9757bb015d776387cf9` |
| `q3s_rootd` | 9,037,608 | `1441c526b71f66742bbe1b4aa9099ff46354c8e7e6b705d567fa49e787c46561` |
| `q3s_rootctl` | 9,020,200 | `9c1dc0de3e18a42d90b897c56838de9230d0eec204df0135b883b2398a30490d` |

---

## Test status

The Quest 3S exploit chain itself has been run on-device before this package
was put together. On boot
`b0d45f4d-ee74-4339-8ce3-75a6063abdc7` (2026-12-22) the log showed:

- KASLR leak and SELinux gate succeeded
- holder printed `BINGSU_CRED`
- three-field chain ended with `CHAIN_ALL_OK`
- payload ran as `uid=0(root)`, `selinux=Permissive`, `NoNewPrivs=0`,
  `Seccomp=0`
- `q3s_rootd` socket came up

The new adbd-root handoff in this package (`q3s_adbprop`, the `ro.secure=0`
edit, `service.adb.root=1`, `ctl.restart adbd`, and the host `whoami` check)
has been built and syntax-checked, but it has not had a live run yet. When it
works, the last lines should look like this:

```text
whoami: root
id:     uid=0(root) gid=0(root) groups=0(root) context=u:r:shell:s0
...
ADB_PROPS ro.secure=0 ro.debuggable=0 service.adb.root=1
ADBD pid=<pid> uid=0
```

---

## References

- `Bingsu-Quest-3-Root`: <https://github.com/Jamman101213/Bingsu-Quest-3-Root>
- CVE-2026-143204, Linux 5.10 TCP Use-After-Rebirth
- Hyunwoo Kim, public Use-After-Rebirth PoC
- Linux 5.10 `net/core/skbuff.c`, `include/linux/cred.h`,
  `security/commoncap.c` (`handle_privileged_root()`)
- AOSP Android 14 `packages/modules/adb/daemon/main.cpp`
  (`should_drop_privileges`, `drop_privileges`)
- Bionic `libc/system_properties` (`prop_area`, `prop_info`)
