# Hyper-V checks

Cloud sessions cannot run Hyper-V, so these scripts run on your Windows host.
At the end of M0, M3, M5 and M8 to M12, boot the VHDX that CI built and paste the
COM1 log into the milestone's PR. A session that finds a failing Hyper-V log in
a PR treats it like a failing test.

The scripts need the Hyper-V PowerShell module and an elevated PowerShell:
membership of Hyper-V Administrators manages the VM but may not open its COM1
pipe. They work in Windows PowerShell 5.1 and PowerShell 7. Windows client
editions refuse to run unsigned scripts by default; allow them for the current
window with:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
```

## Once: create the VM

Download the `microl4-vhdx` artifact from the PR's CI run, either from the
Actions page or with the GitHub CLI:

```powershell
gh run download --repo glslang/microL4 --name microl4-vhdx --dir microl4-vhdx <run-id>
```

Then create the VM. It is a Generation 2 VM named `l4` with 512 MB, one vCPU
with processor compatibility mode off, Secure Boot off, COM1 on
`\\.\pipe\l4-com1`, and no automatic checkpoints. Pass `-SwitchName ''` if
you have no `Default Switch`; networking is not needed until M9, whose
`New-L4Switch.ps1` moves the adapter to a switch of its own.

```powershell
.\New-L4Vm.ps1 -VhdxPath .\microl4-vhdx\disk.vhdx
```

From M3 the kernel refuses to boot without SMEP, SMAP and XSAVE, which
processor compatibility mode hides. A VM created before M3 needs it turned off
once, with the VM off:

```powershell
Set-VMProcessor -VMName l4 -Count 1 -CompatibilityForMigrationEnabled $false
```

## Each check: boot a new VHDX

```powershell
.\Test-L4Vhdx.ps1 -VhdxPath .\microl4-vhdx\disk.vhdx
```

This swaps the disk in, starts the VM, copies COM1 to the console until
`TEST PASS`, `TEST FAIL`, `KERNEL PANIC`, `LOADER ERROR` or `LOADER PANIC`
(or 60 seconds), turns the VM off, and prints `PASS` or `FAIL`. The log is
saved as `l4-com1-<time>.log`; paste it into the PR.

The CI image boots with `test=hello`, so a passing M0 log ends like this, with
the hypervisor line reading Hyper-V:

```text
microL4 kernel 0.1.0 (debug)
...
cpu: hypervisor Hyper-V ("Microsoft Hv")
cmdline: "test=hello"
hello from microL4
TEST PASS
```

The kernel halts after `TEST PASS` on Hyper-V, since there is no
`isa-debug-exit` device; the script turns the VM off.

## At the M5 check

CI builds one artifact, `microl4-vhdx-m5-check`, with one VHDX per test, each
in a folder named after the test: `threads` and `fault`, M5's done-when, and
`ring3`, `tlb`, `isolation` and `redteam-movss`, which show what QEMU cannot:
TF at `syscall_entry`, `#XM`, UMIP, a real TLB, XSAVE switching between
threads, and the `#DB` a `mov ss` defers into ring 0. Download it and boot
each in turn:

```powershell
gh run download --repo glslang/microL4 --name microl4-vhdx-m5-check --dir m5-check <run-id>

$expect = [ordered]@{
    'threads' = 'boot: entering the root task', 'threads: thread A was preempted',
        'threads: the preemptions in the order', 'TEST PASS'
    'fault' = 'boot: entering the root task', 'fault: handler received VMFault',
        'BlockedOnReply, priority 210', 'fault: handler killed thread F',
        'fault: thread F stayed stopped', 'TEST PASS'
    'ring3' = 'entry: syscall_entry at', 'ring3:  1 first entry', 'ring3:  9 #XM',
        'ring3: 10 MXCSR 0x1d84 after the #XM', 'ring3: 12 syscall with TF set:',
        'ring3: 24 done:', 'TEST PASS'
    'tlb' = 'boot: entering the root task', 'phase 1, Frame_Remap to read-only',
        'phase 1: Frame_Remap read-write', 'phase 2, Frame_Unmap', 'phase 2: Frame_Map',
        'phase 3, PageTable_Unmap', 'phase 3: PageTable_Map and Frame_Map', 'TEST PASS'
    'isolation' = 'boot: entering the root task',
        'isolation: thread X: x87, SSE and segment check 0, general-register check 0;',
        'isolation: thread Y: x87, SSE and segment check 0, general-register check 0;',
        "isolation: the root task's x87 and SSE state: check 0", 'TEST PASS'
    'redteam-movss' = 'boot: entering the root task', 'redteam: movss: 5 probes',
        'probe 0 (mov ss; syscall (Yield) with TF): label 3,',
        'probe 1 (mov ss; int3 with TF): label 3,',
        'probe 2 (mov ss; int 0x80 with TF): label 3,',
        'probe 3 (mov ss; int1 (ICEBP) with TF): label 3,',
        'probe 4 (mov ss; ud2 with TF): label 3,',
        'redteam: movss: all 5 probes ended in their own fault', 'TEST PASS'
}
$failed = @()
foreach ($test in $expect.Keys) {
    .\Test-L4Vhdx.ps1 -VhdxPath ".\m5-check\$test\disk.vhdx" -TimeoutSeconds 120 `
        -LogPath "m5-$test.log" -Expect (@('cpu: hypervisor Hyper-V') + $expect[$test])
    if ($LASTEXITCODE -ne 0) { $failed += $test }
}
"failed: $failed"
```

Paste the six logs, `m5-<test>.log`, into the PR. The script stops reading at
`TEST PASS`, so no expectation follows it: the root task's `DEBUG HALT 0`
comes after it and is never read. Each log must show:

| Test | What the log must show | What it settles |
| --- | --- | --- |
| `threads` | two ring-3 threads at the same priority, each preempted by the 100 Hz timer with the other running in between: `threads: thread A was preempted ... times with the other thread running in between` and the preemptions in order. Either thread's first line may come first | M5's done-when |
| `fault` | a user page fault reaching its handler thread, which prints it, sees the faulting thread `BlockedOnReply, priority 210` in the scheduler dump, kills it, and sees it stay stopped | M5's done-when |
| `ring3` | `ring3:  9 #XM SIMD floating-point exception (vector 19) from ring 3` and `ring3: 10 MXCSR 0x1d84 after the #XM: ZE set` (without them the test fails); `ring3: 12 syscall with TF set: N #DB at syscall_entry`, where N is 0 if the CPU checks TF after IA32_FMASK cleared it, as on QEMU, or 1 if it trapped there and the kernel returned; `UMIP on` in the `ring3: ... bytes of code` line with step 22's `sgdt under UMIP` `#GP`, or `UMIP is off` | the open questions on TF at `syscall_entry`, `#XM` and UMIP (`docs/design.md`, Open questions) |
| `tlb` | each phase's access faulting after `Frame_Remap`, `Frame_Unmap` and `PageTable_Unmap`, and restarting once the page is mapped again | `invlpg` and the CR3 reload on a real TLB |
| `isolation` | check 0 for both threads and the root task, each thread having seen the other run in both phases | XSAVE64 and XRSTOR64 between preempted threads on a real CPU |
| `redteam-movss` | every probe's line and `TEST PASS`, no `KERNEL PANIC`. Record probe 1's vector: `label 3, 0x3/0x0` means the CPU deferred the single step past `int3` and the kernel returned from the ring-0 `#DB` (the M5 fix), `0x1/0x0` that it did not defer it. A `fatal trap` on `trap_vector_0d` (probe 2) or `trap_vector_01` (probe 3) means `#GP` keeps the pending step or `int1` raises a second `#DB` | `docs/redteam/m5-movss-db.md`, "What stays to be confirmed on Hyper-V" |

The `fpu:` and `entry:` lines show XCR0, the XSAVE size, the system-call MSRs
and `IA32_TSC_AUX` as Hyper-V gives them to the kernel.

## At the M8 check

CI builds `microl4-vhdx-m8-check`: `tui/disk.vhdx` boots `test=tui` on the
selftest kernel, `release/disk.vhdx` boots `test=release` on the release
kernel, and beside them are the two scenarios the script follows,
`m8-tui.scenario` and `m8-release.scenario` (copies of this folder's), and
`golden/tui-main.png`, `tui-colours.png` and `tui-quit.png`: the screens
`term` must show at 1024x768, drawn on the host by xtask's
`tui_screendumps_are_the_host_render` from the same bytes `tui` sends.
Download it and run the three checks:

```powershell
gh run download --repo glslang/microL4 --name microl4-vhdx-m8-check --dir m8-check <run-id>

.\Test-L4Vhdx.ps1 -VhdxPath .\m8-check\tui\disk.vhdx -Scenario .\m8-check\m8-tui.scenario `
    -TimeoutSeconds 120 -LogPath m8-tui.log
.\Test-L4Vhdx.ps1 -VhdxPath .\m8-check\release\disk.vhdx -Scenario .\m8-check\m8-release.scenario `
    -LogPath m8-release.log
.\Test-L4Vhdx.ps1 -VhdxPath .\m8-check\release\disk.vhdx -Scenario .\m8-check\m8-release.scenario `
    -ConnectAfterSeconds 20 -TimeoutSeconds 30 -LogPath m8-release-late.log
```

`-Scenario` follows a scenario file in the QEMU harness's format, as
`cargo xtask test` does, over COM1's pipe: each `expect:` must appear after
the one before it, a `next:` must start the very next line, a `send:` is
typed into COM1 once the `expect:` lines above it have matched (`\x14` is
Ctrl-T, `\e` ESC, `\r` Enter), and no line may contain a `forbid:` text.
At each `screendump:` the script saves the VM's screen, through Hyper-V's
`Msvm_VirtualSystemManagementService.GetVirtualSystemThumbnailImage` at
the size of the last `fb: <w>x<h>` line COM1 has shown, 1024x768 here
(and before any `fb:` line), as `l4-<name>.png` beside the log, and the bytes the API
returned as `l4-<name>.rgb565`. Its documentation says only that they are
"raw RGB 565"; the script reads them as Windows' 16-bit RGB 565 bitmaps
are laid out (two bytes a pixel, little-endian, red in the top five bits,
rows from the top), which the M8 check confirmed. The buffer starts with
a 4-byte header, so the pixels are its last 2 × 1024 × 768 bytes; the log
line says how many header bytes it skipped. With the header skipped, the
M8 check's three screens equal `golden/tui-*.png` reduced to RGB 565 at
every pixel compared. If a PNG looks scrambled, shifted sideways or its colours
swapped, say so in the PR and keep the `.rgb565` files. A screen
the script cannot save fails the run, which still goes on to the end so
the log is whole.
`-ConnectAfterSeconds 20` starts the VM and opens the pipe only 20 seconds
later. The script then follows the steps from the `expect:` right above
the first `send:`: it types the `send:` when that line arrives or, if it
never does, once no line at all has come for 10 seconds, and requires the
steps after it. A transmitter that drains has dropped that line, and by
then the boot is over and the root task waits in its `Read`, printing
nothing more until the line is typed; one that waits held the boot back
and sends what it held as soon as the pipe connects, and the boot's quiet
stretches after that, the release kernel's own start the longest, should
take well under 10 seconds (the whole `release` scenario takes about 2
seconds on QEMU's TCG). The script then
prints how many of uart's lines above the `send:`, the `expect:` lines
from `root: cmdline` on, arrived, each counted wherever it comes, and how
the line was typed. The loader's lines do not count: its polled writes
give up after 100,000 polls a byte (`loader/src/serial.rs`), so a
transmitter that waits loses most of them too. The reader's 30-second
limit starts when the reader starts, after the 20-second wait, so in
practice when the pipe connects.

Paste the three logs into the PR and attach the three screens. The screens
must match `m8-check\golden\tui-*.png`: RGB 565 keeps 5 or 6 bits a
channel, so the colours differ slightly by eye, but reduced to RGB 565 the
two are equal pixel for pixel, which the session checks from the attached
screens.

| Run | The log must show | It settles |
| --- | --- | --- |
| `m8-tui` | `cpu: hypervisor Hyper-V`; `bootinfo: framebuffer 0xf8000000-...`; `fb: 1024x768 BGR, stride 1024, ...; 128x48 cells`, with the GOP's size and frame counts; `fb: full clear: uncached <n> us, write-combining <m> us`; `tui: 128x48 terminal`; `tui: frame 1 drawn`; `[console] focus 4 (term)` and `tui: frame 4 drawn` after the script's keys; `tui: quit after 4 keys`; `tui: read 8 bytes`; `term: stats:` with 0 ignored and 0 dropped; `TEST PASS`. Record both clear times | the framebuffer found, handed out and mapped write-combining on Hyper-V; whether write-combining wins over the firmware's MTRR type (H10: the WC clear several times faster than the UC one); keys through the named pipe; Hyper-V's video showing the GOP framebuffer after `ExitBootServices` |
| `m8-release` | every line whole (both M8 runs lost a few bytes of one root line, the cause open: `docs/design.md`, Open questions); uart's line with `burst 15` (working FIFOs) or `burst 1`, ending `, <n> stale THREs`: above 0 means Hyper-V reported THRE while its FIFO held bytes, which uart now ignores; `14 bytes received` and the line read whole, though its last 6 bytes stay below the receive trigger of 8, which only the character timeout delivers; THRE bursts above 0 | M7's 16550 questions: FIFOs, the character timeout, THRE interrupts |
| `m8-release-late` | the script's `Of the 6 uart lines above the first send: (from 'root: cmdline'), K arrived` line: K = 6 if uart's lines written before the pipe had a client arrive once it connects (the transmitter waits; the `send:` is then typed when `release: type a line` arrives), 0 if they are gone (it drains, as M0 saw Hyper-V drop COM1 output with no client; the `send:` is typed after 10 seconds with no line); anything between, say so in the PR; then the rest of the run, `release: read "release input"` to `TEST PASS` | whether a transmitter with no client on the pipe stalls `uart`'s writes |

The `-Scenario` and `-ConnectAfterSeconds` code and the thumbnail were
written without a Windows host to run them. If the script itself fails,
paste its error into the PR with the log, which is written all the same.

## At the M9 check

### First: COM1's lost bytes

Each M8 `m8-release` run lost a few bytes of one of root's lines while
root's summary flooded `uart`, though `uart` wrote every burst after an LSR
that said THRE (`docs/design.md`, Open questions). CI builds
`microl4-vhdx-m9-com1` for this alone, so it can come first:
`release-burst1/disk.vhdx` and `release-burst15/disk.vhdx` boot
`test=release` on the release kernel with `uart.burst=1` or `uart.burst=15`
and `release.flood=32`, and beside them are `m9-release-burst1.scenario`
and `m9-release-burst15.scenario`. `uart.burst=<n>` caps `uart`'s burst:
root prints `root: uart.burst=<n>: uart's burst capped at <n>` after its
`root: cmdline` line, and `uart`'s line ends `burst <n>, <m> stale THREs`.
`release.flood=32` makes root print, right after its summary, 32 lines
from `release: flood 01/32 123456789abc...` to `release: flood 32/32
wxyz...`, 75 bytes each with CR LF: 2,400 bytes, more than `uart`'s
2,048-byte queue, so `uart` holds console's writes and keeps its FIFO fed,
as root's summary did in M8. The scenarios expect the first flood line and
the other 31 with `next:`, each whole, and release's own line right after
the last; a cut line fails the run, and the script goes on from the next
`expect:`, so the log still reaches `uart`'s line and `TEST PASS`.

Run each image three times: twice with the normal reader, and once with
`-Raw`, which copies the pipe's bytes into a file as they come, through a
1 MiB buffer and off the script's thread, so COM1 never waits on the
script's work per line, and reads the lines back from that file:

```powershell
gh run download --repo glslang/microL4 --name microl4-vhdx-m9-com1 --dir m9-com1 <run-id>

foreach ($burst in 1, 15) {
    $vhdx = ".\m9-com1\release-burst$burst\disk.vhdx"
    $scenario = ".\m9-com1\m9-release-burst$burst.scenario"
    foreach ($run in 'a', 'b') {
        .\Test-L4Vhdx.ps1 -VhdxPath $vhdx -Scenario $scenario -LogPath "m9-burst$burst-$run.log"
    }
    .\Test-L4Vhdx.ps1 -VhdxPath $vhdx -Scenario $scenario -LogPath "m9-burst$burst-raw.log" `
        -Raw "m9-burst$burst-raw.com1"
}
```

Paste the six logs into the PR and attach the two `.com1` files, which
hold every byte as it came, CR LF and escape sequences included. A scenario
sees only the lines it expects, so a run can pass with another line cut;
the session reads every line for missing bytes.

| Run | The log must show | It settles |
| --- | --- | --- |
| `m9-burst1-a`, `-b` | `root: uart.burst=1: uart's burst capped at 1`; the 32 flood lines, each whole and right after the one before; `uart`'s line with `, burst 1,`; the rest as `m8-release`; whether every line is whole | with `m9-burst15`: lines whole with burst 1 but cut with 15 mean Hyper-V's FIFO takes fewer bytes after it reports THRE than `uart` writes; cut either way, the named pipe drops what its reader has not taken. Burst 1 also writes more slowly, a THRE interrupt a byte |
| `m9-burst15-a`, `-b` | `root: uart.burst=15: uart's burst capped at 15`; the same flood lines; `, burst 15,`; `Writes held`, which should be above 0: the flood filled the queue | the control: `uart` writes as in the M8 re-run, with the queue full, so whether the loss comes back |
| `m9-burst1-raw`, `m9-burst15-raw` | the same, read through `-Raw` | a burst-15 run cut with the normal reader but whole with `-Raw`: the reader fell behind the pipe, not `uart` or the FIFO; cut with `-Raw` too: Hyper-V's FIFO, or the pipe itself. The `.com1` file shows exactly which bytes went |

If every run is whole, the flood did not bring the loss back, and the M8
loss stays open.

### The network

The networking images go on an internal switch with a fixed subnet, not
the Default Switch, whose NAT subnet changes when the host restarts. Once,
from an elevated PowerShell:

```powershell
.\New-L4Switch.ps1
```

This makes the internal switch `l4-net`, gives the host's `vEthernet
(l4-net)` the address `192.168.77.1/24` and no other, and puts the VM's
network adapter on the switch, adding one, with the VM off, if it has
none; run it again to change the subnet. The CI images boot with
`net.ip=192.168.77.2/24 net.gw=192.168.77.1`. If another of the host's
networks overlaps `192.168.77.0/24`, the script stops and says so: pass
`-Subnet` with another, such as `-Subnet 10.77.0.0/24`, write the words it
prints into each image with `Set-L4Cmdline.ps1 -VhdxPath <disk.vhdx>
-Cmdline '<the image's command line with them>'` before booting it, and
change the scenario's `cmdline:` and the `expect:` lines that name the
addresses to match. `Set-L4Cmdline.ps1` mounts the VHDX, so run it on the
downloaded image, not the VM's copy, and paste its error into the PR if it
fails: it first runs at this check.

A scenario's `udp_echo: <n>` makes `Test-L4Vhdx.ps1 -Scenario` run
`Send-L4Udp.ps1` against the `net.ip=` of the scenario's `cmdline:`: it
pings the guest four times, sends `n` datagrams to its port 7 with
xtask's payloads, window of 8 and limits, prints `udp_echo: <n> sent, <k>
echoed` with any missing indices, and the guest's MAC as the host's
neighbour table has it beside the VM adapter's; its lines go into the log
as `l4:` lines, and a missing datagram or a bad echo fails the run. To try
it by hand while a networking image runs:

```powershell
.\Send-L4Udp.ps1 -Address 192.168.77.2
```

Windows answers the guest's ARP request for the host's address; its
firewall may drop the guest's ping of the host, which does not matter. The
host's pings and the guest's echoes come back as answers to the host's own
requests.

The network scripts were written without a Windows host to run them. If
one fails, paste its error into the PR with the log.

### Then: the network runs

CI builds `microl4-vhdx-m9-check` for M9's done-when on Hyper-V:
`net/disk.vhdx` boots `test=net net.ip=192.168.77.2/24
net.gw=192.168.77.1` on the selftest kernel, `net-mnf/disk.vhdx` the same
with `netvsc.mnf=1`, and beside them are the two scenarios the script
follows, `m9-net.scenario` and `m9-net-mnf.scenario`. With the VM's
adapter on the switch (`New-L4Switch.ps1`, above), run each once, through
`-Raw`: the exchange runs inside the script's line handler, so nothing
reads the pipe for its 5 to 35 s, and `net` prints its gateway line in
that time; with `-Raw` the bytes are copied off the pipe as they come, so
a pipe that drops unread bytes cannot fail the run's `expect:`:

```powershell
gh run download --repo glslang/microL4 --name microl4-vhdx-m9-check --dir m9-check <run-id>

.\Test-L4Vhdx.ps1 -VhdxPath .\m9-check\net\disk.vhdx -Scenario .\m9-check\m9-net.scenario `
    -TimeoutSeconds 120 -LogPath m9-net.log -Raw m9-net.com1
.\Test-L4Vhdx.ps1 -VhdxPath .\m9-check\net-mnf\disk.vhdx -Scenario .\m9-check\m9-net-mnf.scenario `
    -TimeoutSeconds 120 -LogPath m9-net-mnf.log -Raw m9-net-mnf.com1
```

Root starts `vmbus`, `netvsc` and `net`; once `net` prints `echo:
listening on UDP port 7`, the script runs `Send-L4Udp.ps1` against
`192.168.77.2` (four pings, then 100 datagrams, each echo checked, its
lines logged as `l4:` lines), then types Enter, and root prints
`vmbus`'s, `netvsc`'s and `net`'s counters and its verdict. The
exchange comes before the gateway's line in the scenario, though `net`
prints that line first, so that a host that never answers still leaves
root's counters in the log. Paste both logs into the PR.

| Run | The log must show | It settles |
| --- | --- | --- |
| `m9-net` | `cpu: hypervisor Hyper-V`; root's `servers: Hyper-V: SINT 2 is IRQ <n>; channel frame ..., monitor pages ... and ..., event flags ...; netvsc signals the host with SignalEvent` and `servers: vmbus (priority 145, SINT 2 IRQ <n>), netvsc (priority 140), net (priority 130); root CNode <k> of 4096 slots used`; `vmbus: version 4.0` (or 3.0 or 2.4); every `vmbus: offer`, netvsc's among them; `vmbus: netvsc channel <id> open, connection <c>`; `netvsc: up: NVSP <v>, NDIS <v>, MAC 00:15:5d:..., link up, <n> send sections of <m> bytes`; `net: up: 192.168.77.2/24 via 192.168.77.1`; `echo: listening on UDP port 7`; the script's four ping replies and `udp_echo: 100 sent, 100 echoed`, and the guest's MAC in the host's neighbour table equal to the VM adapter's and to `netvsc: up`'s; `net: gateway 192.168.77.1 is at <mac>`; root's `vmbus: stats:`, `netvsc: stats:` with 0 broken packets, 0 dropped and 0 bad queue entries, and `net: stats:` with `, 4 ICMP echo requests answered,` and `, 100 datagrams echoed,`; `TEST PASS`. Record the versions, the offers, the section counts and sizes, and `netvsc`'s ignored messages (the host's notes count there) | the done-when on Hyper-V; the Hypervisor capability, SINT 2 and the SynIC frames on a real host; contact with no UNLOAD first; `SignalEvent` on a channel the host may monitor; the buffer sizes; the MAC Hyper-V assigned |
| `m9-net-mnf` | the same, with `through monitor page 2 and the event flags (netvsc.mnf=1)` in root's first `servers:` line; netvsc's offer line ends `, monitor trigger <t>` if the host may monitor the channel, and netvsc then signals through the monitor page, else with `SignalEvent` | FreeBSD's monitor-page signalling; with `m9-net`, which of the two the host takes |

Read a failed log from the top, since each server waits for the one
before it; the first of these that is missing says where it stopped:

1. `servers: Hyper-V: ...`. Without it, root's `TEST FAIL: servers: ...`
   names the invocation refused. `servers: no network: no Hypervisor
   capability in slot 12` means the kernel made none: its boot lines
   before root's say why (a privilege missing, or a hypercall page that
   did not enable).
2. `vmbus: version`. `vmbus: the host accepts none of VMBus 4.0, 3.0,
   2.4` or `vmbus: PostMessage of CONNECT: <status>` say what the host
   answered. No `vmbus:` line at all after root's `servers:` lines means
   no SINT 2 interrupt reached `vmbus`, or the host never answered
   CONNECT.
3. `vmbus: offer ...: netvsc` and `vmbus: netvsc channel ... open`.
   `vmbus: no netvsc offer` means the VM has no network adapter;
   `vmbus: netvsc channel <id>: the host refused <step> (status <s>)`
   names the GPADL or the open the host refused.
4. `netvsc: up`. A refused step is a `USER PANIC` line naming it, such as
   `netvsc: the host refused the receive buffer: ...`, after which the
   kernel halts and the script reads on until its timeout. The receive
   buffer's answer is a risk on a real host: `netvsc` checks that each
   section the host lays out lies inside its 1 MiB buffer, and the line
   gives the section's start, end, slot size and count and which of the
   three checks it failed. NVSP 4 or 2 in the up line means the host
   refused 5. In `m9-net-mnf`, nothing after the open line means the host
   did not take the monitor page's signal.
5. `net: gateway 192.168.77.1 is at`, the host's answer to `net`'s ARP
   request, the first frame `netvsc` sends. Missing while the pings and
   datagrams fail too, nothing `netvsc` sent reached the host. The other
   risk is there: from NVSP 5 FreeBSD adds a hash value to every frame it
   sends, which `netvsc` does not. `netvsc: stats:` then tells sent from
   lost: its `frames sent` against its `send completions`, and its
   `ignored messages`, where a send completion with a status other than
   OK is counted.
6. The `l4:` lines: a ping or datagram missing while the gateway's line
   came means frames from the host were lost; `netvsc: stats:` shows
   `packets skipped` and `dropped for no buffer`, and `net: stats:` the
   stack's drops by reason.

## At M10

M10's red-team briefs 4, 5, 8 and 9 put the tests a real CPU must settle
into one artifact, `microl4-vhdx-m10-check`, one VHDX per test, each in a
folder named after it, all on the selftest kernel but
`redteam-sched-release`, which boots the release kernel (the threat model's "Lead
decisions at the start of M10"). These runs are not part of M10's
done-when; what they settle stays open in `STATUS.md` until they are made.
Download the artifact and boot each in turn:

```powershell
gh run download --repo glslang/microL4 --name microl4-vhdx-m10-check --dir m10-check <run-id>

$expect = [ordered]@{
    # Brief 5 (docs/redteam/m10-brief-5.md).
    'redteam-exceptions' = 'boot: entering the root task',
        'redteam: exceptions: 80 probes', 'probe 10 (int1 (ICEBP, F1)): label 3,',
        'probe 18 (non-canonical read): label', 'probe 19 (non-canonical push): label',
        'probe 37 (far return to kernel code 0x08): label',
        'redteam: exceptions: all 80 probes ended in their own fault', 'TEST PASS'
    'redteam-movss' = 'boot: entering the root task', 'redteam: movss: 5 probes',
        'redteam: movss: all 5 probes ended in their own fault', 'TEST PASS'
    'redteam-entry' = 'boot: entering the root task', 'redteam: entry: CPU vendor',
        'redteam: entry: last page: 21 cases, none faulted in ring 0',
        'redteam: entry: int n: every vector 0 to 255', 'redteam: entry: 24 probes',
        'redteam: entry: lar, lsl, verr and verw on 0x0 to 0x4f: 8 visible',
        'redteam: entry: flags: phase 2:', 'redteam: entry: every entry and exit attack held',
        'TEST PASS'
    # Brief 4 (docs/redteam/m10-brief-4.md). redteam-paging-servers starts
    # vmbus, netvsc and net, so the VM's adapter must be on the switch
    # (New-L4Switch.ps1, "At M9"); its image carries the M9 run's net.ip.
    'redteam-tlb' = 'boot: entering the root task',
        'redteam: tlb: after Frame_Unmap, a read', 'redteam: tlb: after PDPT_Unmap, a read',
        'redteam: tlb: after a revoke and reuse of its untyped, a read',
        'redteam: tlb: after Frame_Unmap of a 2 MiB frame, a read',
        'redteam: tlb: after Frame_Remap of a 2 MiB frame to read-only, a write', 'TEST PASS'
    'redteam-paging' = 'boot: entering the root task',
        "redteam: paging: the reused structure's 1024 words are as written",
        'redteam: paging: two VSpaces, one address: each thread sees its own frame',
        'redteam: paging: no translation survived a VSpace switch',
        'redteam: paging: the loaded PML4 deleted under two threads: the kernel survived',
        'TEST PASS'
    'redteam-paging-servers' = 'boot: entering the root task', 'vmbus: netvsc channel',
        'each checked live; every page mapped writable is in one VSpace',
        'redteam: pages: only VSpace', "mapped read-only in root's VSpace: caught",
        'redteam: pages: I2 holds by physical identity', 'TEST PASS'
    # Brief 8 (docs/redteam/m10-brief-8.md).
    'redteam-hyperv' = 'hyperv: Hypervisor capability: yes', 'boot: entering the root task',
        'redteam: hyperv: 30 probes', 'probe 0 (vmcall): label 3, 0x6/',
        'probe 1 (vmmcall): label 3, 0x6/',
        'redteam: hyperv: all 30 probes ended in their own fault',
        'redteam: hyperv: slot 13: the SIM frame at', 'redteam: hyperv: slot 14: the SIEF frame at',
        'redteam: hyperv: the SynIC frames and 4 copies of them refused as IPC buffers',
        'redteam: hyperv: VpIndex', 'redteam: hyperv: SignalEvent on its own connection, restricted:',
        'redteam: hyperv: PostMessage connection 2^24 - 1, type 2^31 - 1, 240 bytes:',
        'redteam: hyperv: the Hypervisor capability only narrows', 'TEST PASS'
    # Brief 9 (docs/redteam/m10-brief-9.md). redteam-sched-release boots
    # the release kernel and prints through uart and console.
    'redteam-sched' = 'boot: entering the root task', 'redteam: sched: MCP ceiling',
        'redteam: sched: shares: two spinners', 'redteam: sched: R6: the yielding thread took',
        'redteam: sched: 2000 Calls of 120 words', 'redteam: sched: deleting a PML4',
        'redteam: sched: every scheduler attack ran to its end', 'TEST PASS'
    'redteam-sched-release' = 'redteam: sched: exit cost',
        'redteam: sched: cancel loops:', 'cancel_all_ipc', 'cancel_all_signals',
        'redteam: sched: no livelock', 'redteam: sched: every cancel-loop attack ran to its end',
        'TEST PASS'
}
$failed = @()
foreach ($test in $expect.Keys) {
    .\Test-L4Vhdx.ps1 -VhdxPath ".\m10-check\$test\disk.vhdx" -TimeoutSeconds 120 `
        -LogPath "m10-$test.log" -Expect (@('cpu: hypervisor Hyper-V') + $expect[$test])
    if ($LASTEXITCODE -ne 0) { $failed += $test }
}
"failed: $failed"
```

Paste the logs, `m10-<test>.log`, into the PR. Every log must reach
`TEST PASS` with no `KERNEL PANIC`, `fatal trap` or `WRONG`; a panic is a
finding, handled then. Besides that, each settles:

| Test | Brief | What to record from the log | What it settles |
| --- | --- | --- | --- |
| `redteam-exceptions` | 5 | probes 37 to 43, 48 to 50 and 52 (the 11 `retfq` and `iretq` probes QEMU 8.2 stops at a SMAP `#PF`, `label 5, 0x0/0x1`): `label 3, 0xd/<selector>`, the CPU's `#GP` on the selector, and probe 53's `iretq` to kernel text a fetch VMFault (`label 5, 0x1/0x15`); probe 10: `label 3, 0x1/0x0`, `int1` as `#DB` (QEMU gives `#UD`, `0x6`); probes 18, 19, 52 and 54 (non-canonical data, stack and RIP): `0xd` or `0xc` where QEMU gives a `#PF`; probe 68 (`#XM`) and 69, 71, 72 (MXCSR reserved bits): `0x13` and `0xd` where QEMU raises nothing | the 11 SMAP probes and `int1` left open by `STATUS.md`; whether a real CPU agrees with every `Expect` that allows two outcomes |
| `redteam-tlb` | 4 | every `after ...: a read (write) of ... faults` line, eleven of them, and the two 2 MiB ones above all | the M5 red team's stale-translation test on a real TLB for the first time: every unmap, remap, delete and revoke flushes before the next user instruction (M10), and `invlpg` of a 2 MiB page's address drops its large-page entry (H5), which no CPU had checked |
| `redteam-paging` | 4 | the four `unmapped, revoked and retyped as frames full of PTEs` (and `PDEs`) fault lines, each `fsr 0x4` or `0x6`, and both `1024 words are as written` lines; the three `two VSpaces, one address` rounds and `no translation survived a VSpace switch`; the rest as on QEMU (`tests/qemu/redteam-paging.scenario`) | that a table's Unmap leaves no paging-structure cache entry behind, so a walk never reads or sets accessed and dirty bits in a table's reused memory (design, "TLB maintenance"); that no user leaf is global (M2, M6), as a CR3 write at the switch drops it; neither can fail under TCG |
| `redteam-paging-servers` | 4 | the mapping count (QEMU: 2496 in 7 VSpaces), `only VSpace <n> maps the framebuffer`, both `caught` lines | I2 with Hyper-V's servers: the SynIC frames in vmbus alone, netvsc's channel and monitor frames in netvsc alone, the frame queues' frame in netvsc and net only, none writable anywhere else |
| `redteam-hyperv` | 8 | probes 0 and 1: `label 3, 0x6/0x0` (`vmcall` and `vmmcall` at CPL 3 raise `#UD`, TLFS); probes 2 to 29: each `label 3, 0xd/0x0` (`rdmsr` and `wrmsr` of the guest OS ID, hypercall, VP index, reference counter and TSC page, TSC frequency, EOI, VP assist, SCONTROL, SIEFP, SIMP, EOM, SINT2 and STIMER0 MSRs fault at CPL 3); the SIM and SIEF frames' addresses, which must equal `boot: SynIC message page at ... (slot 13), event-flag page at ... (slot 14)`; the statuses the hypervisor gave each real hypercall (expected `HV_STATUS_INVALID_CONNECTION_ID (0x12)` on connections `0xfffffe` and `0xffffff`, which no channel uses) | A19 on Hyper-V: no hypercall and no synthetic MSR from ring 3; M18: the real SynIC frames, and copies of them, refused as IPC buffers by `TCB_SetIPCBuffer` and `TCB_Configure` for the first time; A3 on the real capability: no Mint widens, Mutate and Rotate with data refuse it, a restricted capability acts only on its own connection with its own right, and a revoke of a narrowed original reaches every copy; the argument edges (connection `2^24 - 1`, type `2^31 - 1`, 240 bytes, flag `2^16 - 1`) reach the hypervisor as statuses, never a fault, and the first values past them stop in the kernel |
| `redteam-sched` | 9 | every `shares:` line and the `R6:` line (QEMU: the yielder 79% to its peer's 18%, through the tie rule 58% to 0.9%, the peer's longest wait the whole second); the 120-word `Calls` line and the three `deleting a PT/PD/PML4` lines, each with `H's longest gap`; if the PIT never interrupts on Hyper-V (`H's longest gap 0 us` everywhere), the call times stand alone | R6 and T2 on a real 10 ms tick rather than TCG's; the paging deletions' and long IPC's real interrupts-off time (attack 5) |
| `redteam-sched-release` | 9 | the `exit cost` line (the shortest Yield with and without every TCB runnable, which must stay close); `cancel loops: <n> waiters` (all the largest untyped holds, up to 2^17 or 2^18); each `CancelBadgedSends`, `cancel_all_ipc` and `cancel_all_signals` line, the call's time and H's gap; the revoke and reset lines; the `no livelock` line | R2's worst case on real hardware, against the 10 ms slice: whether the cancel loops need the dying-marker loop the design leaves to brief 9; 4 KiB reset chunks' longest stretch on Hyper-V (STATUS.md's question, from H's gap across the 64 MiB reset); that no interrupt rate livelocks a reset or a revoke |
| `redteam-movss` | 5 | the five probe lines; the same as at the M5 check (`docs/redteam/m5-movss-db.md`) | that the M5 fix still holds on the M10 tree |
| `redteam-entry` | 5 | the `CPU vendor` line (AMD's `sysretq` keeps SS's hidden attributes; a 64-bit thread does not notice); `cpu: meltdown:` (R1); the last page's `mov ss; syscall` and `mov ss; int3` lines (`0x1` at `0x7fffffffeffe` on QEMU; on a CPU `0x1` at `0x7ffffffff000` or a VMFault there for the first, `0x3` at `0x7ffffffff000` for the second, after the ring-0 `#DB` the kernel returns from); probes 0 to 3 and 23 (`pop ss`, and `mov ss` with TF before a `#PF`, `int 0x30`, an `iretq` into `syscall` with RSP 2^47, and `sysenter`): any vector, but a `fatal trap` at a stub other than `trap_vector_03` means the CPU delivered the deferred `#DB` there; probe 3 gets past its `iretq` only on a CPU, and must end `0x1` or `0x3` with `rsp 0x0`; the `XCR0 reads` line and probes 11, 12 and 14 (AVX, `vzeroupper`, `xgetbv 1`); `flags: phase 2`'s single steps, each a ring-3 `#DB` on IST4 and every 128th a stepped `syscall` whose `#DB` the kernel takes and returns from at `syscall_entry` | the deferred single steps of brief 5 attack 3 before a fault, a device vector's `#GP` and `sysenter`, which QEMU never defers; K2 at the last page on a CPU; K5's ring-0 `#DB` at `syscall_entry` thousands of times; the CPU vendor for R8 |

## At the M11 check

M11's done-when ends with the VHDX starting every virtual processor of a
four-processor VM. CI builds `microl4-vhdx-m11-check`: one VHDX per test
on the selftest kernel, each in a folder named after it, beside
`m11-smp.scenario` and the root-task tests' scenarios from `tests/qemu/`.
Each scenario says `smp: 4`, so `Test-L4Vhdx.ps1` gives the VM four
virtual processors, with it off, before the boot; the VM keeps them
afterwards (`-ProcessorCount 1` sets it back for a later check).

```powershell
gh run download --repo glslang/microL4 --name microl4-vhdx-m11-check --dir m11-check <run-id>

.\Test-L4Vhdx.ps1 -VhdxPath .\m11-check\smp\disk.vhdx -Scenario .\m11-check\m11-smp.scenario `
    -LogPath m11-smp.log
$failed = @()
foreach ($test in 'smp-parallel', 'smp-ipc', 'smp-shootdown', 'smp-stall', 'smp-fpu') {
    .\Test-L4Vhdx.ps1 -VhdxPath ".\m11-check\$test\disk.vhdx" -Scenario ".\m11-check\$test.scenario" `
        -TimeoutSeconds 120 -LogPath "m11-$test.log"
    if ($LASTEXITCODE -ne 0) { $failed += $test }
}
"failed: $failed"
```

Paste the logs, `m11-smp.log` and `m11-<test>.log`, into the PR. Every
log must reach `TEST PASS` with no `KERNEL PANIC`; a panic is a finding,
handled then.

| Log | What to record | What it settles |
| --- | --- | --- |
| `m11-smp` | `smp: trampoline at ...` (the low pages Hyper-V's memory map left, and the start-up vector); the three `smp: core <n>: APIC ID <id> ready` lines and their IDs; `smp: 4 cores running; the MADT lists <n> enabled processors`, and any `did not start` or `lacks` line; each `served 3000 of them: 1500 in the lock's spin loop, 1500 in the 0xF0 entry` line; the three `smp: core <n>, APIC ID <id>:` tick lines | M11's done-when on Hyper-V: INIT-SIPI-SIPI through the trampoline starts every virtual processor, each runs the kernel's per-core set-up (its own GDT, TSS, MSRs, XSAVE, PAT, CR4 and local APIC) and takes its own timer's ticks, and remote calls reach every core, served while it idles and while it waits for the lock; whether Hyper-V's MADT lists more processors than it starts |
| `m11-smp-parallel` | `40000 of 40000 steps in <t>` and the four processors' IDs | threads on four virtual processors run at once, on real cores |
| `m11-smp-ipc` | the four round-trip lines | IPC between cores, each reply checked, under real concurrency |
| `m11-smp-shootdown` | the four `ok` lines | the translation shootdown on a real TLB: no core reads a page after its unmap returns |
| `m11-smp-stall` | the `ok` lines | `Stall` against a thread running on another virtual processor |
| `m11-smp-fpu` | the two `ok` lines | each thread's x87, SSE and FS/GS state follows it between virtual processors |

## At the M12 check

CI builds `microl4-vhdx-m12-check`, three VHDXs on the selftest kernel,
each in a folder named after it: `tui\disk.vhdx` boots `test=tui` at the
GOP's mode, `tui-1280\disk.vhdx` boots `test=tui video=1280x800`, which
root asks synthvid to set, and `keys\disk.vhdx` boots `test=keys`. Beside
them are the three scenarios the script follows (copies of this folder's
`m12-*.scenario`), `L4Keys.psd1`, the key table their `keys:` lines type
from, `golden\tui-*.png`, the 1024x768 screens (this folder's, as at the
M8 check), and `golden-1280\tui-*.png`, the 1280x800 ones
(`tests/qemu/golden/`'s), both drawn on the host by xtask from the same
bytes `tui` sends.

```powershell
gh run download --repo glslang/microL4 --name microl4-vhdx-m12-check --dir m12-check <run-id>

.\Test-L4Vhdx.ps1 -VhdxPath .\m12-check\tui\disk.vhdx -Scenario .\m12-check\m12-tui.scenario `
    -KeyTable .\m12-check\L4Keys.psd1 -TimeoutSeconds 120 -LogPath m12-tui.log
.\Test-L4Vhdx.ps1 -VhdxPath .\m12-check\tui-1280\disk.vhdx -Scenario .\m12-check\m12-tui-1280.scenario `
    -KeyTable .\m12-check\L4Keys.psd1 -TimeoutSeconds 120 -LogPath m12-tui-1280.log
.\Test-L4Vhdx.ps1 -VhdxPath .\m12-check\keys\disk.vhdx -Scenario .\m12-check\m12-keys.scenario `
    -KeyTable .\m12-check\L4Keys.psd1 -TimeoutSeconds 120 -LogPath m12-keys.log
```

The M12 scenarios have no `send:`: nothing is typed into COM1's pipe.
Instead, at a `keys:`, once every `expect:` above it has matched, the
script types on the VM's synthetic keyboard, the `Msvm_Keyboard` of its
`Msvm_ComputerSystem`. Each word of a `keys:` is a key, its names joined
by `-` (`ctrl-t`, `shift_r-q`, `ret`), as `L4Keys.psd1` lists them: one
`TypeScancodes` call a key, with its names' make scancodes in order, then
their break scancodes in reverse, prefixes included. A `type: <text>`, a
step only Hyper-V has, types printable ASCII through `TypeText`. Both act
as a `send:` does: the `expect:` lines after them match from the next
line. Before the first, the script logs
`l4: Msvm_Keyboard.UnicodeSupported = <True or False>`, and after each a
`l4: keys <keys>` or `l4: typed <text>` line; a call that fails fails the
run, which goes on to the end. `L4Keys.psd1` is generated from xtask's
table, which QEMU's `keys:` types too (`xtask/src/keys.rs`); do not edit
it. Each `screendump:` takes the thumbnail at the size of the last
`fb: <w>x<h>` line COM1 has shown (1024x768 before one): `m12-tui`'s at
1024x768, `m12-tui-1280`'s at 1280x800, saved as `l4-tui-1280-<moment>.png`
so both runs' screens can share a folder.

Paste the three logs into the PR and attach the six screens. `m12-tui`'s
`l4-tui-*.png` must match `m12-check\golden\tui-*.png`, and
`m12-tui-1280`'s `l4-tui-1280-*.png` must match
`m12-check\golden-1280\tui-*.png`, each reduced to RGB 565, as at the M8
check. 1280x800 needs a GOP framebuffer of at least 4000 KiB (1280 × 800
× 4 bytes; root's `fb:` line gives its size). If 1280x800 is not among
the host's modes, `m12-tui-1280` stops at synthvid's line, which names
the modes the host lists: say so in the PR; picking another mode, with
goldens the host render draws at that size, is a change in this repo.

| Run | The log must show | It settles |
| --- | --- | --- |
| `m12-tui` | `vmbus: keyboard channel <id> open` and `video channel <id> open`; `hvkbd: protocol 1.0 accepted`; `synthvid: version 3.5, <n> modes, the host's default <w>x<h>`; `synthvid: mode 1024x768, pitch 4096, VRAM at 0xf8000000`; `fb: 1024x768 BGR, stride 1024,`; tui's frames after the keys; `tui: read 8 bytes: \e[B\e[B\rq`; uart's `0 bytes received`; `hvkbd: stats:` and `synthvid: stats:`; `TEST PASS`. The three thumbnails must match `golden\tui-*.png` at RGB 565 | the synthetic keyboard end to end; synthvid's handshake; the VRAM at the GOP framebuffer, and the host showing it through synthvid at the firmware's mode; whether dirt was asked for (synthvid's `Stats`) |
| `m12-tui-1280` | `synthvid: mode 1280x800, pitch 5120,`; `fb: 1280x800 BGR, stride 1280,`; `tui: 160x50 terminal`; as above. The thumbnails, taken at 1280x800, must match `golden-1280\tui-*.png`, the host render at 1280x800 | a mode set through synthvid, and the screen redrawn at it |
| `m12-keys` | `l4: Msvm_Keyboard.UnicodeSupported = ...`; the same `keys: read` transcript as QEMU's `keys` scenario, typed through `TypeScancodes`, with `Hi!` from the `type:` step's `TypeText` before the Ctrl-D; `hvkbd: stats:` with `188 bytes typed` and its keystroke and unicode-unit counts; `TEST PASS` | the scancode path and the keymap on the real keyboard; whether `TypeText` arrives as scancodes or as unicode keystrokes (`hvkbd`'s `Stats`) |

The `keys:` and `type:` code was written without a Windows host to run
it. If the script itself fails, paste its error into the PR with the
log, which is written all the same.

## Optional: the M4 check

The M4 self-test still runs on Hyper-V, though CI no longer uploads its
image: build it with `cargo xtask image --cmdline "test=retype"` and boot it
as below. It boots `test=retype`, M4's done-when self-test: the kernel prints its boot summary
with the BootInfo lines, then retypes the largest RAM untyped into every
object type, works the CNode operations on the results, revokes it, does
it all again, and checks that both runs give the same result. M4 does not
need this check, but its numbers are the first from real hardware:

```powershell
.\Test-L4Vhdx.ps1 -VhdxPath .\disk.vhdx -TimeoutSeconds 120 `
    -LogPath m4-check.log -Expect 'cpu: hypervisor Hyper-V', `
    'cpu: physical address width', 'bootinfo: boot region', 'bootinfo: slots', `
    'retype: U is root slot', 'retype: an interrupt is pending', `
    'retype: run 1 done:', 'retype: revoke 1 done:', 'retype: run 2 done: the same', `
    'retype: revoke 2 done:', 'restarts from the idle path after', `
    'retype: the longest stretch between two polls:'
```

If you run it, paste `m4-check.log` into the PR. These lines are what the
check is for:

| Line | What it shows |
| --- | --- |
| `cpu: physical address width ...` | the width BootInfo reports; no untyped reaches `2^width` |
| `bootinfo: boot region ...` | where the root CNode, the IPC buffer and BootInfo went: the top of the highest usable range |
| `bootinfo: N untyped: ...` | the untyped count, under BootInfo's 448, and the RAM and device bytes |
| `bootinfo: framebuffer ...` | the GOP framebuffer's device untyped, or the warning and its reason when it gets none |
| `bootinfo: slots ...` | each slot region of the root CNode |
| `retype: U is root slot ...` | the untyped the test retypes, and its size |
| `retype: run 1 done: N slots recorded ...`, `run 2 done: the same N slots ...` | the record of every slot after each run; N moves with the untyped count |
| `retype: revoke 1 done: ...`, `revoke 2 done: ...` | the revoke emptied every slot the test filled |
| `retype: run 1: preempted ...` and the other phases' lines | each phase's preemptions by the timer and by injection, and the stretches between its preemption points: the longest and the mean |
| `retype: N restarts from the idle path ...` | every preempted call restarted from the idle path |
| `retype: the longest stretch between two polls: ...` | the longest time the kernel ran between two preemption points in each phase, which answers whether clearing 4 KiB between them is right |

The M3 check passed on 2026-10-30; its results are in `STATUS.md`. To run
it again, build its image with `cargo xtask image --cmdline "acpidump
test=ticks"`; `cargo xtask acpidump --from-log <log> --out
core/tests/acpi/hyperv-gen2.dump` turns its log into the Hyper-V test
tables.

## The pieces

| Script | Does |
| --- | --- |
| `New-L4Vm.ps1` | creates the VM, once |
| `Set-L4Vhdx.ps1` | turns the VM off and swaps in a new VHDX |
| `Read-L4Com1.ps1` | reads COM1 from the named pipe until a marker line; with `-Raw <file>` (M9), copies the pipe's bytes into the file as they come, off the script's thread, and reads the lines from it |
| `Test-L4Vhdx.ps1` | all of the above, plus the pass or fail verdict; with `-Scenario`, follows a scenario file, typing into COM1 and saving the screen (M8), and at a `udp_echo:` running `Send-L4Udp.ps1` (M9); `-Raw` as `Read-L4Com1.ps1`'s; a scenario's `smp:`, or `-ProcessorCount`, sets the VM's virtual processors before the boot (M11); a `keys:` types keys on the VM's keyboard through `Msvm_Keyboard.TypeScancodes`, from `-KeyTable`, a `type:` text through `TypeText`, and each `screendump:` is taken at the last `fb:` line's size (M12) |
| `New-L4Switch.ps1` | (M9) once: the internal switch `l4-net` with the host at `192.168.77.1/24`, or `-Subnet`'s first address, and the VM's adapter on it |
| `Send-L4Udp.ps1` | (M9) pings the guest and has it echo UDP datagrams, as xtask's `udp_echo:` does |
| `Set-L4Cmdline.ps1` | (M9) writes another kernel command line into a VHDX, for a host whose network overlaps `192.168.77.0/24` |
| `m8-tui.scenario`, `m8-release.scenario` | the M8 check's scenarios; `golden/` holds the screens `m8-tui` must show |
| `m9-release-burst1.scenario`, `m9-release-burst15.scenario` | the M9 check's COM1 runs, with `uart`'s burst capped at 1 and at 15 and root's flood |
| `m9-net.scenario`, `m9-net-mnf.scenario` | the M9 check's network runs, M9's done-when on Hyper-V, with `netvsc` signalling the host by `SignalEvent` and through the monitor page |
| `m11-smp.scenario` | (M11) the four-processor check: `test=smp` starts every virtual processor; its `smp: 4` sets the VM's processors before the boot |
| `m12-tui.scenario`, `m12-tui-1280.scenario`, `m12-keys.scenario` | (M12) the M12 check's runs: `tui` on the synthetic keyboard and synthvid, at the GOP's mode and at 1280x800, and the keymap's transcript, with a `type:` |
| `L4Keys.psd1` | (M12) the key names a `keys:` may use, each with its set-1 make and break scancodes; generated by xtask's `the_hyperv_key_table_is_xtasks` from `xtask/src/keys.rs`, the table QEMU's `keys:` types from, so do not edit it |

To watch COM1 by hand instead, start the VM and run `.\Read-L4Com1.ps1`, or
connect PuTTY to the serial line `\\.\pipe\l4-com1`.
