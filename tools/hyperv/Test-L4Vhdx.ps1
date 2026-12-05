<#
.SYNOPSIS
Boots a microL4 VHDX on Hyper-V and checks its COM1 output, like a QEMU
scenario.

.DESCRIPTION
Swaps the VHDX into the VM, starts it, reads COM1 until a marker line or the
timeout, then turns the VM off. It passes when the output contains every
-Expect string in order and ends with -Marker. The default expectations are
the boot summary's lines that every test image prints, whatever its command
line, so they suit both CI images; pass -Expect for a test's own lines. The
log is written to -LogPath for pasting into the PR.

With -Scenario, a scenario file in the QEMU harness's format (from M8,
tools/hyperv/m8-*.scenario) replaces -Expect: its expect:, next:, send:,
forbid:, screendump:, udp_echo:, keys: and type: lines are followed as
`cargo xtask test` follows them, over the named pipe. An expect: must appear after the
one before it, on a later line or further along the same one; a next: must
start the line right after its step's; a send: is typed into COM1 once
every expect: above it has matched, and the expects after it match from
the next line on; no line may contain a forbid: text. At a screendump:,
once the line above it has matched and before any later send:, the VM's
screen is saved through Hyper-V's thumbnail API as l4-<name>.png beside
the log, with the API's raw RGB 565 bytes as l4-<name>.rgb565, at the
size of the last 'fb: <w>x<h>' line COM1 has shown, or 1024x768 before
one (M12). At a keys: (M12), once every expect: above it has matched,
each word is a key, names joined by '-' as -KeyTable lists them, and is
typed through the VM's Msvm_Keyboard.TypeScancodes: its names' make
scancodes in order, then their break scancodes in reverse; a type: <text>
(M12, Hyper-V's alone) types printable ASCII through
Msvm_Keyboard.TypeText. Both act as a send: does, and before the first
the script logs the keyboard's UnicodeSupported; a call that fails fails
the run, which goes on to the end. Nothing reads the pipe while the keys
go: what the guest prints meanwhile waits in the pipe, and the M12
scenarios' guests print little until a keys: line's keys are all typed. At a
udp_echo: <n> (M9), once the line above it has
matched and before any later step, Send-L4Udp.ps1 pings the guest and
sends it n datagrams to echo, at the address of the net.ip= word in the
scenario's cmdline:; its lines are logged as l4: lines, and a datagram
missing or a bad echo fails the run. Nothing reads the pipe while the
datagrams go, and net may print its gateway line meanwhile, so run a
udp_echo: scenario with -Raw, which copies COM1's bytes off the pipe as
they come. The scenario's
kernel:, exit:, timeout:, qemu_args: and nic: are QEMU's and are
ignored, and so is cmdline: but for net.ip=: the VHDX carries its own
command line. Its smp: (M11) sets the VM's virtual processors before the
boot, as -ProcessorCount does, which wins over it; with neither, the VM
keeps the count it has.

Unlike `cargo xtask test`, which ends the boot at a next: that fails, the
script records the failure and goes on from the next step that is not a
next:, on the same line, so the run, though failed, reaches the steps
after it and the log is whole: a flood line cut at the M9 check still
leaves uart's line and TEST PASS in the log.

-ConnectAfterSeconds starts the VM and opens the pipe only after that many
seconds, to see whether what uart wrote while no client was on the pipe
arrives once one connects. With -Scenario, the script then follows the
steps from the expect: right above the first send:, whose line may have
been printed with no client on the pipe: it types that send: when its own
expect: line arrives or, if it never does, once no line at all has come
for 10 seconds, and requires the steps after it. It reports how many of
the expect: lines above that send:, from the first that starts
'root: cmdline', arrived, each counted wherever it comes: those are uart's,
while the loader's polled writes give up on a transmitter that does not
drain, so its lines say nothing.

-Raw <file> has Read-L4Com1.ps1 copy COM1's bytes into that file as they
come, off the script's thread, and read the lines back from it, so COM1
never waits on the script's work per line (M9).

Exit status 0 means pass, 1 means fail.

.EXAMPLE
.\Test-L4Vhdx.ps1 -VhdxPath $HOME\Downloads\microl4-vhdx\disk.vhdx

.EXAMPLE
.\Test-L4Vhdx.ps1 -VhdxPath .\m8-check\tui\disk.vhdx -Scenario .\m8-check\m8-tui.scenario -LogPath m8-tui.log

.EXAMPLE
.\Test-L4Vhdx.ps1 -VhdxPath .\m9-com1\release-burst15\disk.vhdx -Scenario .\m9-com1\m9-release-burst15.scenario -LogPath m9-burst15-raw.log -Raw m9-burst15-raw.com1

.EXAMPLE
.\Test-L4Vhdx.ps1 -VhdxPath .\m12-check\keys\disk.vhdx -Scenario .\m12-check\m12-keys.scenario -KeyTable .\m12-check\L4Keys.psd1 -TimeoutSeconds 120 -LogPath m12-keys.log
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $VhdxPath,
    [string] $VMName = 'l4',
    [string] $PipeName = 'l4-com1',
    [int] $TimeoutSeconds = 60,
    [string] $LogPath = ("l4-com1-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date)),
    [string] $Marker = 'TEST PASS',
    [string[]] $Expect = @(
        'loader: microL4 loader',
        'entering kernel',
        'microL4 kernel',
        'cpu: features NX PGE PAT SMEP SMAP XSAVE',
        'memory:',
        'cpu: hypervisor Hyper-V',
        'hyperv: ',
        'apic: IA32_APIC_BASE',
        'timer: periodic at 100 Hz',
        'cpu: CR0',
        'cpu: meltdown:'
    ),
    # A scenario file, followed in place of -Expect.
    [string] $Scenario,
    # Start the VM, then open COM1's pipe only after this many seconds.
    [int] $ConnectAfterSeconds = 0,
    # A file COM1's bytes are copied to as they come (Read-L4Com1.ps1 -Raw).
    [string] $Raw,
    # The VM's virtual processors for this boot (M11), set while it is off;
    # 0 takes the scenario's smp:, or with none leaves the VM as it is.
    [ValidateRange(0, 8)] [int] $ProcessorCount = 0,
    # The key names a keys: may use and their scancodes (M12), generated
    # from xtask's table (xtask/src/keys.rs).
    [string] $KeyTable = (Join-Path $PSScriptRoot 'L4Keys.psd1')
)
$ErrorActionPreference = 'Stop'

# A scenario value's escapes, as the QEMU harness's send: takes them: \r,
# \n, \t, \e (ESC), \\ and \xHH; any other character is its UTF-8 bytes.
function ConvertFrom-L4Escape([string] $Text) {
    $out = [System.Collections.Generic.List[byte]]::new()
    for ($i = 0; $i -lt $Text.Length; $i++) {
        $c = $Text[$i]
        if ($c -ne [char]'\') {
            $out.AddRange([System.Text.Encoding]::UTF8.GetBytes([string] $c))
            continue
        }
        $i++
        if ($i -ge $Text.Length) { throw "a '\' ends the text" }
        switch -CaseSensitive ([string] $Text[$i]) {
            'r' { $out.Add(13) }
            'n' { $out.Add(10) }
            't' { $out.Add(9) }
            'e' { $out.Add(27) }
            '\' { $out.Add(92) }
            'x' {
                if ($i + 2 -ge $Text.Length -or $Text.Substring($i + 1, 2) -notmatch '^[0-9A-Fa-f]{2}$') {
                    throw "'\x' needs two hex digits"
                }
                $out.Add([Convert]::ToByte($Text.Substring($i + 1, 2), 16))
                $i += 2
            }
            default { throw "unknown escape '\$_'" }
        }
    }
    return , $out.ToArray()
}

# The steps of a scenario file: expect, next, send (with its bytes),
# screendump, udp_echo (with its count), keys (with each key's scancodes,
# from $KeyTable) and type, in order, the forbid texts and the cmdline,
# checked as the QEMU harness checks them.
function Read-L4Scenario([string] $Path, [string] $KeyTable) {
    $steps = [System.Collections.Generic.List[object]]::new()
    $forbid = [System.Collections.Generic.List[string]]::new()
    $smp = 0
    $cmdline = ''
    $table = $null
    $n = 0
    foreach ($raw in Get-Content -LiteralPath $Path) {
        $n++
        $line = $raw.Trim()
        if ($line -eq '' -or $line.StartsWith('#')) { continue }
        $colon = $line.IndexOf(':')
        if ($colon -lt 0) { throw "${Path}:${n}: expected 'key: value'" }
        $key = $line.Substring(0, $colon).Trim()
        $value = $line.Substring($colon + 1)
        $comment = $value.IndexOf(' #')
        if ($comment -ge 0) {
            # As xtask's parser: ' #' right before text is what the guest
            # prints (#GP), which the cut would drop; a comment is ' # '.
            if ($comment + 2 -lt $value.Length -and -not [char]::IsWhiteSpace($value[$comment + 2])) {
                throw "${Path}:${n}: ' #' right before text would start a comment: write the text without its '#', or ' # ' for a comment"
            }
            $value = $value.Substring(0, $comment)
        }
        $value = $value.Trim()
        $last = if ($steps.Count -gt 0) { $steps[$steps.Count - 1].Kind } else { '' }
        if ($key -eq 'cmdline') {
            # The VHDX has its own; a udp_echo: takes its net.ip= from this.
            $cmdline = $value
        } elseif ($key -eq 'smp') {
            # The VM's virtual processors, as QEMU's -smp (M11).
            if ($value -notmatch '^[1-8]$') { throw "${Path}:${n}: smp must be a number of processors from 1 to 8" }
            if ($smp -ne 0) { throw "${Path}:${n}: a second smp:" }
            $smp = [int] $value
        } elseif ($key -in 'kernel', 'exit', 'timeout', 'qemu_args', 'nic') {
            # QEMU's: the VHDX has its own kernel, and the VM its adapter.
        } elseif ($value -eq '' -and $key -in 'expect', 'next', 'send', 'forbid', 'screendump', 'keys', 'type') {
            throw "${Path}:${n}: empty $key line"
        } elseif ($key -eq 'expect') {
            $steps.Add([pscustomobject]@{ Kind = 'expect'; Text = $value })
        } elseif ($key -eq 'next') {
            if ($last -notin 'expect', 'next') { throw "${Path}:${n}: a next: needs an expect: or next: right above it" }
            $steps.Add([pscustomobject]@{ Kind = 'next'; Text = $value })
        } elseif ($key -eq 'send') {
            if (-not ($steps | Where-Object Kind -eq 'expect')) { throw "${Path}:${n}: a send: needs an expect: above it" }
            try { $bytes = ConvertFrom-L4Escape $value } catch { throw "${Path}:${n}: $_" }
            $steps.Add([pscustomobject]@{ Kind = 'send'; Text = $value; Bytes = $bytes })
        } elseif ($key -eq 'forbid') {
            $forbid.Add($value)
        } elseif ($key -eq 'screendump') {
            if ($last -notin 'expect', 'next') { throw "${Path}:${n}: a screendump: needs an expect: or next: right above it" }
            if ($value -cnotmatch '^[a-z0-9_-]+$') { throw "${Path}:${n}: a screendump's name is lowercase letters, digits, '-' and '_'" }
            $steps.Add([pscustomobject]@{ Kind = 'screendump'; Text = $value })
        } elseif ($key -eq 'udp_echo') {
            if ($last -notin 'expect', 'next') { throw "${Path}:${n}: a udp_echo: needs an expect: or next: right above it" }
            if ($value -notmatch '^[0-9]{1,4}$' -or [int] $value -lt 1 -or [int] $value -gt 1000) {
                throw "${Path}:${n}: udp_echo's count must be a number from 1 to 1000"
            }
            $steps.Add([pscustomobject]@{ Kind = 'udp_echo'; Text = $value; Count = [int] $value })
        } elseif ($key -eq 'keys') {
            # M12: each word a key, its names joined by '-', pressed in
            # order and released in reverse, as xtask's keys: (Chord).
            if (-not ($steps | Where-Object Kind -eq 'expect')) { throw "${Path}:${n}: a keys: needs an expect: above it" }
            if ($null -eq $table) {
                try { $table = Import-PowerShellDataFile -LiteralPath $KeyTable } catch { throw "${Path}:${n}: a keys: needs the key table ${KeyTable}: $_" }
            }
            $chords = @(foreach ($spec in $value -split '\s+') {
                    $names = @($spec -split '-')
                    $seen = @{}
                    $bytes = [System.Collections.Generic.List[byte]]::new()
                    foreach ($name in $names) {
                        if ($name -eq '') { throw "${Path}:${n}: '$spec': a key is names joined by '-', none of them empty" }
                        # The table's keys are lowercase; a hashtable's
                        # lookup ignores case, xtask's does not.
                        if ($name -cnotmatch '^[a-z0-9_]+$' -or -not $table.ContainsKey($name)) {
                            throw "${Path}:${n}: unknown key name '$name' in '$spec'; $KeyTable lists the names"
                        }
                        if ($seen.ContainsKey($name)) { throw "${Path}:${n}: '$spec' presses '$name' twice" }
                        $seen[$name] = $true
                        foreach ($b in $table[$name].Make) { $bytes.Add([byte] $b) }
                    }
                    for ($i = $names.Count - 1; $i -ge 0; $i--) {
                        foreach ($b in $table[$names[$i]].Break) { $bytes.Add([byte] $b) }
                    }
                    [pscustomobject]@{ Spec = $spec; Bytes = $bytes.ToArray() }
                })
            $steps.Add([pscustomobject]@{ Kind = 'keys'; Text = $value; Keys = $chords })
        } elseif ($key -eq 'type') {
            # M12, Hyper-V's alone: Msvm_Keyboard.TypeText types the text.
            if (-not ($steps | Where-Object Kind -eq 'expect')) { throw "${Path}:${n}: a type: needs an expect: above it" }
            if ($value -cnotmatch '^[\x20-\x7E]+$') { throw "${Path}:${n}: a type: text is printable ASCII" }
            $steps.Add([pscustomobject]@{ Kind = 'type'; Text = $value })
        } else {
            throw "${Path}:${n}: unknown key '$key'"
        }
    }
    if (-not ($steps | Where-Object Kind -eq 'expect')) { throw "${Path}: needs at least one expect:" }
    # A udp_echo: goes to the guest's address, the first net.ip= word's.
    $guest = $null
    if ($steps | Where-Object Kind -eq 'udp_echo') {
        $word = @($cmdline -split '\s+' | Where-Object { $_.StartsWith('net.ip=', [System.StringComparison]::Ordinal) })
        if ($word.Count -eq 0 -or $word[0] -notmatch '^net\.ip=(\d{1,3}(\.\d{1,3}){3})/\d{1,2}$') {
            throw "${Path}: a udp_echo: needs net.ip=<a.b.c.d>/<n> in the cmdline:, the guest's address"
        }
        $guest = $Matches[1]
    }
    [pscustomobject]@{ Steps = $steps; Forbid = $forbid; Guest = $guest; Smp = $smp }
}

# Saves the VM's screen through Msvm_VirtualSystemManagementService's
# GetVirtualSystemThumbnailImage, which returns the image as raw RGB 565:
# 2 bytes a pixel. The byte and row order are not documented; this takes
# them as Windows' Format16bppRgb565 does (little-endian words, red in the
# top 5 bits, rows from the top), and keeps the raw bytes beside the PNG
# in case that is wrong.
function Save-L4Screen([string] $VMName, [string] $Path, [int] $Width = 1024, [int] $Height = 768) {
    $ns = 'root\virtualization\v2'
    $id = (Get-VM -Name $VMName).Id.ToString()
    $vm = Get-CimInstance -Namespace $ns -ClassName Msvm_ComputerSystem -Filter "Name='$id'"
    $settings = Get-CimAssociatedInstance -InputObject $vm -Association Msvm_SettingsDefineState `
        -ResultClassName Msvm_VirtualSystemSettingData
    $service = Get-CimInstance -Namespace $ns -ClassName Msvm_VirtualSystemManagementService
    $out = Invoke-CimMethod -InputObject $service -MethodName GetVirtualSystemThumbnailImage -Arguments @{
        TargetSystem = $settings; WidthPixels = [uint16] $Width; HeightPixels = [uint16] $Height
    }
    if ($out.ReturnValue -eq 4096) {
        # A job: wait for it to end.
        $job = $out.Job
        do {
            Start-Sleep -Milliseconds 200
            $job = Get-CimInstance -InputObject $job
        } while ($job.JobState -in 3, 4) # starting, running
        if ($job.JobState -ne 7) { throw "GetVirtualSystemThumbnailImage: job state $($job.JobState): $($job.ErrorDescription)" }
    } elseif ($out.ReturnValue -ne 0) {
        throw "GetVirtualSystemThumbnailImage returned $($out.ReturnValue)"
    }
    # Every byte the API returned is kept, before any check. The pixels are
    # its last 2 x width x height bytes: on the owner's host the buffer
    # starts with a 4-byte header (1,572,868 bytes for 1024x768), and with
    # it skipped the three M8 screens equal the goldens reduced to RGB 565
    # pixel for pixel. Microsoft's samples, which copy from the start, are
    # 2 pixels off.
    $data = [byte[]] $out.ImageData
    [System.IO.File]::WriteAllBytes([System.IO.Path]::ChangeExtension($Path, '.rgb565'), $data)
    $skip = $data.Length - 2 * $Width * $Height
    if ($skip -lt 0) {
        throw "GetVirtualSystemThumbnailImage gave $($data.Length) bytes, fewer than $(2 * $Width * $Height) for ${Width}x${Height} at 2 bytes a pixel"
    }

    Add-Type -AssemblyName System.Drawing
    $rect = [System.Drawing.Rectangle]::new(0, 0, $Width, $Height)
    $bmp = [System.Drawing.Bitmap]::new($Width, $Height, [System.Drawing.Imaging.PixelFormat]::Format16bppRgb565)
    try {
        $bits = $bmp.LockBits($rect, [System.Drawing.Imaging.ImageLockMode]::WriteOnly, $bmp.PixelFormat)
        try {
            for ($y = 0; $y -lt $Height; $y++) {
                [System.Runtime.InteropServices.Marshal]::Copy(
                    [byte[]] $data, [int] ($skip + 2 * $Width * $y), [IntPtr]::Add($bits.Scan0, $bits.Stride * $y), [int] (2 * $Width))
            }
        } finally {
            $bmp.UnlockBits($bits)
        }
        # GDI+ saves a 16-bit bitmap as PNG unreliably; 24-bit is safe.
        $rgb = $bmp.Clone($rect, [System.Drawing.Imaging.PixelFormat]::Format24bppRgb)
        try {
            $rgb.Save($Path, [System.Drawing.Imaging.ImageFormat]::Png)
        } finally {
            $rgb.Dispose()
        }
    } finally {
        $bmp.Dispose()
    }
}

# The VM's synthetic keyboard (M12): the Msvm_Keyboard associated with its
# Msvm_ComputerSystem.
function Get-L4Keyboard([string] $VMName) {
    $ns = 'root\virtualization\v2'
    $id = (Get-VM -Name $VMName).Id.ToString()
    $vm = Get-CimInstance -Namespace $ns -ClassName Msvm_ComputerSystem -Filter "Name='$id'"
    $keyboard = @(Get-CimAssociatedInstance -InputObject $vm -ResultClassName Msvm_Keyboard)
    if ($keyboard.Count -ne 1) { throw "VM '$VMName' has $($keyboard.Count) Msvm_Keyboard instances, not 1" }
    $keyboard[0]
}

# Whether an Msvm_Keyboard method failed: its documentation gives a
# uint32, 0 on success. A boolean, should a host return one, is taken as
# the verdict itself.
function Test-L4Failed($ReturnValue) {
    if ($ReturnValue -is [bool]) { return -not $ReturnValue }
    return $ReturnValue -ne 0
}

$logDir = Split-Path -Parent $LogPath
if (-not $logDir) { $logDir = '.' }
# Absolute, since .NET (WriteAllBytes, Bitmap.Save) resolves a relative
# path against the process's starting directory, not the current location.
$logDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($logDir)

# The scenario's state, which the reader's callbacks below advance.
$scn = $null
$onConnect = $null
$onLine = $null
$onIdle = $null
if ($Scenario) {
    $parsed = Read-L4Scenario $Scenario $KeyTable
    $scn = @{
        Steps = $parsed.Steps; Forbid = $parsed.Forbid; Next = 0
        Broken = $null; Forbidden = $null
        # The first screendump that could not be saved: the run goes on, so
        # the rest of the log is kept, but it fails.
        Unsaved = $null
        # The guest's address for a udp_echo:, and the first exchange that
        # failed, which fails the run the same way.
        Guest = $parsed.Guest; Udp = $null
        # M12: the VM's keyboard, found at the first keys: or type:, and
        # the first of them that failed, which fails the run the same way;
        # the screen's size for a screendump, from the last fb: line.
        Keyboard = $null; Typed = $null; Width = 1024; Height = 768
        # With -ConnectAfterSeconds: the texts of uart's expects above the
        # first send, whether each arrived, the first send's step, when the
        # last line came (or the pipe connected), the seconds with no line
        # after which the first send is typed anyway, and whether it was.
        Early = @(); Seen = @(); FirstSend = -1; Quiet = $null; LateWait = 10; Late = $false
    }

    # Types a send's bytes into COM1.
    $send = {
        param($pipe, $step)
        $pipe.Write($step.Bytes, 0, $step.Bytes.Length)
        $pipe.Flush()
        "l4: sent $($step.Text)"
    }
    # Takes the screen for a screendump step, at the last fb: line's size.
    $dump = {
        param($step)
        $png = Join-Path $logDir "l4-$($step.Text).png"
        $w = $scn.Width
        $h = $scn.Height
        try {
            Save-L4Screen -VMName $VMName -Path $png -Width $w -Height $h
            $raw = [System.IO.Path]::ChangeExtension($png, '.rgb565')
            $extra = (Get-Item -LiteralPath $raw).Length - 2 * $w * $h
            "l4: screendump $($step.Text) saved at ${w}x${h} as $png ($extra header bytes before the pixels, kept in $raw)"
        } catch {
            if ($null -eq $scn.Unsaved) { $scn.Unsaved = "could not save screendump $($step.Text): $_" }
            "l4: screendump $($step.Text) failed: $_"
        }
    }
    # Finds the VM's keyboard before the first keys: or type: (M12) and
    # logs whether it takes unicode keystrokes, which bears on how TypeText
    # arrives: as scancodes or as unicode units (hvkbd's Stats count both).
    $keyboard = {
        if ($null -eq $scn.Keyboard) {
            $scn.Keyboard = Get-L4Keyboard -VMName $VMName
            "l4: Msvm_Keyboard.UnicodeSupported = $($scn.Keyboard.UnicodeSupported)"
        }
    }
    # Types a keys step: one TypeScancodes call a key, its names' makes in
    # order, then their breaks in reverse.
    $typeKeys = {
        param($step)
        try {
            & $keyboard
            foreach ($chord in $step.Keys) {
                $out = Invoke-CimMethod -InputObject $scn.Keyboard -MethodName TypeScancodes -Arguments @{
                    Scancodes = [byte[]] $chord.Bytes
                }
                if (Test-L4Failed $out.ReturnValue) {
                    throw "TypeScancodes of $($chord.Spec) ($(($chord.Bytes | ForEach-Object { '{0:X2}' -f $_ }) -join ' ')) returned $($out.ReturnValue)"
                }
            }
            "l4: keys $($step.Text)"
        } catch {
            if ($null -eq $scn.Typed) { $scn.Typed = "could not type keys: $($step.Text): $_" }
            "l4: keys $($step.Text) failed: $_"
        }
    }
    # Types a type step's text through TypeText.
    $typeText = {
        param($step)
        try {
            & $keyboard
            $out = Invoke-CimMethod -InputObject $scn.Keyboard -MethodName TypeText -Arguments @{ asciiText = $step.Text }
            if (Test-L4Failed $out.ReturnValue) { throw "TypeText returned $($out.ReturnValue)" }
            "l4: typed $($step.Text)"
        } catch {
            if ($null -eq $scn.Typed) { $scn.Typed = "could not type: $($step.Text): $_" }
            "l4: type $($step.Text) failed: $_"
        }
    }
    # Pings the guest and has it echo a udp_echo step's datagrams.
    $sendUdp = Join-Path $PSScriptRoot 'Send-L4Udp.ps1'
    $udp = {
        param($step)
        $count = $step.Count
        try {
            $r = & $sendUdp -Address $scn.Guest -Count $count -VMName $VMName -Quiet -PassThru
            foreach ($l in $r.Lines) { "l4: $l" }
            $bad = @($r.Problems)
            if ($null -eq $scn.Udp -and ($r.Echoed -lt $count -or $bad.Count -gt 0)) {
                $scn.Udp = "udp_echo ${count}: $($r.Echoed) of $count echoed"
                if ($bad.Count -gt 0) { $scn.Udp += ", and $($bad.Count) bad echoes, the first $($bad[0])" }
            }
        } catch {
            if ($null -eq $scn.Udp) { $scn.Udp = "udp_echo ${count}: $_" }
            "l4: udp_echo $count failed: $_"
        }
    }

    if ($ConnectAfterSeconds -gt 0) {
        # Only uart's lines can show whether the transmitter waited for a
        # client: the loader's polled writes give up after 100,000 polls a
        # byte (loader/src/serial.rs), and the release kernel prints
        # nothing, while uart, which writes on THRE interrupts, loses
        # nothing. On the release kernel its first expected line is the
        # root task's 'root: cmdline'.
        $steps = $scn.Steps
        $first = 0
        while ($first -lt $steps.Count -and $steps[$first].Kind -ne 'send') { $first++ }
        if ($first -ge $steps.Count) { throw "${Scenario}: -ConnectAfterSeconds needs a send:" }
        $above = @($steps[0..($first - 1)] | Where-Object Kind -eq 'expect')
        $from = 0
        while ($from -lt $above.Count -and -not $above[$from].Text.StartsWith('root: cmdline', [System.StringComparison]::Ordinal)) {
            $from++
        }
        if ($from -ge $above.Count) {
            throw "${Scenario}: -ConnectAfterSeconds needs an expect: starting 'root: cmdline' above the first send:"
        }
        $scn.Early = @($above[$from..($above.Count - 1)] | ForEach-Object Text)
        $scn.Seen = @($scn.Early | ForEach-Object { $false })
        # The steps start at the first send's own expect: the lines above
        # it may be gone.
        $own = $first - 1
        while ($steps[$own].Kind -ne 'expect') { $own-- }
        $scn.Next = $own
        $scn.FirstSend = $first

        $onConnect = {
            param($pipe)
            $scn.Quiet = Get-Date
            $own = $scn.Steps[$scn.Next].Text
            "l4: connected $ConnectAfterSeconds s after the start; the first send: waits for '$own', or $($scn.LateWait) s with no line"
        }
        # A transmitter that drained has dropped the line that releases the
        # first send, and by now the root task waits in its Read with
        # nothing more to print: type it once the pipe has been quiet for
        # LateWait seconds. One that waited sends its held lines as soon as
        # the pipe connects, and the boot's quiet stretches after that,
        # such as the release kernel's own start, should be far shorter.
        $onIdle = {
            param($pipe)
            if ($scn.Next -le $scn.FirstSend -and ((Get-Date) - $scn.Quiet).TotalSeconds -ge $scn.LateWait) {
                $scn.Late = $true
                "l4: no line for $($scn.LateWait) s; typing the first send: now"
                $i = $scn.FirstSend
                while ($i -lt $scn.Steps.Count -and $scn.Steps[$i].Kind -eq 'send') {
                    & $send $pipe $scn.Steps[$i]
                    $i++
                }
                $scn.Next = $i
            }
        }
    }

    # Advances the steps over one line, as xtask's Matcher::feed does.
    $onLine = {
        param($line, $pipe)
        if ($null -eq $scn.Forbidden) {
            foreach ($f in $scn.Forbid) {
                if ($line.Contains($f)) { $scn.Forbidden = "printed forbidden '$f' in '$line'"; break }
            }
        }
        $scn.Quiet = Get-Date
        # M12: root's 'fb: <w>x<h> ...' line, the screen a screendump takes.
        if ($line -cmatch '(?:^|\s)fb: (\d{1,5})x(\d{1,5})\s') {
            $scn.Width = [int] $Matches[1]
            $scn.Height = [int] $Matches[2]
        }
        for ($i = 0; $i -lt $scn.Early.Count; $i++) {
            if (-not $scn.Seen[$i] -and $line.Contains($scn.Early[$i])) { $scn.Seen[$i] = $true }
        }
        $steps = $scn.Steps
        $rest = $line
        $sent = $false
        $matched = $false
        while ($scn.Next -lt $steps.Count) {
            $step = $steps[$scn.Next]
            if ($step.Kind -eq 'expect') {
                if ($sent) { break }
                $at = $rest.IndexOf($step.Text, [System.StringComparison]::Ordinal)
                if ($at -lt 0) { break }
                $rest = $rest.Substring($at + $step.Text.Length)
                $matched = $true
            } elseif ($step.Kind -eq 'next') {
                if ($matched) { break }
                if (-not $line.StartsWith($step.Text, [System.StringComparison]::Ordinal)) {
                    $above = $steps[$scn.Next - 1].Text
                    if ($null -eq $scn.Broken) {
                        $scn.Broken = "printed '$line' right after the line with '$above', where a line starting '$($step.Text)' must come"
                    }
                    "l4: a next: failed here; going on from the next step that is not a next:"
                    # The run has failed; go on so the log reaches its end.
                    # Nothing on this line has matched, so the step after
                    # the next: lines may match all of it.
                    while ($scn.Next -lt $steps.Count -and $steps[$scn.Next].Kind -eq 'next') { $scn.Next++ }
                    continue
                }
                $rest = $line.Substring($step.Text.Length)
                $matched = $true
            } elseif ($step.Kind -eq 'send') {
                $sent = $true
                & $send $pipe $step
            } elseif ($step.Kind -eq 'udp_echo') {
                # As a send: what comes after it answers it.
                $sent = $true
                & $udp $step
            } elseif ($step.Kind -eq 'keys') {
                # M12: as a send, on the VM's keyboard.
                $sent = $true
                & $typeKeys $step
            } elseif ($step.Kind -eq 'type') {
                $sent = $true
                & $typeText $step
            } else {
                & $dump $step
            }
            $scn.Next++
        }
    }
}

& (Join-Path $PSScriptRoot 'Set-L4Vhdx.ps1') -VhdxPath $VhdxPath -VMName $VMName
# M11: the processors this boot asks for, set while the VM is off.
$processors = if ($ProcessorCount -gt 0) { $ProcessorCount } elseif ($scn -and $parsed.Smp -gt 0) { $parsed.Smp } else { 0 }
if ($processors -gt 0) {
    Set-VMProcessor -VMName $VMName -Count $processors
    Write-Host "VM '$VMName' has $processors virtual processors."
}
# Hyper-V drops COM1 output while no client is connected, and the loader's
# first line comes a few seconds into the boot. Start the VM as a job and go
# straight into the reader, whose connect loop waits for the pipe to appear,
# unless -ConnectAfterSeconds asks to wait first.
$start = Start-VM -Name $VMName -AsJob
try {
    if ($ConnectAfterSeconds -gt 0) {
        Write-Host "Waiting $ConnectAfterSeconds s before opening \\.\pipe\$PipeName."
        Start-Sleep -Seconds $ConnectAfterSeconds
    }
    $result = & (Join-Path $PSScriptRoot 'Read-L4Com1.ps1') -PipeName $PipeName -TimeoutSeconds $TimeoutSeconds `
        -LogPath $LogPath -OnConnect $onConnect -OnLine $onLine -OnIdle $onIdle -Raw $Raw
} finally {
    # Surfaces a Start-VM failure, if there was one, then stops the VM.
    Receive-Job -Job $start -Wait -AutoRemoveJob | Out-Null
    Stop-VM -Name $VMName -TurnOff -Force
}

$missing = $null
$why = $null
if ($scn) {
    if ($scn.Early.Count -gt 0) {
        Write-Host ''
        $arrived = "Of the {0} uart lines above the first send: (from 'root: cmdline'), {1} arrived once the pipe connected."
        Write-Host ($arrived -f $scn.Early.Count, @($scn.Seen | Where-Object { $_ }).Count)
        if ($scn.Late) {
            Write-Host "The first send: was typed after $($scn.LateWait) s with no line."
        } elseif ($scn.Next -gt $scn.FirstSend) {
            Write-Host 'The first send: was typed when its own expect: line arrived.'
        }
    }
    if ($scn.Broken) {
        $why = $scn.Broken
    } elseif ($scn.Forbidden) {
        $why = $scn.Forbidden
    } elseif ($scn.Unsaved) {
        $why = $scn.Unsaved
    } elseif ($scn.Udp) {
        $why = $scn.Udp
    } elseif ($scn.Typed) {
        $why = $scn.Typed
    } else {
        $waiting = @($scn.Steps | Select-Object -Skip $scn.Next | Where-Object Kind -in 'expect', 'next')
        if ($waiting.Count -gt 0) { $missing = $waiting[0].Text }
    }
} else {
    # Every expectation must appear after the previous one.
    $i = 0
    foreach ($line in $result.Lines) {
        while ($i -lt $Expect.Count -and $line.Contains($Expect[$i])) { $i++ }
    }
    if ($i -lt $Expect.Count) { $missing = $Expect[$i] }
}

Write-Host ''
Write-Host "COM1 log: $LogPath"
if ($result.Marker -eq $Marker -and $null -eq $missing -and $null -eq $why) {
    Write-Host 'PASS'
    exit 0
}
if ($null -ne $why) {
    Write-Host "FAIL: $why"
} elseif ($null -ne $missing) {
    Write-Host "FAIL: never printed '$missing'"
} elseif ($null -eq $result.Marker) {
    Write-Host "FAIL: no marker line within $TimeoutSeconds s"
} else {
    Write-Host "FAIL: ended with '$($result.Marker)', expected '$Marker'"
}
exit 1
