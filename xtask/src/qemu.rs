//! Booting the disk image under QEMU and OVMF, and QEMU's QMP monitor.

use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::{Result, output, rel};

/// What QEMU exits with when the guest writes `ExitCode::Success` (0x10) or
/// `ExitCode::Failure` (0x11) to `isa-debug-exit`: `(value << 1) | 1`.
pub const GUEST_SUCCESS: i32 = 0x10 << 1 | 1;
pub const GUEST_FAILURE: i32 = 0x11 << 1 | 1;

const QEMU: &str = "qemu-system-x86_64";
const OVMF_CANDIDATES: &[&str] = &[
    "/usr/share/ovmf/OVMF.fd",
    "/usr/share/OVMF/OVMF.fd",
    "/usr/share/qemu/OVMF.fd",
];

pub fn version() -> Result<String> {
    let out = output(Command::new(QEMU).arg("--version"))?;
    Ok(out.lines().next().unwrap_or("").to_string())
}

/// OVMF firmware: `$OVMF_FD` if set, else the first distribution path that
/// exists.
pub fn ovmf() -> Result<PathBuf> {
    if let Some(p) = std::env::var_os("OVMF_FD") {
        return Ok(p.into());
    }
    OVMF_CANDIDATES
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file())
        .ok_or_else(|| "OVMF.fd not found; install ovmf, run tools/setup.sh, or set OVMF_FD".into())
}

/// The processors a boot gets unless a scenario's `smp:` or the `--smp`
/// option says otherwise (M11): a second core idles and ticks beside every
/// test.
pub const DEFAULT_SMP: u8 = 2;
/// The most processors `smp:` and `--smp` give: the kernel's `MAX_CORES`.
pub const MAX_SMP: u8 = 8;

/// A processor count for `smp:` or `--smp`: a decimal number from 1 to
/// [`MAX_SMP`], digits only.
pub fn parse_smp(value: &str) -> Option<u8> {
    Some(value)
        .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|v| v.parse().ok())
        .filter(|n| (1..=MAX_SMP).contains(n))
}

/// Refuses QEMU arguments that would set the processors: `-smp`, `--smp`,
/// or a `smp.` property (`-machine smp.cpus=4`). `smp:` and `--smp` alone
/// set them, so the count a run had is the one its scenario or command
/// line names. `whose` says where the arguments came from.
pub fn refuse_smp(args: &[String], whose: &str) -> std::result::Result<(), String> {
    match args
        .iter()
        .find(|a| matches!(a.as_str(), "-smp" | "--smp") || a.contains("smp."))
    {
        Some(a) => Err(format!(
            "{whose} may not set the processors ({a:?}): a scenario sets them with `smp:`, \
             and `run`, `gdb` and `acpidump` with `--smp <n>`"
        )),
        None => Ok(()),
    }
}

/// The machine every boot uses: q35, `smp` processors, 256 MiB, OVMF, the
/// disk, and the isa-debug-exit device the kernel's test exits rely on.
/// Display, serial and monitor are left to the caller.
///
/// The CPU is `max` without LA57: QEMU's default `qemu64` lacks SMEP, SMAP
/// and XSAVE, which the kernel requires (`docs/design.md`, CPU features),
/// and the loader refuses 5-level paging. A later `-cpu` argument, such as a
/// scenario's `qemu_args:`, overrides it; one that sets the processors is
/// refused ([`refuse_smp`]).
pub fn base_command(disk: &Path, smp: u8) -> Result<Command> {
    Ok(machine(&ovmf()?, disk, smp))
}

/// [`base_command`] with the firmware given, for the host tests.
pub fn machine(ovmf: &Path, disk: &Path, smp: u8) -> Command {
    let mut cmd = Command::new(QEMU);
    cmd.args(["-machine", "q35", "-cpu", "max,la57=off"])
        .arg("-smp")
        .arg(smp.to_string())
        .args(["-m", "256M", "-no-reboot"])
        .arg("-bios")
        .arg(ovmf)
        .arg("-drive")
        .arg(format!("format=raw,file={}", disk.display()))
        .args(["-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"]);
    cmd
}

/// A scenario's `nic:` (from M9): the network device the machine gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Nic {
    /// A modern virtio-net PCI device on QEMU's user networking, with a
    /// UDP port on the host's loopback forwarded to the guest's port 7.
    VirtioNet,
}

impl Nic {
    /// The `nic:` value naming it.
    pub fn parse(name: &str) -> Option<Nic> {
        match name {
            "virtio-net" => Some(Nic::VirtioNet),
            _ => None,
        }
    }
}

impl std::fmt::Display for Nic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Nic::VirtioNet => "virtio-net",
        })
    }
}

/// The guest's MAC address on a `nic:`.
pub const GUEST_MAC: &str = "52:54:00:12:34:56";
/// The guest's UDP echo port, where the forwarded port leads.
pub const GUEST_ECHO_PORT: u16 = 7;
/// The port `cargo xtask run --nic` forwards, PLAN.md's.
pub const RUN_NIC_PORT: u16 = 5555;

/// The QEMU arguments for `nic` with loopback UDP `port` forwarded to the
/// guest's echo port. A `-netdev` leaves out QEMU's default NIC;
/// `ipv6=off` keeps libslirp's IPv6 traffic, router advertisements among
/// it, off the wire; `romfile=` loads no option ROM, so OVMF drives the NIC
/// with its own `VirtioNetDxe`, which resets it at `ExitBootServices`.
pub fn nic_args(nic: Nic, port: u16) -> Vec<String> {
    match nic {
        Nic::VirtioNet => vec![
            "-netdev".into(),
            format!("user,id=n0,ipv6=off,hostfwd=udp:127.0.0.1:{port}-:{GUEST_ECHO_PORT}"),
            "-device".into(),
            format!("virtio-net-pci,netdev=n0,mac={GUEST_MAC},romfile="),
        ],
    }
}

/// A loopback UDP port that was free a moment ago: bound and released, for
/// a scenario's forwarded port, since two scenarios may run at once. A
/// port it has given out before is never given again, so this xtask's
/// scenarios never share one; another program that takes it first fails
/// the boot with QEMU's error.
pub fn free_udp_port() -> Result<u16> {
    static GIVEN: Mutex<Vec<u16>> = Mutex::new(Vec::new());
    let mut given = GIVEN.lock().unwrap();
    for _ in 0..64 {
        let port = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?
            .local_addr()?
            .port();
        if !given.contains(&port) {
            given.push(port);
            return Ok(port);
        }
    }
    Err("found no loopback UDP port not given out already".into())
}

/// Describes how the guest ended, from QEMU's exit status.
pub fn describe_exit(code: Option<i32>) -> String {
    match code {
        Some(GUEST_SUCCESS) => "guest reported success".into(),
        Some(GUEST_FAILURE) => "guest reported failure".into(),
        Some(0) => "QEMU exited without a guest report (shutdown, or a triple fault)".into(),
        Some(c) => format!("QEMU exited with status {c}"),
        None => "QEMU was killed by a signal".into(),
    }
}

/// `cargo xtask run`: COM1 and the QEMU monitor share the terminal.
pub fn run_interactive(disk: &Path, smp: u8, extra: &[String]) -> Result<ExitCode> {
    println!("booting {} with -smp {smp}; Ctrl-A X quits QEMU", rel(disk));
    let status = base_command(disk, smp)?
        .arg("-nographic")
        .args(extra)
        .status()?;
    println!("\n{}", describe_exit(status.code()));
    Ok(if status.code() == Some(GUEST_SUCCESS) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// `cargo xtask gdb`: QEMU waits for GDB on port 1234 before the firmware
/// runs; COM1 goes to a log file so GDB keeps the terminal.
pub fn run_gdb(disk: &Path, smp: u8, kernel: &Path, dir: &Path) -> Result<ExitCode> {
    let serial_log = dir.join("serial.log");
    let mut qemu = base_command(disk, smp)?
        .args(["-s", "-S", "-display", "none", "-monitor", "none"])
        .arg("-serial")
        .arg(format!("file:{}", serial_log.display()))
        .stdin(Stdio::null())
        .spawn()?;
    println!("COM1 is logged to {}", rel(&serial_log));
    println!("-smp {smp}: GDB sees each processor as a thread (`info threads`)");
    println!("the kernel runs at its link address; try `hbreak kernel::kmain` then `continue`");
    let status = Command::new("gdb")
        .arg("-q")
        .arg(kernel)
        .args(["-ex", "target remote localhost:1234"])
        .status();
    let _ = qemu.kill();
    let _ = qemu.wait();
    status?;
    Ok(ExitCode::SUCCESS)
}

/// A QMP connection to one QEMU, for the scenario harness's `screendump:`
/// and, from M12, `keys:`.
///
/// xtask listens on a loopback port the OS picks, and QEMU connects to it as
/// a client (`-qmp tcp:127.0.0.1:<port>`) while it starts, before the guest
/// runs; QEMU does not start if it cannot. A port, not a Unix socket in the
/// scenario's directory, since a socket's path is limited to 107 bytes,
/// which a worktree's `target/` can pass. The connection is accepted, and
/// the QMP handshake done, at the first command.
pub struct Qmp {
    listener: TcpListener,
    stream: Option<BufReader<TcpStream>>,
}

impl Qmp {
    /// Listens for QEMU. Returns the monitor and the QEMU arguments that
    /// connect QEMU to it.
    pub fn listen() -> Result<(Qmp, [String; 2])> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        listener.set_nonblocking(true)?;
        let qmp = Qmp {
            listener,
            stream: None,
        };
        Ok((qmp, ["-qmp".into(), format!("tcp:127.0.0.1:{port}")]))
    }

    /// Writes the guest's display to `file` as a binary PPM (P6) through
    /// QMP's `screendump`, which answers once the file is written. Fails if
    /// QEMU has not answered by `deadline`.
    pub fn screendump(&mut self, file: &Path, deadline: Instant) -> Result<()> {
        let file = file
            .to_str()
            .ok_or_else(|| format!("{}: not UTF-8", file.display()))?;
        self.command(
            &format!(
                r#"{{"execute": "screendump", "arguments": {{"filename": "{}"}}}}"#,
                json_escape(file)
            ),
            deadline,
        )
    }

    /// (M12) QMP's `send-key` of `names`, QKeyCodes, for the harness's
    /// `keys:`: QEMU presses them in order and releases them in reverse,
    /// each press and release followed by `hold`. It answers once it has
    /// queued them, before they reach the guest. Fails if QEMU has not
    /// answered by `deadline`, or refuses a name.
    pub fn send_key(&mut self, names: &[&str], hold: Duration, deadline: Instant) -> Result<()> {
        let keys: Vec<String> = names
            .iter()
            .map(|n| format!(r#"{{"type": "qcode", "data": "{}"}}"#, json_escape(n)))
            .collect();
        self.command(
            &format!(
                r#"{{"execute": "send-key", "arguments": {{"keys": [{}], "hold-time": {}}}}}"#,
                keys.join(", "),
                hold.as_millis()
            ),
            deadline,
        )
    }

    /// Sends one command and waits for its answer, skipping events.
    fn command(&mut self, json: &str, deadline: Instant) -> Result<()> {
        if self.stream.is_none() {
            self.connect(deadline)?;
        }
        let stream = self.stream.as_mut().unwrap();
        stream
            .get_mut()
            .write_all(format!("{json}\n").as_bytes())
            .map_err(closed)?;
        loop {
            let line = read_line(stream, deadline)?;
            if line.starts_with(r#"{"return""#) {
                return Ok(());
            }
            if line.starts_with(r#"{"error""#) {
                // {"error": {"class": "GenericError", "desc": "..."}}
                let desc = line
                    .split_once(r#""desc": ""#)
                    .and_then(|(_, d)| d.rsplit_once(r#""}"#))
                    .map_or(line.trim(), |(d, _)| d);
                let command = json.split('"').nth(3).unwrap_or(json);
                return Err(format!("QMP {command}: {desc}").into());
            }
            // An event, such as RESET: nothing else comes unasked.
        }
    }

    /// Accepts QEMU's connection, reads its greeting and leaves capability
    /// negotiation.
    fn connect(&mut self, deadline: Instant) -> Result<()> {
        let stream = loop {
            match self.listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    return Err("QEMU never connected to its QMP monitor".into());
                }
                Err(e) => return Err(e.into()),
            }
        };
        stream.set_nonblocking(false)?;
        let mut stream = BufReader::new(stream);
        let greeting = read_line(&mut stream, deadline)?;
        if !greeting.starts_with(r#"{"QMP""#) {
            return Err(format!("QMP: unexpected greeting {:?}", greeting.trim()).into());
        }
        self.stream = Some(stream);
        self.command(r#"{"execute": "qmp_capabilities"}"#, deadline)
    }
}

/// Reads one line from QMP, failing at `deadline` or once QEMU has closed
/// the connection.
fn read_line(stream: &mut BufReader<TcpStream>, deadline: Instant) -> Result<String> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err("QMP: no answer before the timeout".into());
    }
    stream.get_ref().set_read_timeout(Some(left))?;
    let mut line = String::new();
    match stream.read_line(&mut line) {
        Ok(0) => Err(CLOSED.into()),
        Ok(_) => Ok(line),
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
            Err("QMP: no answer before the timeout".into())
        }
        Err(e) => Err(closed(e)),
    }
}

const CLOSED: &str = "QEMU closed its QMP monitor: the guest has probably exited";

/// An I/O error on the monitor, saying so plainly if QEMU has gone.
fn closed(e: std::io::Error) -> Box<dyn std::error::Error> {
    match e.kind() {
        ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe => {
            CLOSED.into()
        }
        _ => e.into(),
    }
}

/// `text` as the inside of a JSON string.
fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if u32::from(c) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread::{self, JoinHandle};

    const OK: &str = "{\"return\": {}}\r\n";

    /// Plays QEMU on the monitor `args` name: connects, sends `greeting`,
    /// then answers each line it reads with the next of `replies` and
    /// returns the lines, closing the connection once out of replies.
    fn fake_qemu(args: &[String; 2], greeting: &str, replies: &[&str]) -> JoinHandle<Vec<String>> {
        assert_eq!(args[0], "-qmp");
        let addr = args[1].strip_prefix("tcp:").unwrap().to_string();
        let greeting = greeting.to_string();
        let replies: Vec<String> = replies.iter().map(|r| r.to_string()).collect();
        thread::spawn(move || {
            let mut stream = TcpStream::connect(addr).unwrap();
            stream.write_all(greeting.as_bytes()).unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut lines = Vec::new();
            for reply in replies {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                lines.push(line);
                stream.write_all(reply.as_bytes()).unwrap();
            }
            lines
        })
    }

    const GREETING: &str = "{\"QMP\": {\"version\": {\"qemu\": {\"micro\": 2, \"minor\": 2, \"major\": 8}}, \"capabilities\": [\"oob\"]}}\r\n";

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(20)
    }

    #[test]
    fn qmp_takes_screendumps() {
        let (mut qmp, args) = Qmp::listen().unwrap();
        let event =
            "{\"timestamp\": {\"seconds\": 1, \"microseconds\": 2}, \"event\": \"RESET\"}\r\n";
        let qemu = fake_qemu(&args, GREETING, &[OK, &format!("{event}{OK}"), OK]);
        qmp.screendump(Path::new("/s/a \"b\".ppm"), soon()).unwrap();
        // The second goes over the same connection.
        qmp.screendump(Path::new("c.ppm"), soon()).unwrap();
        assert_eq!(
            qemu.join().unwrap(),
            [
                "{\"execute\": \"qmp_capabilities\"}\n",
                "{\"execute\": \"screendump\", \"arguments\": {\"filename\": \"/s/a \\\"b\\\".ppm\"}}\n",
                "{\"execute\": \"screendump\", \"arguments\": {\"filename\": \"c.ppm\"}}\n",
            ]
        );
    }

    /// `keys:`' `send-key`: one command a key, its names in order, over
    /// the connection a screendump also uses; QEMU's refusal is the error.
    #[test]
    fn qmp_sends_keys() {
        let (mut qmp, args) = Qmp::listen().unwrap();
        let error = "{\"error\": {\"class\": \"GenericError\", \"desc\": \"Invalid parameter 'nokey'\"}}\r\n";
        let qemu = fake_qemu(&args, GREETING, &[OK, OK, OK, OK, error]);
        let hold = Duration::from_millis(50);
        qmp.send_key(&["ctrl", "t"], hold, soon()).unwrap();
        qmp.send_key(&["4"], hold, soon()).unwrap();
        qmp.screendump(Path::new("s.ppm"), soon()).unwrap();
        let e = qmp.send_key(&["nokey"], hold, soon()).unwrap_err();
        assert_eq!(e.to_string(), "QMP send-key: Invalid parameter 'nokey'");
        assert_eq!(
            qemu.join().unwrap(),
            [
                "{\"execute\": \"qmp_capabilities\"}\n",
                "{\"execute\": \"send-key\", \"arguments\": {\"keys\": [{\"type\": \"qcode\", \"data\": \"ctrl\"}, {\"type\": \"qcode\", \"data\": \"t\"}], \"hold-time\": 50}}\n",
                "{\"execute\": \"send-key\", \"arguments\": {\"keys\": [{\"type\": \"qcode\", \"data\": \"4\"}], \"hold-time\": 50}}\n",
                "{\"execute\": \"screendump\", \"arguments\": {\"filename\": \"s.ppm\"}}\n",
                "{\"execute\": \"send-key\", \"arguments\": {\"keys\": [{\"type\": \"qcode\", \"data\": \"nokey\"}], \"hold-time\": 50}}\n",
            ]
        );
    }

    #[test]
    fn qmp_reports_errors() {
        let (mut qmp, args) = Qmp::listen().unwrap();
        let error = "{\"error\": {\"class\": \"GenericError\", \"desc\": \"There is no console to take a screendump from\"}}\r\n";
        let qemu = fake_qemu(&args, GREETING, &[OK, error]);
        let e = qmp.screendump(Path::new("x.ppm"), soon()).unwrap_err();
        assert_eq!(
            e.to_string(),
            "QMP screendump: There is no console to take a screendump from"
        );
        qemu.join().unwrap();

        // QEMU exits: the connection closes.
        let (mut qmp, args) = Qmp::listen().unwrap();
        let qemu = fake_qemu(&args, GREETING, &[OK]);
        let e = qmp.screendump(Path::new("x.ppm"), soon()).unwrap_err();
        assert_eq!(e.to_string(), CLOSED);
        qemu.join().unwrap();

        let (mut qmp, args) = Qmp::listen().unwrap();
        let qemu = fake_qemu(&args, "hello\r\n", &[]);
        let e = qmp.screendump(Path::new("x.ppm"), soon()).unwrap_err();
        assert!(
            e.to_string().contains("unexpected greeting \"hello\""),
            "{e}"
        );
        qemu.join().unwrap();
    }

    #[test]
    fn qmp_gives_up_at_the_deadline() {
        // Nothing connects.
        let (mut qmp, _) = Qmp::listen().unwrap();
        let deadline = Instant::now() + Duration::from_millis(50);
        let e = qmp.screendump(Path::new("x.ppm"), deadline).unwrap_err();
        assert_eq!(e.to_string(), "QEMU never connected to its QMP monitor");

        // QEMU connects but never answers the screendump.
        let (mut qmp, args) = Qmp::listen().unwrap();
        let addr = args[1].strip_prefix("tcp:").unwrap().to_string();
        let (done, wait) = std::sync::mpsc::channel::<()>();
        let qemu = thread::spawn(move || {
            let mut stream = TcpStream::connect(addr).unwrap();
            stream.write_all(GREETING.as_bytes()).unwrap();
            stream.write_all(OK.as_bytes()).unwrap();
            // Holds the connection open until the test is done.
            let _ = wait.recv();
        });
        let deadline = Instant::now() + Duration::from_millis(300);
        let e = qmp.screendump(Path::new("x.ppm"), deadline).unwrap_err();
        assert_eq!(e.to_string(), "QMP: no answer before the timeout");
        assert!(Instant::now() < deadline + Duration::from_secs(5));
        done.send(()).unwrap();
        qemu.join().unwrap();
    }

    #[test]
    fn nic_arguments() {
        assert_eq!(Nic::parse("virtio-net"), Some(Nic::VirtioNet));
        for bad in ["", "virtio", "Virtio-Net", "e1000e", "netvsc"] {
            assert_eq!(Nic::parse(bad), None, "{bad:?}");
        }
        assert_eq!(Nic::VirtioNet.to_string(), "virtio-net");
        assert_eq!(
            nic_args(Nic::VirtioNet, 40123),
            [
                "-netdev",
                "user,id=n0,ipv6=off,hostfwd=udp:127.0.0.1:40123-:7",
                "-device",
                "virtio-net-pci,netdev=n0,mac=52:54:00:12:34:56,romfile=",
            ]
        );
    }

    /// The arguments of a command, as strings.
    fn args_of(cmd: &Command) -> Vec<String> {
        cmd.get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn the_machine_has_its_processors() {
        let cmd = machine(Path::new("/fw/OVMF.fd"), Path::new("/d/disk.img"), 2);
        assert_eq!(cmd.get_program(), QEMU);
        assert_eq!(
            args_of(&cmd),
            [
                "-machine",
                "q35",
                "-cpu",
                "max,la57=off",
                "-smp",
                "2",
                "-m",
                "256M",
                "-no-reboot",
                "-bios",
                "/fw/OVMF.fd",
                "-drive",
                "format=raw,file=/d/disk.img",
                "-device",
                "isa-debug-exit,iobase=0xf4,iosize=0x04",
            ]
        );
        for n in [1, 4, MAX_SMP] {
            let args = args_of(&machine(Path::new("o"), Path::new("d"), n));
            let at: Vec<usize> = (0..args.len()).filter(|&i| args[i] == "-smp").collect();
            assert_eq!(at.len(), 1, "{args:?}");
            assert_eq!(args[at[0] + 1], n.to_string());
        }
    }

    #[test]
    fn parses_processor_counts() {
        assert_eq!(DEFAULT_SMP, 2);
        for (text, n) in [("1", 1), ("2", 2), ("4", 4), ("8", 8), ("08", 8)] {
            assert_eq!(parse_smp(text), Some(n), "{text:?}");
        }
        for bad in [
            "", "0", "9", "16", "256", "-1", "+2", " 2", "2 ", "two", "0x2", "2.0", "1e1",
        ] {
            assert_eq!(parse_smp(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn other_arguments_may_not_set_the_processors() {
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(refuse_smp(&[], "x"), Ok(()));
        assert_eq!(
            refuse_smp(&args(&["-cpu", "qemu64", "-global", "hpet.msi=on"]), "x"),
            Ok(())
        );
        for (bad, arg) in [
            (&["-smp", "4"][..], "-smp"),
            (&["-vga", "none", "--smp", "4"], "--smp"),
            (&["-machine", "smp.cpus=4"], "smp.cpus=4"),
            (&["-machine", "q35,smp.sockets=2"], "q35,smp.sockets=2"),
        ] {
            let e = refuse_smp(&args(bad), "t.scenario:3: `qemu_args:`").unwrap_err();
            assert_eq!(
                e,
                format!(
                    "t.scenario:3: `qemu_args:` may not set the processors ({arg:?}): a \
                     scenario sets them with `smp:`, and `run`, `gdb` and `acpidump` with \
                     `--smp <n>`"
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn free_udp_ports_are_never_given_twice() {
        // Only the uniqueness: whether a port given is still free when
        // someone binds it is a race with every other socket on the host,
        // `udp.rs`'s tests in this process among them, which bind
        // ephemeral loopback ports in parallel and can be given one this
        // test has just let go.
        let ports: Vec<u16> = (0..20).map(|_| free_udp_port().unwrap()).collect();
        for (i, p) in ports.iter().enumerate() {
            assert!(!ports[..i].contains(p), "{p} twice");
            assert_ne!(*p, 0);
        }
    }

    #[test]
    fn escapes_json_strings() {
        assert_eq!(json_escape("/a/b c.ppm"), "/a/b c.ppm");
        assert_eq!(
            json_escape("a\"b\\c\nd\x01é"),
            "a\\\"b\\\\c\\u000ad\\u0001é"
        );
    }
}
