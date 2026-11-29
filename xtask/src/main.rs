//! `cargo xtask`: the only supported way to build, boot and test microL4.
//!
//! Run `cargo xtask help` for the commands.

mod acpidump;
mod compile;
mod disasm;
#[cfg(test)]
mod hostrender;
mod image;
mod qemu;
mod rootimage;
mod scenario;
mod screen;
mod source;
mod udp;

use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use compile::Kernel;

pub type Result<T> = std::result::Result<T, Box<dyn Error>>;

const USAGE: &str = "\
usage: cargo xtask <command> [options]

commands:
  build             build the user crates, both kernels with the root task
                    embedded, and the loader
  image             build target/xtask/image/disk.img and disk.vhdx
  run [--nic]       boot the image under OVMF, COM1 on stdio (Ctrl-A X quits);
                    with --nic, a virtio-net NIC whose port 7 is UDP port
                    5555 on the host's loopback (nc -u 127.0.0.1 5555)
  test [names...] [--bless]
                    host tests, kernel source checks, the release kernel's
                    disassembly check, then every QEMU scenario in
                    tests/qemu/ (or only the named ones); with --bless, a
                    screendump that differs from its golden in
                    tests/qemu/golden/, or has none, becomes the golden if
                    its scenario passes otherwise, unless the golden is
                    the host render's (Source: microL4 host render),
                    which only MICROL4_BLESS=1 cargo test -p xtask
                    tui_screendumps writes
  fuzz [--seeds <a>-<b>] [--count <n>] [--kernel release] [--release]
                    the M10 fuzzer campaign: test=redteam-fuzz, one
                    scenario a seed (default seeds 1-10 at 100000
                    invocations each, the million), two at a time, logs in
                    target/xtask/scenarios/fuzz-<seed>/; no host tests
  clippy            clippy with -D warnings on every crate and target
  gdb               boot under QEMU paused, with GDB attached
  acpidump [-- <qemu args>]
                    boot QEMU with `acpidump test=hello` and write the ACPI
                    tables the loader dumps (default
                    target/xtask/acpidump/acpi.dump); with --from-log, read
                    them from a COM1 log instead
  help              this text

options:
  --release         use the release profile
  --cmdline <text>  kernel command line for image, run and gdb
                    (image defaults to test=hello, run and gdb to none)
  --kernel <name>   the kernel image, run and gdb boot: selftest (the
                    default), or release, built without features
  --seeds <a>-<b>   the seeds fuzz runs
  --count <n>       invocations a fuzz seed makes
  --out <file>      where acpidump writes the dump
  --from-log <file> the COM1 log acpidump reads instead of booting QEMU
";

struct Options {
    command: String,
    release: bool,
    cmdline: Option<String>,
    kernel: Kernel,
    out: Option<PathBuf>,
    from_log: Option<PathBuf>,
    bless: bool,
    nic: bool,
    seeds: Option<(u64, u64)>,
    count: Option<u64>,
    rest: Vec<String>,
}

fn parse_args() -> Result<Options> {
    let mut args = std::env::args().skip(1);
    let mut opts = Options {
        command: args.next().unwrap_or_else(|| "help".into()),
        release: false,
        cmdline: None,
        kernel: Kernel::Selftest,
        out: None,
        from_log: None,
        bless: false,
        nic: false,
        seeds: None,
        count: None,
        rest: Vec::new(),
    };
    while let Some(a) = args.next() {
        match a.as_str() {
            "--release" => opts.release = true,
            "--cmdline" => opts.cmdline = Some(args.next().ok_or("--cmdline needs a value")?),
            "--kernel" => {
                let name = args.next().ok_or("--kernel needs a name")?;
                opts.kernel = Kernel::parse(&name)
                    .ok_or_else(|| format!("--kernel {name:?}: not selftest or release"))?;
            }
            "--out" => opts.out = Some(args.next().ok_or("--out needs a file")?.into()),
            "--from-log" => {
                opts.from_log = Some(args.next().ok_or("--from-log needs a file")?.into())
            }
            "--bless" => opts.bless = true,
            "--nic" => opts.nic = true,
            "--seeds" => {
                let v = args.next().ok_or("--seeds needs <a>-<b>")?;
                let (a, b) = v.split_once('-').unwrap_or((&v, &v));
                let (a, b) = (a.parse()?, b.parse()?);
                if a > b {
                    return Err(format!("--seeds {v}: empty").into());
                }
                opts.seeds = Some((a, b));
            }
            "--count" => opts.count = Some(args.next().ok_or("--count needs a number")?.parse()?),
            "--" => opts.rest.extend(args.by_ref()),
            s if s.starts_with("--") => return Err(format!("unknown option {s}").into()),
            _ => opts.rest.push(a),
        }
    }
    Ok(opts)
}

fn main() -> ExitCode {
    match parse_args().and_then(|opts| dispatch(&opts)) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("xtask: error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn dispatch(opts: &Options) -> Result<ExitCode> {
    let profile = if opts.release {
        compile::Profile::Release
    } else {
        compile::Profile::Dev
    };
    let kernel = opts.kernel;
    if opts.bless && opts.command != "test" {
        return Err("--bless is only for `test`".into());
    }
    if opts.nic && opts.command != "run" {
        return Err("--nic is only for `run`; a scenario asks for one with `nic:`".into());
    }
    match opts.command.as_str() {
        "build" => {
            let art = compile::build(profile, &[Kernel::Selftest, Kernel::Release])?;
            let p = &art.packed;
            println!(
                "root: {}\nroot image: {}, {} bytes, entry {:#x}, image {:#x}-{:#x}, {} frames\nkernel: {}\nrelease kernel: {}\nloader: {}",
                rel(&art.root),
                rel(&art.root_image),
                p.bytes,
                p.entry,
                p.image.0,
                p.image.1,
                p.frames,
                rel(art.kernel(Kernel::Selftest)?),
                rel(art.kernel(Kernel::Release)?),
                rel(&art.loader)
            );
        }
        "image" => {
            let art = compile::build(profile, &[kernel])?;
            let dir = xtask_dir().join("image");
            let cmdline = opts.cmdline.as_deref().unwrap_or("test=hello");
            let disk = image::build_disk(&dir, &art, kernel, Some(cmdline))?;
            let vhdx = image::to_vhdx(&disk)?;
            println!(
                "disk: {}\nvhdx: {}\ncmdline: {cmdline:?}\nkernel: {kernel:?}",
                rel(&disk),
                rel(&vhdx)
            );
        }
        "run" => {
            let art = compile::build(profile, &[kernel])?;
            let disk = image::build_disk(
                &xtask_dir().join("run"),
                &art,
                kernel,
                opts.cmdline.as_deref(),
            )?;
            let mut extra = Vec::new();
            if opts.nic {
                let port = qemu::RUN_NIC_PORT;
                extra = qemu::nic_args(qemu::Nic::VirtioNet, port);
                println!(
                    "nic: virtio-net, MAC {}; UDP 127.0.0.1:{port} reaches the guest's port {}: nc -u 127.0.0.1 {port}",
                    qemu::GUEST_MAC,
                    qemu::GUEST_ECHO_PORT
                );
            }
            extra.extend(opts.rest.iter().cloned());
            return qemu::run_interactive(&disk, &extra);
        }
        "gdb" => {
            let art = compile::build(profile, &[kernel])?;
            let dir = xtask_dir().join("gdb");
            let disk = image::build_disk(&dir, &art, kernel, opts.cmdline.as_deref())?;
            return qemu::run_gdb(&disk, art.kernel(kernel)?, &dir);
        }
        "test" => return test(profile, &opts.rest, opts.bless),
        "fuzz" => {
            let (a, b) = opts.seeds.unwrap_or((1, 10));
            return fuzz(profile, kernel, a..=b, opts.count.unwrap_or(100_000));
        }
        "acpidump" => {
            return acpidump::run(
                profile,
                opts.from_log.as_deref(),
                opts.out.as_deref(),
                &opts.rest,
            );
        }
        "clippy" => compile::clippy()?,
        "help" | "-h" | "--help" => print!("{USAGE}"),
        other => return Err(format!("unknown command {other:?}\n\n{USAGE}").into()),
    }
    Ok(ExitCode::SUCCESS)
}

fn test(profile: compile::Profile, only: &[String], bless: bool) -> Result<ExitCode> {
    // Host tests first: they are fast and catch most mistakes. The user
    // crates' libraries have host tests too, which need no kernel.
    run(Command::new(cargo()).arg("test").current_dir(root()))?;
    run(Command::new(cargo())
        .args([
            "test",
            "--package",
            "libsys",
            "--package",
            "fb",
            "--package",
            "pci",
            "--package",
            "uart",
            "--package",
            "console",
            "--package",
            "term",
            "--package",
            "tui",
            "--package",
            "net",
            "--package",
            "virtio-net",
            "--package",
            "vmbus",
            "--package",
            "netvsc",
            "--package",
            "hvmock",
            "--package",
            "root",
            "--lib",
        ])
        .current_dir(root()))?;
    source::check_kernel(&root().join("kernel"))?;

    let mut scenarios = scenario::load_dir(&root().join("tests/qemu"))?;
    if !only.is_empty() {
        for name in only {
            if !scenarios.iter().any(|s| &s.name == name) {
                return Err(format!("no scenario named {name:?} in tests/qemu").into());
            }
        }
        scenarios.retain(|s| only.contains(&s.name));
    }
    let art = compile::build(profile, &[Kernel::Selftest, Kernel::Release])?;
    println!("{}", disasm::check(art.kernel(Kernel::Release)?)?);
    let qemu = qemu::version()?;
    println!("{qemu}");
    let goldens = scenario::Goldens {
        dir: root().join("tests/qemu/golden"),
        bless,
        qemu,
    };
    let results = scenario::run_all(&scenarios, &art, &xtask_dir().join("scenarios"), &goldens);
    let failed: Vec<&str> = results
        .iter()
        .filter(|r| !r.passed)
        .map(|r| r.name.as_str())
        .collect();
    println!(
        "\nscenarios: {} passed, {} failed",
        results.len() - failed.len(),
        failed.len()
    );
    if !failed.is_empty() {
        println!("failed: {}", failed.join(", "));
    }
    Ok(if failed.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// The scenario `cargo xtask fuzz` runs for one seed
/// (`docs/threat-model.md`, "The fuzzer campaign needs one xtask
/// command"): `test=redteam-fuzz` with the seed and count, the start and
/// end lines, no `KERNEL PANIC` or `TEST FAIL`, and the success exit; on
/// the release kernel W prints through COM1's IOPort (`fuzz.release=1`).
fn fuzz_scenario(seed: u64, count: u64, kernel: Kernel) -> String {
    let release = kernel == Kernel::Release;
    let mut s = format!(
        "cmdline: test=redteam-fuzz fuzz.seed={seed} fuzz.count={count}{}\n",
        if release { " fuzz.release=1" } else { "" }
    );
    if release {
        s.push_str("kernel: release\n");
    }
    s.push_str(&format!(
        "forbid: KERNEL PANIC\nforbid: TEST FAIL\n\
         expect: redteam: fuzz: seed {seed}: {count} invocations in epochs of\n\
         expect: redteam: fuzz: seed {seed}: {count} invocations,\n\
         expect: TEST PASS\nexit: success\n"
    ));
    s
}

/// `cargo xtask fuzz`: the fuzzer's seeds, each a scenario of its own
/// under the 60-second limit, through the same `scenario::run_all`; no
/// host tests.
fn fuzz(
    profile: compile::Profile,
    kernel: Kernel,
    seeds: std::ops::RangeInclusive<u64>,
    count: u64,
) -> Result<ExitCode> {
    let scenarios = seeds
        .map(|seed| scenario::parse(&format!("fuzz-{seed}"), &fuzz_scenario(seed, count, kernel)))
        .collect::<Result<Vec<_>>>()?;
    let art = compile::build(profile, &[Kernel::Selftest, Kernel::Release])?;
    let goldens = scenario::Goldens {
        dir: root().join("tests/qemu/golden"),
        bless: false,
        qemu: qemu::version()?,
    };
    let results = scenario::run_all(&scenarios, &art, &xtask_dir().join("scenarios"), &goldens);
    let failed: Vec<&str> = results
        .iter()
        .filter(|r| !r.passed)
        .map(|r| r.name.as_str())
        .collect();
    println!(
        "\nfuzz: {} seeds of {count} invocations: {} passed, {} failed",
        results.len(),
        results.len() - failed.len(),
        failed.len()
    );
    if !failed.is_empty() {
        println!("failed: {}", failed.join(", "));
    }
    Ok(if failed.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// The workspace root.
pub fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

/// Cargo's target directory.
pub fn target_dir() -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root().join("target"))
}

/// Where xtask keeps images, scenario runs and logs.
pub fn xtask_dir() -> PathBuf {
    target_dir().join("xtask")
}

/// The cargo that invoked us, so every build uses the same toolchain.
pub fn cargo() -> String {
    std::env::var("CARGO").unwrap_or_else(|_| "cargo".into())
}

/// `path` relative to the workspace root, for messages.
pub fn rel(path: &Path) -> String {
    path.strip_prefix(root())
        .unwrap_or(path)
        .display()
        .to_string()
}

/// Runs a command to completion, failing if it does not exit 0.
pub fn run(cmd: &mut Command) -> Result<()> {
    let status = cmd
        .status()
        .map_err(|e| format!("cannot run {:?}: {e}", cmd.get_program()))?;
    if !status.success() {
        return Err(format!("{:?} failed: {status}", cmd.get_program()).into());
    }
    Ok(())
}

/// Runs a command and returns its stdout, including stderr in the error if
/// it fails.
pub fn output(cmd: &mut Command) -> Result<String> {
    let out = cmd
        .output()
        .map_err(|e| format!("cannot run {:?}: {e}", cmd.get_program()))?;
    if !out.status.success() {
        return Err(format!(
            "{:?} failed: {}\n{}{}",
            cmd.get_program(),
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(test)]
mod fuzz_tests {
    use super::*;

    #[test]
    fn the_fuzz_scenarios_parse_with_their_checks() {
        for kernel in [Kernel::Selftest, Kernel::Release] {
            let s = scenario::parse("fuzz-7", &fuzz_scenario(7, 100_000, kernel)).unwrap();
            assert_eq!(s.kernel, kernel);
            assert!(s.cmdline.contains("fuzz.seed=7 fuzz.count=100000"));
            assert_eq!(
                s.cmdline.contains("fuzz.release=1"),
                kernel == Kernel::Release
            );
            assert_eq!(s.forbid, ["KERNEL PANIC", "TEST FAIL"]);
            assert_eq!(s.steps.len(), 3);
        }
    }
}
