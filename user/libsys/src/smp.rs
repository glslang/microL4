//! Multi-core (M11, `docs/design.md`, "Multi-core (M11)"): how many cores
//! run user threads. A thread is moved between them with
//! [`crate::invoke::tcb_set_affinity`], and [`crate::cpu::apic_id`] tells
//! which processor runs the caller.

use crate::BootInfo;

/// The cores the kernel runs user threads on: BootInfo's `cores`, at
/// least 1. Core 0 is the boot processor, where the root task starts, and
/// `TCB_SetAffinity` takes 0 to `cores - 1`. A kernel before M11 left the
/// field 0 and ran on the boot processor alone, which this reads as 1.
pub fn cores(bi: &BootInfo) -> u32 {
    bi.cores.max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_kernel_before_m11_runs_one_core() {
        let mut bi = BootInfo::ZERO;
        assert_eq!(cores(&bi), 1);
        bi.cores = 4;
        assert_eq!(cores(&bi), 4);
    }
}
