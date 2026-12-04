/*
 * The kernel image. It is linked at KERNEL_VIRT_BASE (l4core::handoff) and
 * the loader maps it there, contiguously, at whatever physical address it
 * allocated. The first section of each PT_LOAD segment starts on a page, so
 * that text, read-only data and writable data get separate page permissions.
 * .bss follows .data in the writable segment without page alignment.
 *
 * The __*_start and __*_end symbols bound what the kernel's own page tables
 * map with each permission (docs/design.md, "The kernel half"): text RX,
 * rodata R, data RW and NX. The stacks at the end of the data segment, one
 * set for each core (M11), each sit above a 4 KiB guard page that those
 * tables leave unmapped.
 *
 * .rootimage, the root task's ELF file, is a read-only PT_LOAD segment of
 * its own between rodata and data, page-aligned at both ends so that no
 * other kernel byte shares its pages: boot step 8 copies the root task out
 * of it and unmaps it, and step 9 hands its pages out as RAM untyped. It
 * ends the range the kernel maps as rodata, R and NX.
 */
ENTRY(_start)

PHDRS
{
    text   PT_LOAD FLAGS(5);   /* R X */
    rodata PT_LOAD FLAGS(4);   /* R   */
    rootimage PT_LOAD FLAGS(4);   /* R   */
    data   PT_LOAD FLAGS(6);   /* R W */
}

/* l4core's KERNEL_IMAGE_MAX: the whole image, .rootimage included (M5). */
KERNEL_IMAGE_MAX = 16M;
GUARD = 4K;
KERNEL_STACK_SIZE = 64K;
IST_STACK_SIZE = 8K;
/* l4core::smp::MAX_CORES, and the stacks of one core. */
MAX_CORES = 8;
STACK_SET = GUARD + KERNEL_STACK_SIZE + 4 * (GUARD + IST_STACK_SIZE);

SECTIONS
{
    . = 0xFFFFFFFF80000000;
    __kernel_start = .;

    .text : ALIGN(4K)
    {
        __text_start = .;
        *(.text._start)
        *(.text .text.*)
    } :text

    /* The Hyper-V hypercall page (M9): one page of its own, RX. */
    .hvcall : ALIGN(4K)
    {
        __hvcall_start = .;
        KEEP(*(.hvcall))
        . = __hvcall_start + 4K;
        __hvcall_end = .;
        __text_end = .;
    } :text

    .rodata : ALIGN(4K)
    {
        __rodata_start = .;
        *(.rodata .rodata.*)
    } :rodata

    .eh_frame_hdr : { *(.eh_frame_hdr) } :rodata
    .eh_frame : { KEEP(*(.eh_frame)) } :rodata

    /* kernel/src/arch/x86_64/rootimage.rs embeds the file. */
    .rootimage : ALIGN(4K)
    {
        __rootimage_start = .;
        KEEP(*(.rootimage))
        . = ALIGN(4K);
        __rootimage_end = .;
        __rodata_end = .;
    } :rootimage

    .data : ALIGN(4K)
    {
        __data_start = .;
        *(.data .data.*)
        *(.got .got.*)
    } :data

    .bss :
    {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(16);
        __bss_end = .;
    } :data

    /*
     * One stack set for each of MAX_CORES cores (M11): the kernel stack and
     * the four IST stacks (#DF, NMI, #MC, #DB), each above a guard page.
     * Core n's set starts at __stacks_start + n * STACK_SET:
     *
     *   +0x00000  guard          +0x01000  kernel stack, 64 KiB
     *   +0x11000  guard, IST1    +0x14000  guard, IST2
     *   +0x17000  guard, IST3    +0x1A000  guard, IST4   (+0x1D000: the end)
     *
     * __kernel_stack_top is core 0's, where _start puts RSP. Like .bss they
     * take no file space, and _start does not need them zeroed.
     */
    .stacks (NOLOAD) : ALIGN(4K)
    {
        __stacks_start = .;
        __kernel_stack_top = . + GUARD + KERNEL_STACK_SIZE;
        . += MAX_CORES * STACK_SET;
        __stacks_end = .;
    } :data

    . = ALIGN(4K);
    __data_end = .;
    __kernel_end = .;

    /DISCARD/ :
    {
        *(.comment)
        *(.note .note.*)
    }
}

ASSERT(__hvcall_end - __hvcall_start == 4K, "the .hvcall section must be one page")
ASSERT(__kernel_end - __kernel_start <= KERNEL_IMAGE_MAX, "the kernel image is over KERNEL_IMAGE_MAX (16 MiB)")
ASSERT(STACK_SET == 0x1D000, "a core's stack set is 116 KiB")
ASSERT(__rootimage_end > __rootimage_start, "the kernel embeds no root image in .rootimage")
