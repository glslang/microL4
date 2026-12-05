# The key names a scenario's keys: may use, each with the PC set-1 scancodes
# a keyboard sends for it, prefixes included: Make for the press, Break for
# the release. Test-L4Vhdx.ps1's keys: types a key's names' Make sequences in
# order, then their Break sequences in reverse, through
# Msvm_Keyboard.TypeScancodes (docs/design.md, "The M12 Hyper-V check").
#
# Generated from xtask's table (xtask/src/keys.rs), which the QEMU harness's
# keys: uses too, by its host test the_hyperv_key_table_is_xtasks, which
# fails when this file differs from the table. Do not edit it:
# MICROL4_BLESS=1 cargo test -p xtask the_hyperv_key_table_is_xtasks
# rewrites it.
@{
    '0'             = @{ Make = @(0x0B); Break = @(0x8B) }
    '1'             = @{ Make = @(0x02); Break = @(0x82) }
    '2'             = @{ Make = @(0x03); Break = @(0x83) }
    '3'             = @{ Make = @(0x04); Break = @(0x84) }
    '4'             = @{ Make = @(0x05); Break = @(0x85) }
    '5'             = @{ Make = @(0x06); Break = @(0x86) }
    '6'             = @{ Make = @(0x07); Break = @(0x87) }
    '7'             = @{ Make = @(0x08); Break = @(0x88) }
    '8'             = @{ Make = @(0x09); Break = @(0x89) }
    '9'             = @{ Make = @(0x0A); Break = @(0x8A) }
    'a'             = @{ Make = @(0x1E); Break = @(0x9E) }
    'alt'           = @{ Make = @(0x38); Break = @(0xB8) }
    'alt_r'         = @{ Make = @(0xE0, 0x38); Break = @(0xE0, 0xB8) }
    'apostrophe'    = @{ Make = @(0x28); Break = @(0xA8) }
    'b'             = @{ Make = @(0x30); Break = @(0xB0) }
    'backslash'     = @{ Make = @(0x2B); Break = @(0xAB) }
    'backspace'     = @{ Make = @(0x0E); Break = @(0x8E) }
    'bracket_left'  = @{ Make = @(0x1A); Break = @(0x9A) }
    'bracket_right' = @{ Make = @(0x1B); Break = @(0x9B) }
    'c'             = @{ Make = @(0x2E); Break = @(0xAE) }
    'caps_lock'     = @{ Make = @(0x3A); Break = @(0xBA) }
    'comma'         = @{ Make = @(0x33); Break = @(0xB3) }
    'ctrl'          = @{ Make = @(0x1D); Break = @(0x9D) }
    'ctrl_r'        = @{ Make = @(0xE0, 0x1D); Break = @(0xE0, 0x9D) }
    'd'             = @{ Make = @(0x20); Break = @(0xA0) }
    'delete'        = @{ Make = @(0xE0, 0x53); Break = @(0xE0, 0xD3) }
    'dot'           = @{ Make = @(0x34); Break = @(0xB4) }
    'down'          = @{ Make = @(0xE0, 0x50); Break = @(0xE0, 0xD0) }
    'e'             = @{ Make = @(0x12); Break = @(0x92) }
    'end'           = @{ Make = @(0xE0, 0x4F); Break = @(0xE0, 0xCF) }
    'equal'         = @{ Make = @(0x0D); Break = @(0x8D) }
    'esc'           = @{ Make = @(0x01); Break = @(0x81) }
    'f'             = @{ Make = @(0x21); Break = @(0xA1) }
    'f1'            = @{ Make = @(0x3B); Break = @(0xBB) }
    'f10'           = @{ Make = @(0x44); Break = @(0xC4) }
    'f11'           = @{ Make = @(0x57); Break = @(0xD7) }
    'f12'           = @{ Make = @(0x58); Break = @(0xD8) }
    'f2'            = @{ Make = @(0x3C); Break = @(0xBC) }
    'f3'            = @{ Make = @(0x3D); Break = @(0xBD) }
    'f4'            = @{ Make = @(0x3E); Break = @(0xBE) }
    'f5'            = @{ Make = @(0x3F); Break = @(0xBF) }
    'f6'            = @{ Make = @(0x40); Break = @(0xC0) }
    'f7'            = @{ Make = @(0x41); Break = @(0xC1) }
    'f8'            = @{ Make = @(0x42); Break = @(0xC2) }
    'f9'            = @{ Make = @(0x43); Break = @(0xC3) }
    'g'             = @{ Make = @(0x22); Break = @(0xA2) }
    'grave_accent'  = @{ Make = @(0x29); Break = @(0xA9) }
    'h'             = @{ Make = @(0x23); Break = @(0xA3) }
    'home'          = @{ Make = @(0xE0, 0x47); Break = @(0xE0, 0xC7) }
    'i'             = @{ Make = @(0x17); Break = @(0x97) }
    'insert'        = @{ Make = @(0xE0, 0x52); Break = @(0xE0, 0xD2) }
    'j'             = @{ Make = @(0x24); Break = @(0xA4) }
    'k'             = @{ Make = @(0x25); Break = @(0xA5) }
    'kp_0'          = @{ Make = @(0x52); Break = @(0xD2) }
    'kp_1'          = @{ Make = @(0x4F); Break = @(0xCF) }
    'kp_2'          = @{ Make = @(0x50); Break = @(0xD0) }
    'kp_3'          = @{ Make = @(0x51); Break = @(0xD1) }
    'kp_4'          = @{ Make = @(0x4B); Break = @(0xCB) }
    'kp_5'          = @{ Make = @(0x4C); Break = @(0xCC) }
    'kp_6'          = @{ Make = @(0x4D); Break = @(0xCD) }
    'kp_7'          = @{ Make = @(0x47); Break = @(0xC7) }
    'kp_8'          = @{ Make = @(0x48); Break = @(0xC8) }
    'kp_9'          = @{ Make = @(0x49); Break = @(0xC9) }
    'kp_add'        = @{ Make = @(0x4E); Break = @(0xCE) }
    'kp_decimal'    = @{ Make = @(0x53); Break = @(0xD3) }
    'kp_divide'     = @{ Make = @(0xE0, 0x35); Break = @(0xE0, 0xB5) }
    'kp_enter'      = @{ Make = @(0xE0, 0x1C); Break = @(0xE0, 0x9C) }
    'kp_multiply'   = @{ Make = @(0x37); Break = @(0xB7) }
    'kp_subtract'   = @{ Make = @(0x4A); Break = @(0xCA) }
    'l'             = @{ Make = @(0x26); Break = @(0xA6) }
    'left'          = @{ Make = @(0xE0, 0x4B); Break = @(0xE0, 0xCB) }
    'm'             = @{ Make = @(0x32); Break = @(0xB2) }
    'meta_l'        = @{ Make = @(0xE0, 0x5B); Break = @(0xE0, 0xDB) }
    'meta_r'        = @{ Make = @(0xE0, 0x5C); Break = @(0xE0, 0xDC) }
    'minus'         = @{ Make = @(0x0C); Break = @(0x8C) }
    'n'             = @{ Make = @(0x31); Break = @(0xB1) }
    'num_lock'      = @{ Make = @(0x45); Break = @(0xC5) }
    'o'             = @{ Make = @(0x18); Break = @(0x98) }
    'p'             = @{ Make = @(0x19); Break = @(0x99) }
    'pause'         = @{ Make = @(0xE1, 0x1D, 0x45, 0xE1, 0x9D, 0xC5); Break = @() }
    'pgdn'          = @{ Make = @(0xE0, 0x51); Break = @(0xE0, 0xD1) }
    'pgup'          = @{ Make = @(0xE0, 0x49); Break = @(0xE0, 0xC9) }
    'q'             = @{ Make = @(0x10); Break = @(0x90) }
    'r'             = @{ Make = @(0x13); Break = @(0x93) }
    'ret'           = @{ Make = @(0x1C); Break = @(0x9C) }
    'right'         = @{ Make = @(0xE0, 0x4D); Break = @(0xE0, 0xCD) }
    's'             = @{ Make = @(0x1F); Break = @(0x9F) }
    'scroll_lock'   = @{ Make = @(0x46); Break = @(0xC6) }
    'semicolon'     = @{ Make = @(0x27); Break = @(0xA7) }
    'shift'         = @{ Make = @(0x2A); Break = @(0xAA) }
    'shift_r'       = @{ Make = @(0x36); Break = @(0xB6) }
    'slash'         = @{ Make = @(0x35); Break = @(0xB5) }
    'spc'           = @{ Make = @(0x39); Break = @(0xB9) }
    't'             = @{ Make = @(0x14); Break = @(0x94) }
    'tab'           = @{ Make = @(0x0F); Break = @(0x8F) }
    'u'             = @{ Make = @(0x16); Break = @(0x96) }
    'up'            = @{ Make = @(0xE0, 0x48); Break = @(0xE0, 0xC8) }
    'v'             = @{ Make = @(0x2F); Break = @(0xAF) }
    'w'             = @{ Make = @(0x11); Break = @(0x91) }
    'x'             = @{ Make = @(0x2D); Break = @(0xAD) }
    'y'             = @{ Make = @(0x15); Break = @(0x95) }
    'z'             = @{ Make = @(0x2C); Break = @(0xAC) }
}
