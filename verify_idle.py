"""Exercise the shipped COM with controlled BIOS ticks, including midnight."""

import argparse
from collections import deque
from pathlib import Path

from unicorn import UC_ARCH_X86, UC_HOOK_INTR, UC_MODE_16, Uc
from unicorn.x86_const import (
    UC_X86_REG_AX, UC_X86_REG_BX, UC_X86_REG_CS, UC_X86_REG_CX, UC_X86_REG_DS,
    UC_X86_REG_DX, UC_X86_REG_EFLAGS, UC_X86_REG_ES, UC_X86_REG_SP, UC_X86_REG_SS,
)

from verify import MASTER, ROOT, check, crc16, expect

DAY_TICKS = 0x1800B0
START_TICK = DAY_TICKS - 1000
LOCK_TICKS = 2185


def empty_vault():
    nonce = 0x27A3
    nonce_bytes = nonce.to_bytes(2, "little")
    key = MASTER.encode("ascii")
    key_check = crc16(key, 0xFFFF ^ nonce).to_bytes(2, "little")
    count = b"\0\0"
    raw = count + crc16(count, 0xFFFF).to_bytes(2, "little")
    cipher = bytes(byte ^ key[i] ^ ((0xA3 + i * 0x27) & 255) for i, byte in enumerate(raw))
    return b"D4V1" + nonce_bytes + key_check + cipher


def verify_idle(binary):
    machine = Uc(UC_ARCH_X86, UC_MODE_16)
    machine.mem_map(0, 1024 * 1024)
    machine.mem_write(0x100, binary.read_bytes())
    for register in (UC_X86_REG_CS, UC_X86_REG_DS, UC_X86_REG_ES, UC_X86_REG_SS):
        machine.reg_write(register, 0)
    machine.reg_write(UC_X86_REG_SP, 0xFFFE)
    read = machine.reg_read
    write = machine.reg_write
    pending = deque((MASTER + "\r2\rportal.example\ralex\rWork\r\rm\rFakeDemo#2pQ\r2\runfinished").encode())
    vault = empty_vault()
    output = bytearray()
    tick = START_TICK
    phase = 0
    screen_clears = 0
    exit_code = None
    handlers = {}

    def set_flag(mask, enabled):
        flags = read(UC_X86_REG_EFLAGS)
        write(UC_X86_REG_EFLAGS, (flags | mask) if enabled else (flags & ~mask))

    def interrupt(_, number, __):
        nonlocal tick, phase, screen_clears, exit_code
        ax = read(UC_X86_REG_AX)
        ah, al = ax >> 8, ax & 255
        dx, bx, cx = read(UC_X86_REG_DX), read(UC_X86_REG_BX), read(UC_X86_REG_CX)
        if number == 0x10:
            check(ax == 3, "Unexpected BIOS video call")
            screen_clears += 1
            return
        if number == 0x1A:
            check(ah == 0, "Unexpected BIOS clock call")
            write(UC_X86_REG_CX, tick >> 16)
            write(UC_X86_REG_DX, tick & 0xFFFF)
            write(UC_X86_REG_AX, 0)
            return
        if number == 0x28:
            return
        check(number == 0x21, f"Unexpected interrupt {number:x}")
        if ah == 0x25:
            handlers[al] = dx
        elif ah == 0x44:
            write(UC_X86_REG_DX, 0x80)
            set_flag(1, False)
        elif ah == 0x3D:
            check(bytes(machine.mem_read(dx, 10)) == b"VAULT.DAT\0", "Unexpected file open")
            write(UC_X86_REG_AX, 5)
            set_flag(1, False)
        elif ah == 0x3F:
            check(bx == 5 and cx >= len(vault), "Unexpected DOS read")
            machine.mem_write(dx, vault)
            write(UC_X86_REG_AX, len(vault))
            set_flag(1, False)
        elif ah == 0x3E:
            set_flag(1, False)
        elif ah == 0x40:
            check(bx == 1, "Unexpected DOS write")
            output.extend(machine.mem_read(dx, cx))
            write(UC_X86_REG_AX, cx)
            set_flag(1, False)
        elif ah == 0x02:
            output.append(dx & 255)
        elif ah == 0x06:
            if not pending and phase == 0:
                check(output.endswith(b"Website (1-29): unfinished"), "Idle test missed the pending Add prompt")
                tick = (START_TICK + LOCK_TICKS - 1) % DAY_TICKS
                phase = 1
            elif not pending and phase == 1:
                check(b"Session locked" not in output, "Session locked a tick too early")
                tick = (START_TICK + LOCK_TICKS) % DAY_TICKS
                phase = 2
            elif not pending and phase == 2:
                check(b"Session locked after inactivity." in output, "Lock did not occur at the deadline")
                pending.extend(("WrongKey33!\r" + MASTER + "\r4\r0\ry\r").encode())
                phase = 3
            available = bool(pending)
            write(UC_X86_REG_AX, pending.popleft() if available else 0)
            set_flag(0x40, not available)
        elif ah == 0x4C:
            exit_code = al
            machine.emu_stop()
        else:
            raise AssertionError(f"Unexpected DOS function {ah:x}")

    machine.hook_add(UC_HOOK_INTR, interrupt)
    machine.emu_start(0x100, 0x10000, count=400_000)
    check(exit_code == 0 and phase == 3 and not pending, "Interactive emulation did not finish")
    check(screen_clears == 2, "Auto-lock did not clear the screen exactly once after startup")
    out = output.decode("ascii")
    expect(out, "Session locked after inactivity", "Incorrect master password", "Website : portal.example",
           "Exit and discard unsaved changes")
    check(out.count("Entry #") == 1 and "Website : unfinished" not in out,
          "Lock did not discard the draft or preserve the previously added entry")
    print("PASS  Auto-lock at tick 2185 across midnight, wrong-key retry, and preservation of unsaved entries")
    check(set(handlers) == {0x23, 0x24}, "Ctrl-C and critical-error handlers were not installed")
    check(bytes(machine.mem_read(handlers[0x23], 1)) == b"\xCF", "INT 23h handler must ignore Ctrl-C with IRET")
    check(bytes(machine.mem_read(handlers[0x24], 3)) == b"\xB0\x03\xCF", "INT 24h handler must return Fail")
    print("PASS  Ctrl-C ignored (INT 23h) and critical disk errors returned as Fail (INT 24h)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "PWMGR.COM")
    verify_idle(parser.parse_args().binary)
