"""Run the shipped 8086 program in DOSBox with disposable demo data."""

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parent
MASTER = "DemoVault42!"
ENTRY_PASSWORD = "LabPass#42Xy"
WIDTHS = (30, 20, 20, 15, 50)


def check(condition, reason):
    if not condition:
        raise AssertionError(reason)


def expect(output, *messages):
    for message in messages:
        check(message in output, f"Missing {message!r} in DOSBox output:\n{output[-3000:]}")


def create_sandbox(path, binary):
    path.mkdir()
    shutil.copyfile(binary, path / "PWMGR.COM")
    (path / "dosbox.conf").write_text(
        "[dosbox]\nmemsize=4\n[mixer]\nnosound=true\n[cpu]\ncycles=6000\n",
        encoding="ascii",
    )
    (path / "RUN.BAT").write_bytes(
        b"@echo off\r\nPWMGR.COM < INPUT.TXT > OUTPUT.TXT\r\n"
        b"if errorlevel 1 goto failed\r\necho OK>STATUS.TXT\r\ngoto done\r\n"
        b":failed\r\necho FAIL>STATUS.TXT\r\n:done\r\n"
    )


def run(dosbox, directory, lines, expected_status="OK"):
    (directory / "INPUT.TXT").write_bytes(("\r\n".join(lines) + "\r\n").encode("ascii"))
    output_path = directory / "OUTPUT.TXT"
    status_path = directory / "STATUS.TXT"
    output_path.unlink(missing_ok=True)
    status_path.unlink(missing_ok=True)
    env = dict(os.environ, SDL_VIDEODRIVER="dummy", SDL_AUDIODRIVER="dummy")
    process = subprocess.run(
        [dosbox, "-conf", str(directory / "dosbox.conf"),
         "-c", f'mount c "{directory}"', "-c", "c:", "-c", "CALL RUN.BAT", "-c", "exit"],
        env=env, capture_output=True, text=True, timeout=30, check=True,
    )
    check(output_path.is_file() and status_path.is_file(), process.stdout + process.stderr)
    output = output_path.read_text(encoding="ascii", errors="replace")
    check(status_path.read_text(encoding="ascii").strip() == expected_status,
          f"Unexpected DOS exit status:\n{output[-3000:]}")
    return output


def crc16(data, initial):
    result = initial
    for byte in data:
        result ^= byte
        for _ in range(8):
            result = (result >> 1) ^ (0xA001 if result & 1 else 0)
    return result


def decode(data, key=MASTER):
    """Read a demo file independently to verify layout, XOR, and checksum."""
    check(data[:4] == b"D4V1", "Incorrect file format tag")
    nonce = int.from_bytes(data[4:6], "little")
    verifier = int.from_bytes(data[6:8], "little")
    check(crc16(key.encode(), 0xFFFF ^ nonce) == verifier, "Wrong stored verifier")
    mask_start = nonce & 0xFF
    mask_step = (nonce >> 8) | 1
    payload = bytes(
        byte ^ ord(key[index % len(key)]) ^ ((mask_start + index * mask_step) & 0xFF)
        for index, byte in enumerate(data[8:])
    )
    count = int.from_bytes(payload[:2], "little")
    check(len(data) == 12 + 135 * count, "Incorrect vault size")
    check(crc16(payload[:-2], 0xFFFF) == int.from_bytes(payload[-2:], "little"),
          "Incorrect payload checksum")
    rows = []
    offset = 2
    for _ in range(count):
        row = []
        for width in WIDTHS:
            field, terminator, padding = payload[offset:offset + width].partition(b"\0")
            check(terminator == b"\0" and not any(padding), "Invalid field padding")
            row.append(field.decode("ascii"))
            offset += width
        rows.append(tuple(row))
    return rows


def check_generated(password):
    check(len(password) == 16, "Incorrect generated password length")
    for pattern in (r"[A-Z]", r"[a-z]", r"[0-9]", r"[!@#$%&*+_=?-]"):
        check(re.search(pattern, password), f"Generated password missing class {pattern}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dosbox", default=shutil.which("dosbox"), help="Path to DOSBox 0.74")
    parser.add_argument("--binary", type=Path, default=ROOT / "PWMGR.COM")
    args = parser.parse_args()
    if not args.dosbox:
        parser.error("Install DOSBox or supply --dosbox /path/to/dosbox")

    with tempfile.TemporaryDirectory(prefix="d4-8086-") as temporary:
        directory = Path(temporary) / "vault"
        create_sandbox(directory, args.binary)
        vault = directory / "VAULT.DAT"
        export = directory / "PMEXPORT.DAT"
        out = run(args.dosbox, directory, [
            "short", MASTER, "Different99!", MASTER, MASTER, "1", "abc", "0",
        ])
        expect(out, "Use at least 8", "The two master passwords differ", "Master password set",
               "already set", "Invalid choice")
        check(MASTER not in out and decode(vault.read_bytes()) == [], "Setup or input masking failed")
        print("PASS  Master setup, confirmation, masking, and empty encrypted vault")

        out = run(args.dosbox, directory, [
            "WrongPassword!", MASTER, "2", "", "  ", "portal.example", "alex", "", "Work",
            "lab notes $", "m", "", ENTRY_PASSWORD,
            "2", "PORTAL.EXAMPLE", "ALEX", "2", "mail.example", "alex", "Personal", "", "g",
            "4", "6", "w", "PORTAL", "6", "c", "work", "6", "c", "absent", "3", "", "9", "0",
        ])
        expect(out, "Incorrect master password", "This field is required", "Duplicate website",
               "Generated a password and stored it", "No matching entries", "Strength: Strong",
               "Encrypted vault saved", "lab notes $")
        check(out.count("This field is required.") == 4, "Expected four required-field errors")
        check(out.count("Password: [hidden]") == 4 and ENTRY_PASSWORD not in out,
              "View or search exposed a password, or search did not return the correct matches")
        check_generated(re.search(r"Generated password: ([!-~]+)", out).group(1))
        initial_bytes = vault.read_bytes()
        for secret in (MASTER, ENTRY_PASSWORD, "portal.example", "lab notes $"):
            check(secret.encode() not in initial_bytes, f"Demo string appeared verbatim in VAULT.DAT: {secret!r}")
        initial_rows = decode(initial_bytes)
        check(initial_rows[0] == ("portal.example", "alex", ENTRY_PASSWORD, "Work", "lab notes $"),
              "Record field order or value changed")
        check(initial_rows[1][:2] == ("mail.example", "alex"), "Second record missing")
        check_generated(initial_rows[1][2])
        print("PASS  Add, empty/duplicate errors, hidden listings, two searches, generation, and XOR")

        out = run(args.dosbox, directory, [
            MASTER, "5", "99", "5", "1", "bad-key", "5", "1", MASTER, "",
            "7", "2", "PORTAL.EXAMPLE", "ALEX", "7", "2", "MAIL.EXAMPLE", "Alex",
            "Other", "changed", "m", "abc12345", "8", "1", "n", "8", "1", "y", "4",
            "10", "n", "4", "10", "y", "4", "12", "11", "y", "bad-key", "11", "y", MASTER,
            "4", "13", "n", "13", "y", "4", "9", "0",
        ])
        expect(out, "Invalid entry number", "Incorrect master password", "Duplicate website",
               f"Password: {ENTRY_PASSWORD}", "Entry updated", "Strength: Fair", "Entry deleted",
               "Encrypted vault loaded", "Encrypted copy written", "All entries cleared",
               "The vault has no entries", "Encrypted copy imported")
        check(out.count(f"Password: {ENTRY_PASSWORD}") == 1, "Reveal did not require confirmation")
        check(out.count("Entry #1\n  Website : MAIL.EXAMPLE") == 2, "Delete or cancel did not preserve order")
        check(decode(export.read_bytes()) == initial_rows == decode(vault.read_bytes()), "Round-trip changed data")
        print("PASS  Restart, authenticated reveal, edit, delete, load/cancel, clear, export, and import")

        out = run(args.dosbox, directory, [MASTER, "11", "y", MASTER, "0", "n", "4", "0", "y"])
        expect(out, "All entries cleared", "Exit and discard unsaved changes", "Cancelled",
               "The vault has no entries")
        check(decode(vault.read_bytes()) == initial_rows, "Discard changed the saved vault")
        print("PASS  Unsaved changes are only discarded after confirmation")

        exported = export.read_bytes()
        export.write_bytes(exported[:40] + bytes([exported[40] ^ 1]) + exported[41:])
        out = run(args.dosbox, directory, [MASTER, "13", "y", "4", "0"])
        expect(out, "Invalid or damaged encrypted file", "Website : portal.example")
        foreign = Path(temporary) / "foreign"
        create_sandbox(foreign, args.binary)
        another_key = "ForeignKey92!"
        run(args.dosbox, foreign, [another_key, another_key, "12", "0"])
        shutil.copyfile(foreign / "PMEXPORT.DAT", export)
        out = run(args.dosbox, directory, [MASTER, "13", "y", "4", "0"])
        expect(out, "Incorrect master password", "Website : portal.example")
        export.unlink()
        out = run(args.dosbox, directory, [MASTER, "13", "y", "4", "0"])
        expect(out, "Encrypted file was not found", "Website : portal.example")
        check(decode(vault.read_bytes()) == initial_rows, "A rejected import changed the saved vault")
        print("PASS  Damaged, missing, and wrong-key imports leave current entries intact")

        current = vault.read_bytes()
        vault.write_bytes(current[:-1])
        out = run(args.dosbox, directory, [MASTER], expected_status="FAIL")
        expect(out, "Invalid or damaged encrypted file")
        vault.unlink()
        (directory / "VAULT.BAK").write_bytes(current)
        out = run(args.dosbox, directory, [MASTER, "4", "9", "0"])
        expect(out, "Using the backup copy", "Website : portal.example", "Encrypted vault saved")
        check(decode(vault.read_bytes()) == initial_rows, "Backup recovery did not restore the entries")
        temp_block = directory / "VAULT.TMP"
        temp_block.mkdir()
        out = run(args.dosbox, directory, [MASTER, "11", "y", MASTER, "9", "0", "y"])
        expect(out, "DOS file operation failed", "Exit and discard unsaved changes")
        check(decode(vault.read_bytes()) == initial_rows, "A failed save damaged the previous version")
        print("PASS  Truncation detection, interrupted-save recovery, and failed-save preservation")

        edge = Path(temporary) / "capacity"
        create_sandbox(edge, args.binary)
        values = ("w" * 29, "u" * 19, "x" * 19, "c" * 14, "n" * 49)
        inputs = [MASTER, MASTER, "2", "Z" * 30, values[0], values[1], values[3], values[4], "m", values[2]]
        for index in range(2, 21):
            inputs.extend(["2", f"demo{index}.example", "alex", "Work", "", "g"])
        inputs.extend(["2", "9", "0"])
        out = run(args.dosbox, edge, inputs)
        expect(out, "Input too long. Re-enter", "Vault is full (20 entries)", "Strength: Weak")
        rows = decode((edge / "VAULT.DAT").read_bytes())
        check(len(rows) == 20 and rows[0] == values, "Maximum record sizes or capacity failed")
        print("PASS  Fixed field limits, overlong-input retry, weak rating, and 20-entry capacity")
    print("All seven DOSBox verification groups passed.")


if __name__ == "__main__":
    main()
