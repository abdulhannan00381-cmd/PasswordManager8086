# D4 Password Manager

A semester 3 Computer Organization and Assembly Language project. `PWMGR.ASM` is the complete application. It assembles as a 16-bit DOS `.COM` with NASM's `CPU 8086` restriction. The shipped executable was exercised in DOSBox 0.74-3.

| Group member | Roll number |
| --- | --- |
| Abdul Hannan | 70186845 |
| Amina Nadeem | 70189680 |
| Danish Naeem | 70186866 |

## Run the program

Extract the ZIP to a writable directory. Open DOSBox and mount the extracted `PasswordManager8086` directory. Use its actual path in the mount command.

```dos
mount c "C:\path\to\PasswordManager8086"
c:
PWMGR
```

On Linux or macOS, supply the corresponding absolute path to `mount`. `PWMGR.COM` is already assembled. The first launch asks you to set and confirm an 8–32 character master password. It creates an empty `VAULT.DAT` in the mounted directory. The next launch asks you to unlock it.

To rebuild, run NASM from your host terminal in the project directory.

```sh
nasm -f bin -o PWMGR.COM PWMGR.ASM
```

## Google Colab

Upload `D4_Password_Manager_8086.zip` through the Colab Files panel. Run the following in a notebook cell. The verification runner executes the assembled DOS program with scripted console input.

```python
!apt-get -qq update
!apt-get -qq install -y nasm dosbox
!unzip -o /content/D4_Password_Manager_8086.zip -d /content
%cd /content/PasswordManager8086
!nasm -f bin -o PWMGR.COM PWMGR.ASM
!python3 verify.py
!python3 -m pip -q install unicorn==2.1.4
!python3 verify_idle.py
```

Use a local DOSBox window for the live keyboard-driven demo. `Claude_Code_Prompt.md` is ready to paste into Claude Code if that is your coding environment.

## Classroom demo

1. Set a fake master password such as `DemoVault42!`. Pick **2** and add `portal.example`, `alex`, category `Work`, optional notes, and **G** to generate the entry password. The strength meter displays **Strong**.
2. Pick **4** to see the entry with `[hidden]` in the password field. Try adding `PORTAL.EXAMPLE` with `ALEX` to trigger the duplicate check.
3. Pick **5**, enter row `1`, and try a wrong master password. Repeat with the correct one. Press Enter to hide the revealed password.
4. Pick **6**, then **W** and `portal`, or **C** and `work`. Both searches should find the entry. Use **7** to edit it and **9** to save. Exit and reopen `PWMGR` to demonstrate persistence.
5. Pick **12** to export the current entries as `PMEXPORT.DAT`. Clear all with **11**, then use **13** to import the export. Save again if you want the imported entries to persist in the primary vault.
6. At any interactive prompt, leave the keyboard idle for about two minutes. The vault locks and requires the master password. Completed in-memory edits survive the lock. An unfinished input or edit is discarded.

## Implementation choices

| Behavior | Rule |
| --- | --- |
| Capacity | 20 records, each exactly 135 bytes |
| Fields | Website, username, password, and category are required. Notes are optional. |
| Field sizes | 30, 20, 20, 15, and 50 bytes in that order. Each field reserves one byte for its NUL terminator. |
| Duplicate | Website and username must be unique as a pair, using ASCII case-insensitive comparison. |
| Search | ASCII case-insensitive substring on the selected website or category field. |
| Reveal and clear | Both require master password confirmation. Clear also asks for a yes/no confirmation. |
| Generator | 16 printable characters with uppercase, lowercase, digits, and symbols. The meter reports Weak, Fair, or Strong based on length and character classes. |
| Save and load | **9** writes `VAULT.DAT`. **10** reloads it. Exit and Load ask before discarding unsaved changes. |
| Export and import | `PMEXPORT.DAT` uses the same encrypted format and requires the same master password. Confirmed import replaces the in-memory list. |
| Idle lock | Locks after 2,185 BIOS ticks, about two minutes. Keyboard activity resets the timer. Redirected test input skips the interactive timer. |
| Safe exit | Option **0** asks before discarding unsaved changes, then zeros the key, buffers, and records before `INT 21h/4Ch`. An `INT 23h` handler ignores Ctrl-C/Ctrl-Break so they cannot bypass that path. An `INT 24h` handler answers *Fail*, so a critical disk error is reported as a DOS file error instead of aborting the program. DOS restores both vectors on exit. |

Use demo credentials. The required XOR scheme and the timer-seeded generator are educational. They are unsuitable for protecting real passwords. Locking the screen keeps the current session data in RAM so unsaved changes remain available after reauthentication.

## What to defend

| Topic | Where to look | What to explain |
| --- | --- | --- |
| 8086 real-mode memory | `start`, `PasswordEntry`, `rowAddress` | DOS starts the `.COM` at offset `0100h`. The program sets DS and ES to its code segment. `rowAddress` computes `entries + (entryNumber - 1) * 135` with `MUL`. |
| Array manipulation | `commitDraft`, `deleteEntry` | Add and Edit stage an entire record before committing it. Delete shifts the remaining records left with `REP MOVSB` and zeros the final slot. |
| Searching and validation | `equalFolded`, `containsFolded`, `requiredField` | Exact matching checks duplicate pairs. Substring matching walks the selected field byte by byte. Capacity and NUL termination keep input inside each field. |
| XOR and file layout | `xorPayload`, `buildVault`, `decodeVault` | Applying the same XOR stream twice recovers the original bytes. An 8-byte header carries a format tag, nonce, and key check. The encrypted portion contains the count, 135-byte records, and a CRC-16 for corruption detection. A public nonce-derived byte mask keeps zero padding from writing the literal key into the file. |
| DOS calls and flags | `readVaultFile`, `writeVaultFile`, `commitFile` | `INT 21h` opens, reads, writes, closes, deletes, and renames files. Carry signals a DOS error. Save writes a temporary file before replacing the old file, with a backup rename for recovery. |
| BIOS timing and stack | `markActivity`, `checkIdle`, `autoLock` | `INT 1Ah` provides the clock tick count. The timeout restores the top-level stack and requires the master password before reentering the menu. |

One simple XOR example uses the byte `41h` and a key byte `4Bh`. Their XOR is `0Ah`, and `0Ah XOR 4Bh` restores `41h`. The actual file routine XORs a nonce-derived byte as well. Both XOR operations cancel when the same routine is applied twice.

## Verification performed

- `verify.py` passed seven groups in DOSBox, including creation and unlock, generated password composition, hidden listings, search, reveal, edit, delete, clear, save/reload, export/import, and field limits. It also checked wrong keys, duplicate and empty fields, file damage, backup recovery, and preservation after a failed save.
- `verify_idle.py` executed the same `.COM` in Unicorn with controlled BIOS/DOS responses. It verified the exact lock threshold across the BIOS midnight reset, rejection of an incorrect unlock key, and preservation of completed unsaved changes. It also checks that the INT 23h and INT 24h handlers are installed.
- 2026-11-10 rerun on Windows 11 with NASM 3.02, DOSBox 0.74-3, Python 3.12 and Unicorn 2.1.4. Both scripts passed.

```sh
nasm -f bin -o PWMGR.COM PWMGR.ASM
python verify.py --dosbox "C:\Program Files (x86)\DOSBox-0.74-3\DOSBox.exe"
python verify_idle.py
```

Limitation: DOSBox 0.74 cannot inject keystrokes. The two-minute lock is therefore tested in Unicorn with simulated BIOS ticks, not by a person idling at a live DOSBox prompt. DOSBox does not raise Ctrl-C or critical errors as MS-DOS does, so for those handlers the tests confirm installation only. Do one live DOSBox idle-lock run before the demo.

The verification scripts use disposable demo data. They do not modify an existing `VAULT.DAT` beside the executable.
