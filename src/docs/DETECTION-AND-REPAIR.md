# How AmigaVirusScan detects and repairs viruses

This is the technical description: which bytes are read, what is computed from them, in which
order the checks run, and exactly what a repair writes. Everything here is implemented in the
`AmigaVirusScan.Core` library; the command-line program and the window program only call it.

All numbers in an Amiga boot block are big-endian. Offsets are written in hex with a `$` sign,
counted from the start of the boot block.

Contents

1. [The boot block](#1-the-boot-block)
2. [What a boot block virus is](#2-what-a-boot-block-virus-is)
3. [Reading the image](#3-reading-the-image)
4. [The checksum](#4-the-checksum)
5. [Detection, step by step](#5-detection-step-by-step)
6. [Step A: exact compare with the standard boot blocks](#6-step-a-exact-compare-with-the-standard-boot-blocks)
7. [Step B: the database of known boot blocks](#7-step-b-the-database-of-known-boot-blocks)
8. [Step C: what the code does](#8-step-c-what-the-code-does)
9. [Worked example: the SCA virus](#9-worked-example-the-sca-virus)
10. [Damage outside the boot block: Lamer Exterminator](#10-damage-outside-the-boot-block-lamer-exterminator)
11. [Repair](#11-repair)
12. [Viruses in files](#12-viruses-in-files)
13. [What the tool does not do](#13-what-the-tool-does-not-do)
14. [Sources](#14-sources)

## 1. The boot block

An ADF file is the sectors of a floppy one after another, 512 bytes each, sector 0 first. The
boot block is sectors 0 and 1: the first 1024 bytes of the file.

| Offset | Size | Content |
|---|---|---|
| `$000` | 3 | The letters `DOS` on an AmigaDOS disk |
| `$003` | 1 | File system flags. Bit 0: Fast File System. Bit 1: international characters. Bit 2: directory cache. So 0 = OFS, 1 = FFS, 2 = OFS international, 3 = FFS international, 4 = OFS directory cache, 5 = FFS directory cache |
| `$004` | 4 | Checksum over all 1024 bytes |
| `$008` | 4 | Block number of the root block. 880 (`$370`) on a floppy |
| `$00C` | 1012 | 68000 machine code |

When a disk is inserted at the boot screen, the Kickstart ROM reads these 1024 bytes. If they
start with `DOS` and the checksum is right, it jumps to offset `$00C`. Nothing else decides
whether the code runs. Two things follow, and the scanner uses both:

- A boot block with a wrong checksum is never run. Code in it cannot start by itself.
- Any code a virus wants run at boot has to be inside these 1024 bytes, with a right checksum.

When the code is entered, register A6 holds the address of exec's base structure (ExecBase). The
standard boot code shows this: its first call is `jsr -96(a6)`, which is exec's `FindResident`.

## 2. What a boot block virus is

A boot block virus is a boot block. It did not attach itself to the old one: it wrote its own
1024 bytes over it. To live and spread it must do two things, and each leaves marks in the code.

**Stay in memory across a reset.** The user resets, puts in another disk, and the virus must
still be there. Exec honours a handful of fields in ExecBase during a reset; a virus stores its
own address in one or more of them:

| Field | Offset in ExecBase | When exec uses it |
|---|---|---|
| ColdCapture | `$2A` | very early in a reset |
| CoolCapture | `$2E` | later in a reset, before the system modules start |
| WarmCapture | `$32` | at the end of a reset |
| KickMemPtr | `$222` | memory to keep allocated across the reset |
| KickTagPtr | `$226` | modules to start again after the reset |
| KickCheckSum | `$22A` | checksum over the two fields above; they are ignored when it is wrong |

The offsets follow from the structure in the system header `exec/execbase.h`: a `struct Library`
is 34 bytes, then `SoftVer` (2) and `LowMemChkSum` (2) and `ChkBase` (4, at 38) put `ColdCapture`
at 42 = `$2A`; adding up the rest of the structure (16 interrupt vectors of 12 bytes, eight lists
of 14 bytes, five soft interrupt lists of 16 bytes, and the fields between) puts `KickMemPtr` at
546 = `$222`.

**Write itself onto the next disk.** Two ways are common:

- Replace the address of exec's `DoIO`. Every library has a jump table below its base: entries
  of six bytes, a `JMP` opcode word followed by a 32-bit address. `DoIO` is the entry at -456,
  so its address is at -454 (`$FE3A` as a 16-bit displacement). A virus that puts its own address
  there sees every disk read and write in the system, and can add a write of its own.
- Send its own command to `trackdisk.device`. The command number goes in the `io_Command` field
  of the I/O request, at offset `$1C`. Command 3 is WRITE, command 11 is FORMAT (which on a floppy
  writes whole tracks).

## 3. Reading the image

`AdfImage.Load` reads the whole file into memory and decides what it is from its content, never
from its name:

| Test | Result |
|---|---|
| File larger than 3,604,480 bytes (twice a high density disk) | refused, not a floppy image |
| First four bytes `DMS!` | a packed floppy: unpacked in memory by RetroIO, which compares every cylinder with its checksums. When a cylinder is missing or damaged, only the boot block is judged |
| First two bytes `1F 8B` | gzip: unpacked in memory (stops with an error past 3,604,480 bytes) |
| First eight bytes `UAE--ADF` or `UAE-1ADF` | an extended ADF, for copy-protected disks: see below |
| Fewer than 1024 bytes | refused |
| 901,120 bytes | double density floppy (80 cylinders x 2 sides x 11 sectors x 512) |
| 1,802,240 bytes | high density floppy (22 sectors per track) |
| Any other size of 1024 bytes or more | scanned, with a note that the size is not a standard floppy |

An *extended ADF* does not start with the boot block. It has a table of tracks, and each track is either plain
sectors or the raw bits as they lie on the disk. In the older form, `UAE--ADF`, the table has 160 entries of two
words: the sync word (0 means plain sectors) and the length in bytes. In `UAE-1ADF` a word gives the number of
tracks, and each entry is twelve bytes: the type (0 plain, 1 raw), the room in bytes and the length in bits.
`ExtendedAdf` takes the plain tracks as they are and has RetroIO decode the raw ones. If the first track can be
read, the boot block is checked like any other. The files are checked only when every track is in the Amiga's
normal format. The image is never changed.

Opening a file is retried every 20 ms for up to 2 seconds when the system says that another
program holds it: error 32 or 33 on Windows, 11 on Linux, 35 on a Mac. A file that was just copied or written is
often held for a moment by the PC's own virus scanner. After 2 seconds the original error is
passed on unchanged.

## 4. The checksum

The ROM adds up all 256 big-endian 32-bit words of the boot block. Each time the addition
overflows 32 bits, the carry is added back in as 1. The total must be `$FFFFFFFF`.

```text
sum = 0
for each of the 256 words w, in order:
    next = (sum + w) mod 2^32
    if next < sum:            # the addition overflowed
        next = next + 1
    sum = next
valid  <=>  sum == $FFFFFFFF
```

To compute the value for offset `$004`, the same sum is run with the checksum field left out, and
the result is complemented (`BootBlock.ComputeChecksum`). Check values, from Commodore's standard
boot blocks:

| Boot block | Flags byte | Checksum |
|---|---|---|
| Kickstart 1.x standard | 0 | `$C0200F19` |
| Kickstart 2.x standard | 0 | `$E33D0E73` |
| Kickstart 2.x standard | 1 | `$E33D0E72` |
| Kickstart 2.x standard | 3 | `$E33D0E70` |
| Kickstart 2.x standard | 5 | `$E33D0E6E` |

## 5. Detection, step by step

`BootBlockScanner.Scan` runs these checks in order. The first one that applies decides the
verdict.

| # | Check | Verdict |
|---|---|---|
| 1 | The code area equals one of Commodore's two standard boot codes byte for byte, with only zero bytes after it, and the checksum is right | **Clean** |
| 1b | As 1, but the checksum is wrong | **Not bootable** |
| 2 | Every byte from `$00C` to the end is zero | **Not bootable** (no boot code) |
| 3 | The database knows the block, class `v` | **Virus** |
| 3b | The database knows the block, any other class | **Known** (harmless) |
| 4 | No `DOS` at the start, or a wrong checksum | **Not bootable** (the ROM will not run it) |
| 5 | The code both survives a reset and can change disks | **Suspicious** |
| 6 | Anything else | **Unknown** boot code |

Notes on the order:

- Step 1 comes first because it is the only check that proves a block harmless: every byte the
  ROM could run has been compared.
- Step 3 comes before step 4 on purpose. A virus whose checksum has been damaged cannot start
  from that disk, but it is still reported as a virus so that it is removed.
- Step 5 only runs on blocks the database does not know. A known utility that behaves like a
  virus (many virus killers do) is reported under its name by step 3b.

Separately from the verdict, every block of the image is checked for Lamer Exterminator damage
(section 10).

## 6. Step A: exact compare with the standard boot blocks

There are two standard boot codes. `StandardBootBlocks.Identify` requires `DOS` at the start,
the exact code from `$00C`, and zero in every byte after the code. The flags byte, the checksum
field and the root block field are not compared: none of them is code.

Kickstart 1.x (37 bytes, `$00C`..`$030`):

```text
00C  43FA 0018        lea     $026(pc),a1       ; "dos.library"
010  4EAE FFA0        jsr     -96(a6)           ; exec FindResident
014  4A80             tst.l   d0
016  670A             beq.s   $022              ; not found
018  2040             movea.l d0,a0
01A  2068 0016        movea.l 22(a0),a0         ; the resident's init address
01E  7000             moveq   #0,d0             ; success
020  4E75             rts
022  70FF             moveq   #-1,d0            ; failure
024  60FA             bra.s   $020
026  "dos.library"
```

Kickstart 2.0 and later (81 bytes, `$00C`..`$05C`):

```text
00C  43FA 003E        lea     $04C(pc),a1       ; "expansion.library"
010  7025             moveq   #37,d0
012  4EAE FDD8        jsr     -552(a6)          ; exec OpenLibrary, version 37
016  4A80             tst.l   d0
018  670C             beq.s   $026              ; fails on Kickstart 1.x: skip
01A  2240             movea.l d0,a1
01C  08E9 0006 0022   bset    #6,34(a1)         ; set a flag bit in expansion.library
022  4EAE FE62        jsr     -414(a6)          ; exec CloseLibrary
026  43FA 0018        lea     $040(pc),a1       ; "dos.library"
02A  4EAE FFA0        jsr     -96(a6)           ; exec FindResident
02E  4A80             tst.l   d0
030  670A             beq.s   $03C              ; not found
032  2040             movea.l d0,a0
034  2068 0016        movea.l 22(a0),a0         ; the resident's init address
038  7000             moveq   #0,d0             ; success
03A  4E75             rts
03C  70FF             moveq   #-1,d0            ; failure
03E  4E75             rts
040  "dos.library", 0, "expansion.library"
```

Because the open of expansion.library version 37 simply fails on Kickstart 1.x and the code then
carries on, a 2.x boot block also boots on Kickstart 1.x.

## 7. Step B: the database of known boot blocks

The library carries the database of the program Amiga Bootblock Reader 6.0 (Jason and Jordan
Smith) as three embedded files. `BootBlockDatabase` reads them and matches the way that program
does, in the same order.

| File | Records | Of class `v` (virus) | How a record recognises a block |
|---|---|---|---|
| `brainfile.xml` | 2,764 | 223 | by CRC-32 (one or several), by seven (offset, value) pairs, or both |
| `searchbrain.xml` | 314 | 129 | by a run of bytes found anywhere in the block |
| `catlist.xml` | 30 classes | | class code to class name (`v` = Virus, `u` = Utility, `bl` = Boot loader, ...) |

### 7.1 CRC-32

1. Copy the 1024 bytes.
2. Set byte `$003` (the file system flags) to 0 in the copy.
3. Recompute the boot checksum (section 4) and store it at `$004` in the copy.
4. Take the common CRC-32 of the copy (polynomial `$EDB88320` reflected, start value and final
   XOR `$FFFFFFFF`; the CRC of the text `123456789` is `$CBF43926`).
5. Look the value up. A record may list several CRCs separated by commas, written in hex without
   leading zeros.

Steps 2 and 3 make one record match the same boot code whether it sits on an OFS or an FFS disk,
and whether or not the stored checksum was right.

### 7.2 Byte sequence

Each record of `searchbrain.xml` holds a base64 string. Decoded, it is a run of bytes (often a
text the boot block shows, sometimes code). The block matches when the run occurs anywhere in
the unchanged 1024 bytes. Records are tried in file order and the first hit wins.

### 7.3 Seven pairs

A record's `Recog` field holds fourteen decimal numbers: offset, value, seven times. Offsets
count from 0. All seven bytes must be equal. A record that contains the pair (0, 0) is switched
off. Seven records in the file hold a damaged field (a single quote character) and take no part
in pair matching.

### 7.4 Second pass for Lamer Exterminator clones

Lamer Exterminator scrambles most of its boot block with a one-byte XOR key, so clones that
differ only in their text look alike until decoded. When the name found is exactly
`Lamer Exterminator 9 Virus` or `Lamer Exterminator 5 Virus`:

1. Take the key byte from offset `$3FC` (1020) for version 9, or `$3FD` (1021) for version 5.
2. XOR every byte from offset 7 to the end with the key. Offsets 0 to 6 stay as they are.
3. Run the byte sequence search (7.2) on the decoded block. A hit names the exact clone.

### 7.5 Measured coverage

Run over the 3,564 sample boot blocks that Amiga Bootblock Reader ships (its `Bootblocks` folder,
1024 bytes each), this matching names 3,386. By method: 2,538 by CRC-32, 451 by byte sequence,
397 by seven pairs. 383 of the samples come out as class `v`.

### 7.6 Compared with X-Copy's virus check

The disk copier X-Copy had a virus check of its own, and the source of its September 1992 version
is public. In `xcop.s`, the routine `VirusCheck` reads track 0 of the source disk and walks through
a table of 91 signatures. Each is an offset and four bytes; the first signature whose four bytes
stand at its offset names the virus. The checksum, the `DOS` letters and the code around the four
bytes are not looked at. X-Copy then showed the boot block as text and offered to kill the virus
or to continue, because, as its notes say, a harmless boot block can be taken for a virus.

The same 91 signatures, run over the same 3,564 samples:

| | X-Copy, 91 signatures |
|---|---|
| Finds, of the 383 samples of class `v` | 202 |
| Reports a virus in a boot block the database lists as harmless | 38 |
| Reports a virus in a sample AmigaVirusScan calls Unknown | 1 (a utility disk's own boot code) |
| Reports a virus in a boot block with a wrong checksum, which the ROM does not run | 3 |

The 38 are mostly virus killers and boot programs. This is why AmigaVirusScan does not use the
list: four bytes are too few to tell a virus from its killer, and the list adds no virus that can
start. The comparison favours the database, which was made from these samples.

The first signature, for SCA and its copies, expects `2B 79 00 07` at `$CA`. The SCA, LSD, AEK and
DAG samples have `2D 79 00 07` there, so it never matches them. X-Copy still finds all four through
a later signature, the letters `CHW!` at offset 8, and calls them "SCA Strain".

X-Copy could also write a boot block of its own, which shows "NO VIRUS ON BOOTBLOCK!" or, in the
German version, "KEIN VIRUS AUF BOOTBLOCK!". It is harmless, and the database knows many versions
of it.

## 8. Step C: what the code does

`BootCodeAnalyzer` searches the code for the instructions from section 2. It is a pattern search
over the machine code, not an emulation.

The block is walked from `$00C` in steps of two bytes (68000 instructions start on even
addresses). Each 16-bit word is examined as a possible opcode:

**MOVE to "displacement(An)".** A MOVE opcode is laid out as

```text
 15 14 13 12 | 11 10 9 | 8 7 6 | 5 4 3 | 2 1 0
  0  0  size |  dest   | dest  | src   | src
             |  reg    | mode  | mode  | reg
```

with size `10` for a 32-bit move (top four bits `0010`) and `11` for a 16-bit move (`0011`). A
destination mode of `101` means "16-bit displacement(address register)". The destination's
displacement word comes after the source's extension words, so their number is worked out from
the source mode:

| Source mode | Meaning | Extension words |
|---|---|---|
| 0..4 | Dn, An, (An), (An)+, -(An) | 0 |
| 5, 6 | d16(An), d8(An,Xn) | 1 |
| 7, reg 0 | absolute short | 1 |
| 7, reg 1 | absolute long | 2 |
| 7, reg 2, 3 | d16(PC), d8(PC,Xn) | 1 |
| 7, reg 4 | immediate | 2 for a 32-bit move, 1 for a 16-bit move |

The displacement is then compared:

| Instruction form | Displacement | Finding |
|---|---|---|
| 32-bit move | `$002A` | sets ColdCapture |
| 32-bit move | `$002E` | sets CoolCapture |
| 32-bit move | `$0032` | sets WarmCapture |
| 32-bit move | `$0222` | sets KickMemPtr |
| 32-bit move | `$0226` | sets KickTagPtr |
| 32-bit move | `$022A` | sets KickCheckSum |
| 32-bit move | `$FE3A` (-454) | overwrites the DoIO address |
| 32-bit move | negative, distance d with 4 <= d <= 1000 and (d - 4) divisible by 6 | overwrites another library routine's address |
| 16-bit move, immediate source | `$001C`, immediate 3 or `$8003` | sets up a disk WRITE |
| 16-bit move, immediate source | `$001C`, immediate 11 or `$800B` | sets up a disk FORMAT |

The base register is not required to be A6: a virus can hold ExecBase in any address register.

**Other opcodes.**

| Bytes | Instruction | Finding |
|---|---|---|
| `42A8`..`42AF` + one of the six reset offsets | `clr.l d16(An)` | clears a reset field (what a virus killer does) |
| `4EAE FE5C` | `jsr -420(a6)` | calls SetFunction |
| `4EAE FE38` | `jsr -456(a6)` | calls DoIO (normal for a loader) |
| `4EAE FD9C` | `jsr -612(a6)` | calls SumKickData |

**The rule.**

- *Survives a reset* = sets CoolCapture, KickMemPtr, KickTagPtr or KickCheckSum.
- *Can change disks* = overwrites the DoIO address, or sets up a disk WRITE or FORMAT.
- *Suspicious* = both.

All other findings are listed for the user but do not count.

**Why this rule.** Each finding was counted in the 3,564 samples, split by the class the
database gives them (383 viruses, 3,003 other boot blocks):

| Finding | In viruses | In others |
|---|---|---|
| Sets CoolCapture | 49.3% | 5.1% |
| Sets KickTagPtr | 30.5% | 2.1% |
| Sets KickCheckSum | 31.6% | 2.5% |
| Sets KickMemPtr | 2.9% | 0.6% |
| Sets ColdCapture | 7.6% | 4.3% |
| Sets WarmCapture | 5.2% | 11.6% |
| Overwrites the DoIO address | 55.1% | 2.4% |
| Disk WRITE command | 63.2% | 5.3% |
| Disk FORMAT command | 4.4% | 0.5% |
| Calls DoIO | 37.1% | 32.0% |
| Calls SetFunction | 4.7% | 3.4% |
| **Survives a reset AND can change disks** | **61.1%** (234) | **2.9%** (86) |

ColdCapture and WarmCapture are left out of the rule because they do not separate viruses from
other code: the displacements `$2A` and `$32` are also common offsets in unrelated structures.
Calling DoIO says nothing either; every loader does it.

The 86 other boot blocks the rule flags are 42 utility boot blocks, 41 old anti-virus boot blocks
and 3 boot loaders. The first two kinds do install themselves across resets and hook disk
access, the same as a virus. The rule misses 149 of the 383 viruses,
and 57 of those show none of the findings that point to a virus; they are caught by the database
only. That is why the verdict for
this step is *Suspicious*, with the findings and their offsets shown, and never a virus name.

## 9. Worked example: the SCA virus

The SCA virus (1987) is the textbook case. These lines are from its boot block; the offsets on
the left are the ones the scanner reports.

```text
00C  41FA FFF2             lea     $000(pc),a0        ; a0 = start of this boot block
010  43F9 0007 EC00        lea     $7EC00,a1          ; a1 = a fixed address high in memory
016  303C 0100             move.w  #$100,d0
01A  22D8                  move.l  (a0)+,(a1)+        ; copy itself there
01C  51C8 FFFC             dbf     d0,$01A
020  4EB9 0007 EC88        jsr     $7EC88             ; continue in the copy
  ...
04E  42AE 002E             clr.l   $2E(a6)            ; FINDING: clears a reset field
  ...
074  B1EE FE3A             cmpa.l  -454(a6),a0        ; is DoIO already ours?
078  670C                  beq.s   $086
07A  23EE FE3A 0007 EFDE   move.l  -454(a6),$7EFDE    ; keep the real DoIO address
082  2D48 FE3A             move.l  a0,-454(a6)        ; FINDING: overwrites the DoIO address
086  4E75                  rts
088  2D7C 0007 EC3E 002E   move.l  #$7EC3E,$2E(a6)    ; FINDING: sets CoolCapture
  ...
0A4  0CA9 0000 0400 0024   cmpi.l  #$400,$24(a1)      ; in its DoIO: a 1024-byte transfer?
  ...
12E  4EAE FE38             jsr     -456(a6)           ; FINDING: calls DoIO
134  ...                                              ; FINDING: sets up a disk WRITE
```

How each instruction is found:

- At `$082` the word is `$2D48` = `0010 110 101 001 000`: a 32-bit move, destination register 6
  (A6), destination mode 5, source mode 1 (An), source register 0 (A0). Source mode 1 has no
  extension words, so the displacement is the next word, `$FE3A` = -454: the DoIO address.
- At `$088` the word is `$2D7C` = `0010 110 101 111 100`: the same destination form, source mode
  7 register 4 (immediate). A 32-bit immediate takes two extension words (`0007 EC3E`), so the
  displacement is the word after them, `$002E`: CoolCapture.

CoolCapture gives "survives a reset"; the DoIO overwrite and the WRITE command give "can change
disks". If the database did not know SCA by name, the verdict would be *Suspicious* on these
findings alone. It does know it: the record `SCA Virus` in `searchbrain.xml` matches by a run of
bytes, so the verdict is *Virus*.

## 10. Damage outside the boot block: Lamer Exterminator

Lamer Exterminator does more than spread: now and then it overwrites a block of the disk with its
name repeated end to end. The scanner looks at the first 16 bytes of every block from block 2 on
and lists the blocks that start with one of these three texts:

```text
Lamer!Lamer!Lame
LAMER!LAMER!LAME
LAMER!!!LAMER!!!
```

The content of a listed block is gone; nothing on the disk holds a copy. The list tells the user
which files to distrust. It does not change the verdict.

## 11. Repair

This section is about the boot block; repairing files is in [section 12.6](#126-repairing-files).

A repair replaces the boot block. Only bytes 0..1023 of the image file change; no other byte is
written. Three things can be written:

| Action | What is written | Result |
|---|---|---|
| Install standard (default) | `DOS` + flags, checksum, root block 880, one of the two standard codes, zero to the end | the disk boots into AmigaDOS and runs its startup-sequence |
| Clear | `DOS` + flags, zero in all other 1020 bytes | the disk no longer boots; AmigaDOS reads it as before |
| From file | the 1024 bytes of a file the user names | whatever that boot block does |

The steps of `BootBlockRepairer.Repair`, in order:

1. **Refuse a compressed image.** Only plain ADF files are changed.
2. **Pick the file system flags.** The flags byte tells AmigaDOS how to read the whole disk, so
   it is taken from the present boot block (byte `$003`), or from the user when given. If the
   present block does not start with `DOS`, or its flags byte is above 7, the repair stops with a
   message and writes nothing: a guessed flags byte could make a good disk unreadable.
3. **Pick the boot code** (install only). Unless the user chose one: flags 0 gets the Kickstart
   1.x code, any other flags value gets the 2.x code. An Old File System floppy is what Kickstart
   1.x made, and its `Install` command wrote the 1.x code; the other file systems need Kickstart
   2.0 or later in any case.
4. **Build the new 1024 bytes in memory**, checksum included (section 4). For *Clear* the
   checksum field is left zero on purpose: the wrap-around sum of the block is then just the word
   `DOS` + flags, not `$FFFFFFFF`, so the ROM refuses to run it.
5. **Save the old boot block** beside the image as `<image name>.bootblock.bak` (1024 bytes). The
   file is created with "must not exist"; if the name is taken, `.1`, `.2`, ... is added. An
   earlier backup is never overwritten. The backup can be put back with the *From file* action.
6. **Write.** The image file is opened for exclusive access. If its size differs from when it was
   read, nothing is written. The 1024 bytes are written at offset 0 and flushed to disk.
7. **Verify.** The first 1024 bytes are read back from the file and compared with what was meant
   to be written. A difference is an error, not a repair.

After a repair the programs scan the file again and show the new verdict.

### What a repair gives back, and what it cannot

- **A normal AmigaDOS disk** (Workbench, a utility disk, anything started by its
  startup-sequence) is fully restored. A standard boot block is what it had before the virus.
- **A disk that had its own boot code** (many games and demos load themselves from the boot
  block) lost that code when the virus wrote itself over it. The repair removes the virus, but
  the original loader is no longer anywhere on the disk. It has to come from a clean copy of the
  same disk: extract its boot block and write it with *From file*.
- **Blocks destroyed by Lamer Exterminator** stay destroyed.

By default only boot blocks with the verdict *Virus* or *Suspicious* are replaced. A boot block
that is merely unknown is most likely a game's own loader, and replacing it would break the disk.

## 12. Viruses in files

A virus in a file is found by `xvs.library`, the library that Amiga virus killers call for the same
job. It is Amiga machine code, 68 KB, and AmigaVirusScan runs it as it is. No virus signature
for files is in AmigaVirusScan itself.

### 12.1 Getting the library

`XvsPackage` downloads `util/virus/xvslibrary.lha` (version 33.49, 103,129 bytes) from Aminet and
accepts it only when its SHA-256 is

```text
7642b238e8df256e3519a909682f43b607e61df383e04766b660b773713b2c0a
```

The archive is kept complete and unchanged in the data folder. RetroIO's LhA reader takes the
library out of it in memory at each start.

### 12.2 Reading the disk

RetroIO reads the floppy, hard disk or archive, opened for reading only.

- A file is read as an **LhA archive** when the name of a packing method stands at byte 2, such as `-lh5-`, and as an
  **LZX archive** when it starts with `LZX`. RetroIO unpacks each file in memory and compares it with the checksum in
  the archive: a CRC-16 in LhA, a CRC-32 in LZX.
- Otherwise it is read as a **floppy** when it is at most 84 cylinders of high density (1,892,352 bytes), is
  not called `.hdf`, and does not start with `RDSK`, the mark of a hard disk's partition table. The
  usual size, 901,120 bytes, is not required: floppies copied with 81 or 82 cylinders exist, and
  images with a stray byte at the end.
- Anything else is tried as a **hard disk**: with a partition table, or one partition filling the file.

`FileScanner` goes through every folder. Links are skipped, as the file they lead to is met by its own
name. A file that cannot be read is written down with the reason, and the rest is still checked.

**Files scrambled by the Saddam virus.** While this virus is active it scrambles data blocks of the Old
File System and unscrambles them when a program reads them. Without the virus the blocks look
damaged. In a scrambled block:

- the first long word, normally 8, is the text `IRAK`;
- every other long word is combined by exclusive or with the place of the block on the disk in
  bytes: the block number times 512.

The checksum inside the block is that of the original. `SaddamScrambling` undoes the steps in a
copy in memory and keeps a block only when all its long words then add up to 0, as they do in every
good block. A file that cannot be read from the disk is then read from that copy, checked, and
reported as scrambled. This is done for
floppies only, because the virus scrambles nothing else: it puts itself in front of `trackdisk.device`, the driver of the
floppy drives, and looks for the main folder at byte 450,560 (`$6E000`), where only a floppy has it.

**Files packed by PowerPacker.** A file that starts with `PP20` is unpacked in memory and both are checked, the packed file and what
was in it. What was in it can be an archive or a disk image too. The format has no checksum: a file that does not come out right to
the last bit is counted as packed and not opened. An infected one is named and not repaired.

**Files packed by Rob Northen's program.** Such a file starts with `RNC` and the number of its method, 1 or 2. It is
treated in the same way. The format has a checksum of the packed data and one of what comes out, and both are checked. The first
versions of the program wrote both methods without them. That old form is read too; there damage is only seen when the packed data makes
no sense. A file that does not come out right is counted as packed and not opened.

**Damaged files.** In the Old File System every data block has the number of the file it belongs to, and its place in that file. When
a block of a file belongs to another one or stands in the wrong place, the file is checked as it is and reported as damaged. The
Fast File System has no such numbers, so there it cannot be seen.

**Archives and disk images among the files.** A file that starts like an LhA or LZX archive is opened, and so is one with the
size of a floppy: 80 to 84 whole cylinders of double density, or 1,802,240 bytes. The size decides, because
installed games call their floppies `Disk.1` and the like. The boot block of such an image is judged as in the
sections before; a virus there is reported as an infected file with the name of the image. Then the files inside are
checked, up to five deep. None of this is repaired: a repair would have to pack the archive again.

An archive that is damaged is checked up to the damaged place, and the report says after which file that is.

Two files in one folder can have the same name on a damaged or badly written disk. An Amiga opens the first of
them for both, so the second is never seen there. Here both are read and checked; the second is shown with the number of
the block it starts at, `Notes{882}`.

A folder can have a damaged place in it. The files that are still reached are checked, and the report says that not every
file of this folder is known, with the number of the damaged block.

### 12.3 Running the library

`AmigaMachine` is a 68020 processor with 64 MB of memory and a small part of AmigaOS. There is no
Kickstart ROM.

1. The program file is loaded as AmigaDOS does it: the code goes to `$20000`, and each address
   named in the file's list of relocations is corrected by that much.
2. The library's start routine is run. It asks exec to build its jump table (`MakeLibrary`).
3. The library's own self test is called (`xvsSelfTest`, offset -30). If it does not pass, the library
   is not used.
4. For each file, the content is laid in memory and `xvsCheckFile` (offset -96) is called. It answers
   with a kind and a name.

On an Amiga, a system call is a jump to an address just below a library's base. Here nothing is
loaded below `$20000`, so an instruction address down there means a system call. `AmigaMachine`
carries it out and continues at the return address on the stack. These are provided:

| Library | Calls |
|---|---|
| exec | `MakeLibrary`, `AddLibrary`, `OpenLibrary`, `OldOpenLibrary`, `CloseLibrary`, `FindResident`, `FindName`, `FindTask`, `AllocMem`, `FreeMem`, `AddTail`, `Forbid`, `Permit`, `OpenDevice`, `CloseDevice`, `SendIO`, `CacheClearU`, `CacheClearE` |
| others | can be opened, but have no calls |

Any other call stops the run with an error that names it. So do an illegal instruction, an address
outside the memory, and a run of more than 400 million instructions. The file is then listed as not
checked, and the library is started afresh for the next one.

The answer of `xvsCheckFile`:

| Kind | Meaning | Counted as |
|---|---|---|
| 1 | empty | no virus |
| 2 | data | no virus |
| 3 | program | no virus |
| 4 | data virus: in a file that is not a program | **virus** |
| 5 | file virus: the whole program is the virus, or a trojan | **virus** |
| 6 | link virus: attached to a program | **virus** |

### 12.4 The library and the boot block

The library knows boot block viruses too. It is asked about every boot block that section 5 did not
call a virus. Its answer is printed as a remark and does not change the verdict, because it also names
boot blocks of virus killers, for example those of the System-Z Virus Protector.

### 12.5 Measured

- The library lists 883 names: 379 boot block, 382 file, 107 link and 15 data viruses.
- The harmless EICAR test file is reported, from a floppy image as well.
- A collection of 1,219 floppy images: 857 have an AmigaDOS file system, with 32,775 files that could
  be read. 126 files and places in folders could not: their blocks are damaged, or do not fit the size of the file. It
  took ten seconds. 51 files have blocks of another file in them, or blocks out of place: they are checked, and reported as
  damaged. Ten files on five disks were named: Saddam (five times, posing as
  `l/Disk-Validator`), Butonic (four times, as a file with an invisible name) and BGS9 (once).
- In another collection, nine floppies with the Saddam virus held 115 scrambled files. All of them came
  out right after unscrambling, and no further virus was in them.
- A collection of WHDLoad installs: 5,480 LhA and 4 LZX archives, 6 GB. All of them could be opened, and 423,950 files
  were checked, those in 644 archives and floppy images inside included. One archive had two infected files. 68 entries in
  32 archives could not be read, because their floppy image is damaged. For the 5,138 LhA archives with nothing to open
  inside, the number of files was compared with the headers in the archive: it was the same for all, apart from one empty
  folder with a comment. 40,499 of the files are packed by PowerPacker or, most of them, by Rob Northen's program. What was in them was checked, and no
  virus was found in it. Another 4,819 stay closed: 2,786 are packed by Imploder, 951 by XPK, 626 have a password of PowerPacker, and
  the other 456 do not come out right. 393 of those belong to the games Push Over, Hero Quest 2 and Walker: what comes out has another
  checksum than the file says, and another unpacker refuses them too.
- The reader of the floppies was compared with another one, amitools 0.11.0, on 1,432 images. 58,824 files have the same
  contents in both, and none has different contents. Another 48 are read here and refused by amitools; in most of them a
  data block belongs to another file. Those are checked for viruses and reported as damaged.
- A research collection of Amiga viruses, "Amiga Virus Collection Research" on archive.org
  (`amiga_virus_collection_research.7z`), holds 2,447 files, those inside its `.lha` archives
  included. The library named 1,214 as infected: 633 link, 324 file and 257 data viruses, under 258
  different names. It did not stop on any file.
- What it misses is not known as a share, because the collection does not say which of its files are
  infected. Among those not named are clean originals and tools, but also some whose file names call
  them trojans.

### 12.6 Repairing files

The steps of `FileRepairer`:

1. **Plan.** Every infected file is worked through in memory; nothing is written.
   - *Link virus*: `xvsRepairFile` (offset -102) takes the virus out. The result is checked again, because there
     can be another virus under the first, until the file is clean.
   - A program that AmigaDOS could load before must still be one afterwards. `AmigaProgram` walks its hunks as the
     loader does; if anything is wrong, the file is left as it was.
   - *File virus* and *data virus*: there is nothing to save in the file. It is listed to be deleted, which is
     done only when the user chose that.
2. **Change a copy.** The image is copied to a file beside it, and the changes are made there. Protection bits,
   comment and date of a repaired file stay as they were.
3. **Compare.** Both disks are read, folder by folder. Every changed file must have the content the plan says,
   and every other file must be byte for byte the same. If not, the copy is thrown away.
4. **Swap.** The old image gets the name `<image name>.before-repair.bak` and the copy takes its place. An earlier
   backup is never overwritten. An error before this point leaves the image as it was.

Some viruses change more on the disk than their own file. That is put back too:

| Virus | What it did | What the repair does |
|---|---|---|
| BGS9 | renamed the first program of the start-up script to `A0 A0 A0 20 20 20 A0 20 20 20 A0` (characters that cannot be seen), in `devs` or the main folder, and took its name | deletes the virus and gives the program its name back |
| Butonic 3.00 | put the line `A0 A0 A0 20 9B 41` in front of `s/startup-sequence`, but left the length in the file's header as it was, so the end of the script is cut off for a reader | takes the line out; the whole script is still in its data block on an Old File System disk |
| Saddam | scrambled data blocks (section 12.2) | writes the unscrambled blocks back |

Picked files can also be unscrambled by themselves, from the list of files in the window. Every data block carries
the number of the block with its file's header. The program unscrambles the blocks of one number at a time in memory, and
the number that makes the picked file whole is the right one. Only those blocks are written.

If the start-up script starts a deleted file in another way, the program says that the disk may stop there.
A Saddam file on a hard disk is deleted like any other virus file: there are no scrambled blocks on a hard disk that would
need it.

Renaming and deleting files from the list in the window (`DiskFileChanger`) goes through steps 2 to 4 as well: the renamed
file must have its new name and its old content, a deleted one must be gone, and every other file must be the same. Blocks
that Saddam scrambled stay as they are. The old image gets the name `<image name>.before-change.bak`. The SHA-256 of
the changed image is remembered while the window is open; as long as the image still has it, the next change keeps no
further copy.

Every change is added to the log, `changes.log` (`ChangeLog`), as soon as it is done. The window and the command line write in the same
file, each entry in one piece.

Measured on the collection of section 12.5: of 633 link viruses, 616 were taken out and the file was clean
afterwards. Ten could not be repaired: seven files are cut short and three have a part the library does not know.
Seven had a file virus under the link virus, so they can only be deleted. No program that could be loaded before
the repair was broken by it. On three infected floppies the start-up script and the hidden program came back whole.

Six infected floppies were started in an emulated Amiga 500 with Kickstart 1.3, before and after the repair:

| Floppy | Virus | What it does after the repair |
|---|---|---|
| Battle Chess | Byte Bandit, in the boot block | starts Workbench with the icon of the game, as before |
| Jumping Jack'son | Lamer Exterminator 2, in the boot block | shows its opening pictures, as before |
| Bubble Bobble | BGS9 and Saddam | starts the game up to its title picture, as before |
| Persian Gulf Inferno | Butonic 3.00 and Saddam | shows its boot picture, and its start-up script starts the menu of the game, as before |
| Weird Dreams | Butonic 3.00 and Saddam | shows its opening picture, from the boot block and from the start-up script, as before |
| Lemmings, the second floppy | Lamer Exterminator 2, in the boot block | gives the message of AmigaDOS that the disk cannot be read, as before: it has no AmigaDOS file system |

The boot block of two of them waits for a mouse button before the start-up script runs. For those the script was tried on a copy
with the standard boot block.

## 13. What the tool does not do

- It cannot repair every infected file (section 12.6).
- It does not change archives: an infected file in one is only named.
- It does not unpack files packed in another way than LhA, LZX, DMS, PowerPacker and Rob Northen's program (Imploder, XPK, or with a
  password), nor programs that unpack themselves, so a virus inside one is not found.
  The report says how many such packed files there were. It cannot tell which programs unpack themselves.
- It does not read hard disk partitions with other file systems than AmigaDOS's own (PFS, SFS).
- It does not emulate the boot code. A boot block that hides its behaviour by scrambling itself is
  only caught when the database knows it.
- It does not check the files of an extended ADF with tracks in a game's own format, and does not repair
  extended ADF and DMS files.
- It does not rebuild a game's original boot code after a virus has overwritten it.

## 14. Sources

- `xvs.library` 33.49 by Georg Wittmann, Alex van Niel and Jan Erik Olausen,
  <https://aminet.net/package/util/virus/xvslibrary>: its developer files give the call offsets and
  structures. Freeware for non-commercial use; nothing from it is included here.
- Amiga system headers `dos/doshunks.h` and `exec/resident.h`, and the function list of
  exec.library: the program file layout and the system calls of section 12.
- AmigaOS documentation wiki, "Amiga Floppy Boot Process and Physical Layout": the boot block
  header, the entry point at offset 12, the checksum rule.
- WinUAE source, `disk.cpp`: the tables `bootblock_ofs` and `bootblock_ffs` (the two standard
  boot blocks with their checksums), the checksum loop, and the extended ADF markers.
- Amiga system headers: `exec/execbase.h` (the ExecBase structure), and the exec library offset
  table (`FindResident` -96, `SetFunction` -420, `DoIO` -456).
- Amiga Bootblock Reader 6.0 by Jason and Jordan Smith,
  <https://github.com/jasonthesmith79/AmigaBootBlockReader>: the database files, the matching
  rules (its `Main.vb`), the standard boot block files and the sample boot blocks used for the
  measurements.
- adfchk by A. Eibach, <https://github.com/bjrke/adfchk>: the three Lamer Exterminator fill texts
  (`adfvdata.h`).
- Virus Help Team Denmark, Amiga Virus Encyclopedia, <https://www.vht-dk.dk/amiga/>: descriptions
  of the individual viruses; the database notes link to its pages.
- X-Copy Pro, September 1992, source code published in 2011 by Anguilla Software International,
  <https://www.kryoflux.com/download/xcopypro_source_2011.zip>: `xcop.s` (the virus check and its
  signature table) and `WHATS_NEW.DOC`. Its licence does not allow it to be part of other
  products; nothing from it is included here.
