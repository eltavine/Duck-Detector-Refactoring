#!/usr/bin/env python3
"""Seal allocated executable section bytes in the linked Android ELF, before stripping."""
import argparse
from pathlib import Path
import struct
import zlib

MAGIC = 0x44435243
RECORD = ".duck_text_crc"
MAX_RANGES = 16
RECORD_SIZE = 16 + MAX_RANGES * 8


def seal(path: Path, verify: bool = False) -> None:
    data = bytearray(path.read_bytes())
    if data[:4] != b"\x7fELF" or data[5] != 1 or data[4] not in (1, 2):
        raise ValueError("Expected little-endian ELF32 or ELF64")
    wide = data[4] == 2
    eh = struct.unpack_from("<HHIQQQIHHHHHH" if wide else "<HHIIIIIHHHHHH", data, 16)
    phoff, shoff, phentsz, phnum, shentsz, shnum, shstr = (
        eh[4], eh[5], eh[8], eh[9], eh[10], eh[11], eh[12])
    if not phnum or not shnum or shstr >= shnum:
        raise ValueError("Missing ELF headers")
    def section(index):
        fields = struct.unpack_from("<IIQQQQIIQQ" if wide else "<IIIIIIIIII",
                                    data, shoff + index * shentsz)
        return fields[0], fields[2], fields[3], fields[4], fields[5]
    _, _, _, stroff, strlen = section(shstr)
    names = data[stroff:stroff + strlen]
    records = [(off, size) for name, _, _, off, size in map(section, range(shnum))
               if names[name:].split(b"\0", 1)[0] == RECORD.encode()]
    if len(records) != 1 or records[0][1] != RECORD_SIZE:
        raise ValueError("Missing or invalid checksum record")
    offset, size = records[0]
    if offset + size > len(data):
        raise ValueError("Checksum record outside ELF")
    magic, _, _, _ = struct.unpack_from("<IIII", data, offset)
    if magic != MAGIC:
        raise ValueError("Invalid checksum magic")
    loads = []
    for i in range(phnum):
        ph = struct.unpack_from("<IIQQQQQQ" if wide else "<IIIIIIII",
                                data, phoff + i * phentsz)
        kind, flags, start, vaddr, filesz = (ph[0], ph[1], ph[2], ph[3], ph[5]) if wide else (
            ph[0], ph[6], ph[1], ph[2], ph[4])
        if kind == 1 and flags & 1:
            loads.append((start, vaddr, filesz))
    crc = total = 0
    ranges = []
    for _, flags, addr, start, filesz in sorted(map(section, range(shnum)), key=lambda x: x[2]):
        if flags & 6 != 6 or not filesz:
            continue
        if (start + filesz > len(data) or start < offset + size and offset < start + filesz
                or addr + filesz > 0xffffffff or not any(
                    addr >= vaddr and addr - vaddr == start - off and
                    addr - vaddr + filesz <= length for off, vaddr, length in loads)):
            raise ValueError("Invalid executable section")
        crc = zlib.crc32(data[start:start + filesz], crc)
        total += filesz
        ranges.append((addr, filesz))
    segments = len(ranges)
    if not total or total > 0xffffffff or not 0 < segments <= MAX_RANGES:
        raise ValueError("Invalid executable ranges")
    record = struct.pack("<IIII", MAGIC, crc, total, segments)
    record += b"".join(struct.pack("<II", *pair) for pair in ranges)
    record += bytes(RECORD_SIZE - len(record))
    if verify:
        if data[offset:offset + size] != record:
            raise ValueError("Executable checksum mismatch")
    else:
        with path.open("r+b") as stream:
            stream.seek(offset)
            stream.write(record)
    print(f"{path.name}: CRC32={crc:08x}, bytes={total}, segments={segments}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    seal(args.elf, args.verify)
