#!/usr/bin/env python3
"""Assemble a relocation-free fixture and put its text in a Linux ELF executable."""
import pathlib
import struct
import subprocess
import sys
import tempfile

source = pathlib.Path(__file__).with_name("probe.S")
with tempfile.TemporaryDirectory() as tmp:
    obj = pathlib.Path(tmp) / "probe.o"
    subprocess.run(["clang", "--target=aarch64-linux-gnu", "-c", source, "-o", obj], check=True)
    data = obj.read_bytes()

header = struct.unpack_from("<16sHHIQQQIHHHHHH", data)
ident, kind, machine = header[:3]
assert ident[:7] == b"\x7fELF\x02\x01\x01" and (kind, machine) == (1, 183)
offset, size, count, names_index = header[6], header[11], header[12], header[13]
sections = [struct.unpack_from("<IIQQQQIIQQ", data, offset + i * size) for i in range(count)]
assert not any(section[1] in (4, 9) for section in sections), "unexpected relocations"
names = data[sections[names_index][4]:][:sections[names_index][5]]
text = next(section for section in sections if names[section[0]:].startswith(b".text\0"))
code = data[text[4]:][:text[5]]

base, code_offset = 0x400000, 120
length = code_offset + len(code)
output = pathlib.Path(sys.argv[1])
with output.open("xb") as elf:
    elf.write(struct.pack("<16sHHIQQQIHHHHHH", ident, 2, 183, 1, base + code_offset,
                          64, 0, 0, 64, 56, 1, 0, 0, 0))
    elf.write(struct.pack("<IIQQQQQQ", 1, 5, 0, base, base, length, length, 65536))
    elf.write(code)
output.chmod(0o755)
