"""One-off ARM64 emulation to verify the libble.so whitening transcription.

Requires unicorn and pyelftools on PYTHONPATH.
"""

from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_W1, UC_ARM64_REG_X2, UC_ARM64_REG_X30


def emulate(data: bytes, seed: int) -> bytes:
    with Path("KelorayOrigin/lib/arm64-v8a/libble.so").open("rb") as stream:
        elf = ELFFile(stream)
        text = elf.get_section_by_name(".text")
        code = text.data()
        base = text.header.sh_addr
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(0x10000, 0x40000)
    uc.mem_write(base, code)
    uc.mem_map(0x100000, 0x3000)
    uc.mem_write(0x100000, data)
    state = [1] + [((seed >> shift) & 1) for shift in (5, 4, 3, 2, 1, 0)]
    uc.mem_write(0x101000, struct.pack("<7I", *state))
    uc.reg_write(UC_ARM64_REG_X0, 0x100000)
    uc.reg_write(UC_ARM64_REG_W1, len(data))
    uc.reg_write(UC_ARM64_REG_X2, 0x101000)
    uc.reg_write(UC_ARM64_REG_X30, 0x1A000)
    uc.emu_start(0x19DF0, 0x1A000)
    return bytes(uc.mem_read(0x100000, len(data)))


if __name__ == "__main__":
    from decode_rf_payload import whitening

    for seed in (0x25, 0x3F):
        expected = emulate(bytes(30), seed)
        actual = whitening(bytes(30), seed)
        print(hex(seed), expected.hex(), actual.hex(), expected == actual)
