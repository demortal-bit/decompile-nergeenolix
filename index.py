
import sys
import struct
import zipfile
from pathlib import Path

LOGO = r"""
________         .___                       __         .__      _____.__.__
\______ \   ____ |   | _____   ____________/  |______  |  |   _/ ____\__|  |   ____   ______
 |    |  \_/ __ \|   |/     \ /  _ \_  __ \   __\__  \ |  |   \   __\|  |  | _/ __ \ /  ___/
 |    `   \  ___/|   |  Y Y  (  <_> )  | \/|  |  / __ \|  |__  |  |  |  |  |_\  ___/ \___ \
/_______  /\___  >___|__|_|  /\____/|__|   |__| (____  /____/  |__|  |__|____/\___  >____  >
        \/     \/          \/                        \/                           \/     \/
"""

REG32 = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"]
REG64 = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"]

CONDITIONS = {
    0x70: "jo", 0x71: "jno", 0x72: "jb", 0x73: "jae",
    0x74: "je", 0x75: "jne", 0x76: "jbe", 0x77: "ja",
    0x78: "js", 0x79: "jns", 0x7C: "jl", 0x7D: "jge",
    0x7E: "jle", 0x7F: "jg"
}


def banner():
    print(LOGO)
    print("Made in qatar")
    print("=" * 70)
    print("DISCLAIMER:")
    print("For educational and authorized purposes only.")
    print("Do not use for malicious or unauthorized activities.")
    print("=" * 70)


# 1. PE PARSER

class PEParser:
    def __init__(self, path):
        self.path = Path(path)
        self.data = self.path.read_bytes()
        self.sections = []
        self.parse()

    def u16(self, offset):
        return struct.unpack_from("<H", self.data, offset)[0]

    def u32(self, offset):
        return struct.unpack_from("<I", self.data, offset)[0]

    def parse(self):
        if self.data[:2] != b"MZ":
            raise ValueError("Invalid PE file")

        pe = self.u32(0x3C)

        if self.data[pe:pe + 4] != b"PE\0\0":
            raise ValueError("Invalid PE signature")

        coff = pe + 4
        self.machine = self.u16(coff)
        count = self.u16(coff + 2)
        optional_size = self.u16(coff + 16)
        optional = coff + 20
        magic = self.u16(optional)

        if magic == 0x10B:
            self.bits = 32
            self.image_base = self.u32(optional + 28)
        elif magic == 0x20B:
            self.bits = 64
            self.image_base = struct.unpack_from(
                "<Q", self.data, optional + 24
            )[0]
        else:
            raise ValueError("Unsupported PE format")

        self.entry_rva = self.u32(optional + 16)
        self.entry_point = self.image_base + self.entry_rva

        start = optional + optional_size

        for i in range(count):
            off = start + i * 40
            self.sections.append({
                "name": self.data[off:off + 8].rstrip(b"\0").decode(
                    "ascii", errors="replace"
                ),
                "va": self.u32(off + 12),
                "size": self.u32(off + 16),
                "raw": self.u32(off + 20)
            })

    def get_code(self):
        for section in self.sections:
            va = section["va"]
            if va <= self.entry_rva < va + section["size"]:
                offset = section["raw"] + self.entry_rva - va
                remaining = section["size"] - (self.entry_rva - va)
                return self.data[offset:offset + remaining]
        raise ValueError("Entry point not found in file-backed section")


# 2. INSTRUCTION DECODER

class InstructionDecoder:
    def __init__(self, bits):
        self.bits = bits

    def decode(self, code, offset, base):
        start = offset
        rex = 0

        if offset >= len(code):
            return None

        if self.bits == 64 and 0x40 <= code[offset] <= 0x4F:
            rex = code[offset]
            offset += 1

        if offset >= len(code):
            return None

        opcode = code[offset]
        offset += 1

        def read(size, signed=False):
            nonlocal offset
            if offset + size > len(code):
                raise ValueError("Truncated instruction")
            value = int.from_bytes(
                code[offset:offset + size], "little", signed=signed
            )
            offset += size
            return value

        def reg(index, size=32):
            names = REG64 if size == 64 else REG32
            if index >= 8:
                return f"r{index}" + ("d" if size == 32 else "")
            return names[index]

        def modrm(size):
            value = read(1)
            mod = value >> 6
            r = (value >> 3) & 7
            rm = value & 7
            r += 8 if rex & 4 else 0
            rm += 8 if rex & 1 else 0

            source = reg(r, size)

            if mod == 3:
                return reg(rm, size), source

            if (rm & 7) == 4:
                sib = read(1)
                scale = 1 << (sib >> 6)
                index = (sib >> 3) & 7
                base_reg = sib & 7
                expression = ""
                if index != 4:
                    expression = f"{reg(index, self.bits)}*{scale}"
                if base_reg != 5 or mod != 0:
                    expression += ("+" if expression else "") + reg(
                        base_reg, self.bits
                    )
            elif (rm & 7) == 5 and mod == 0:
                expression = str(read(4, True))
            else:
                expression = reg(rm, self.bits)

            if mod == 1:
                displacement = read(1, True)
                if displacement:
                    expression += f"+{displacement}"
            elif mod == 2:
                displacement = read(4, True)
                if displacement:
                    expression += f"+{displacement}"

            return f"[{expression}]", source

        mnemonic = "unsupported"
        operands = ""

        try:
            if opcode == 0x90:
                mnemonic = "nop"
            elif opcode == 0xC3:
                mnemonic = "ret"
            elif opcode == 0xC2:
                mnemonic, operands = "ret", str(read(2))
            elif opcode == 0xC9:
                mnemonic = "leave"
            elif 0x50 <= opcode <= 0x57:
                index = opcode - 0x50 + (8 if rex & 1 else 0)
                mnemonic, operands = "push", reg(index, self.bits)
            elif 0x58 <= opcode <= 0x5F:
                index = opcode - 0x58 + (8 if rex & 1 else 0)
                mnemonic, operands = "pop", reg(index, self.bits)
            elif 0xB8 <= opcode <= 0xBF:
                index = opcode - 0xB8 + (8 if rex & 1 else 0)
                size = 8 if rex & 8 else 4
                value = read(size)
                mnemonic = "mov"
                operands = f"{reg(index, 64 if size == 8 else 32)}, {hex(value)}"
            elif opcode in (0xE8, 0xE9):
                displacement = read(4, True)
                target = base + offset + displacement
                mnemonic = "call" if opcode == 0xE8 else "jmp"
                operands = hex(target)
            elif opcode == 0xEB:
                target = base + offset + read(1, True)
                mnemonic, operands = "jmp", hex(target)
            elif opcode in CONDITIONS:
                target = base + offset + read(1, True)
                mnemonic, operands = CONDITIONS[opcode], hex(target)
            elif opcode == 0x0F:
                second = read(1)
                if second in CONDITIONS:
                    target = base + offset + read(4, True)
                    mnemonic, operands = CONDITIONS[second], hex(target)
            elif opcode in (
                0x89, 0x8B, 0x8D, 0x01, 0x03,
                0x29, 0x2B, 0x31, 0x33, 0x39, 0x3B, 0x85
            ):
                size = 64 if rex & 8 else 32
                rm, source = modrm(size)
                mapping = {
                    0x89: ("mov", rm, source),
                    0x8B: ("mov", source, rm),
                    0x8D: ("lea", source, rm),
                    0x01: ("add", rm, source),
                    0x03: ("add", source, rm),
                    0x29: ("sub", rm, source),
                    0x2B: ("sub", source, rm),
                    0x31: ("xor", rm, source),
                    0x33: ("xor", source, rm),
                    0x39: ("cmp", rm, source),
                    0x3B: ("cmp", source, rm),
                    0x85: ("test", rm, source)
                }
                mnemonic, left, right = mapping[opcode]
                operands = f"{left}, {right}"
            elif opcode == 0x68:
                mnemonic, operands = "push", hex(read(4))
            elif opcode == 0x6A:
                mnemonic, operands = "push", hex(read(1, True))
            elif opcode == 0xCC:
                mnemonic = "int3"

        except (ValueError, IndexError, struct.error):
            offset = max(start + 1, offset)
            mnemonic = "unsupported"
            operands = ""

        return {
            "address": base + start,
            "size": max(1, offset - start),
            "bytes": code[start:offset].hex(),
            "mnemonic": mnemonic,
            "operands": operands
        }


# 3. BASIC FUNCTION DETECTION

def detect_functions(instructions, entry):
    functions = {entry}

    for instruction in instructions:
        if instruction["mnemonic"] == "call":
            try:
                functions.add(int(instruction["operands"], 16))
            except ValueError:
                pass

    return sorted(functions)


# 4. PSEUDOCODE GENERATOR

def generate_pseudocode(instructions, functions, bits):
    lines = [
        "/* Python-generated decompiler pseudocode */",
        f"/* Architecture: {bits}-bit */",
        ""
    ]

    function_set = set(functions)
    current = None

    for ins in instructions:
        address = ins["address"]
        mnemonic = ins["mnemonic"]
        operands = ins["operands"]

        if address in function_set:
            if current is not None:
                lines.append("}")
            current = address
            lines.extend(["", f"void function_{address:X}(void)", "{"])

        if current is None:
            current = address
            lines.extend([f"void function_{address:X}(void)", "{"])

        lines.append(
            f"    // {address:#x}: {mnemonic} {operands}"
        )

        parts = operands.split(", ", 1)

        if mnemonic == "mov" and len(parts) == 2:
            lines.append(f"    {parts[0]} = {parts[1]};")
        elif mnemonic == "add" and len(parts) == 2:
            lines.append(f"    {parts[0]} += {parts[1]};")
        elif mnemonic == "sub" and len(parts) == 2:
            lines.append(f"    {parts[0]} -= {parts[1]};")
        elif mnemonic == "xor" and len(parts) == 2:
            lines.append(f"    {parts[0]} ^= {parts[1]};")
        elif mnemonic == "call":
            lines.append(f"    function_{int(operands, 16):X}();")
        elif mnemonic == "ret":
            lines.extend(["    return;", "}"])
            current = None
        elif mnemonic == "jmp":
            lines.append(f"    goto location_{operands[2:]};")
        elif mnemonic.startswith("j"):
            lines.append(
                f"    if ({mnemonic.upper()}_CONDITION) "
                f"goto location_{operands[2:]};"
            )
        elif mnemonic == "push":
            lines.append(f"    PUSH({operands});")
        elif mnemonic == "pop":
            lines.append(f"    POP({operands});")
        elif mnemonic == "unsupported":
            lines.append("    /* UNSUPPORTED INSTRUCTION */")

    if current is not None:
        lines.append("}")

    return "\n".join(lines)


# DECOMPILATION

def decompile_app():
    path = Path(input("Enter EXE path: ").strip().strip('"'))

    if not path.is_file() or path.suffix.lower() != ".exe":
        print("[ERROR] Invalid EXE.")
        return

    output = path.with_name(path.stem + "_decompiled.zip")

    try:
        print("Parsing PE...")
        pe = PEParser(path)

        if pe.machine not in (0x014C, 0x8664):
            print("[ERROR] Unsupported architecture.")
            return

        print("Decoding instructions...")
        code = pe.get_code()
        decoder = InstructionDecoder(pe.bits)
        instructions = []
        offset = 0

        while offset < len(code) and len(instructions) < 100000:
            ins = decoder.decode(code, offset, pe.entry_point)
            if ins is None:
                break
            instructions.append(ins)
            offset += ins["size"]

        print("Detecting functions...")
        functions = detect_functions(instructions, pe.entry_point)

        print("Generating pseudocode...")
        pseudocode = generate_pseudocode(
            instructions, functions, pe.bits
        )

        print("Exporting ZIP...")
        with zipfile.ZipFile(
            output, "w", zipfile.ZIP_DEFLATED
        ) as archive:
            archive.writestr("decompiled.c", pseudocode)
            archive.writestr(
                "disassembly.txt",
                "\n".join(
                    f"{i['address']:#x} {i['bytes']} "
                    f"{i['mnemonic']} {i['operands']}"
                    for i in instructions
                )
            )
            archive.writestr(
                "functions.txt",
                "\n".join(hex(f) for f in functions)
            )

        print("Decompilation complete.")
        print("ZIP:", output)

    except (OSError, ValueError, struct.error) as error:
        print("[ERROR]", error)


def self_destruct():
    print("This removes generated decompilation ZIPs only.")
    if input("Continue? (yes/no): ").strip().lower() != "yes":
        return

    folder = Path(__file__).resolve().parent
    for file in folder.glob("*_decompiled.zip"):
        try:
            file.unlink()
        except OSError:
            pass


def home_menu():
    while True:
        print("\n" + "=" * 70)
        print("HOME MENU")
        print("=" * 70)
        print('1 "Decompile a app"')
        print('2 "Self-distruct"')
        print("=" * 70)

        choice = input("Select: ").strip()

        if choice == "1":
            decompile_app()
        elif choice == "2":
            self_destruct()
        else:
            break

        input("Press Enter to continue...")


def main():
    banner()
    home_menu()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
