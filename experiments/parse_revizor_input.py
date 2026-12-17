"""
A script that extracts memory and register contents from a revizor "input_*.bin" file
"""

import os 
import sys
import struct

# Define layout sizes
MAIN_AREA_SIZE = 4096
FAULTY_AREA_SIZE = 4096
GPR_AREA_SIZE = 64
SIMD_AREA_SIZE = 256
OVERFLOW_PAD_SIZE = 3776

# Register names for the first 6 general-purpose registers
registers = ['rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi']

# Common RFLAGS bits
RFLAGS = {
    0:  'CF',
    2:  'PF',
    4:  'AF',
    6:  'ZF',
    7:  'SF',
    8:  'TF',
    9:  'IF',
    10: 'DF',
    11: 'OF'
}

def hexdump(data: bytes, bytes_per_row=16):
    for i in range(0, len(data), bytes_per_row):
        chunk = data[i:i+bytes_per_row]
        hex_bytes = ' '.join(f'{byte:02x}' for byte in chunk)
        print(f'{i:04x}: {hex_bytes}')

def print_regs(gpr_values):
    for reg, value in gpr_values.items():
        print(f"  {reg}: 0x{value:016x}")
    print()

def interpret_rflags(mask: int):
    flags_set = [name for bit, name in RFLAGS.items() if (mask >> bit) & 1]
    return flags_set

def parse_input(input_binary_path: str, interactive: bool = False):

    with open(input_binary_path, "rb") as f:
        # Read MAIN AREA + FAULTY AREA (8192 bytes)
        main_faulty_area = f.read(MAIN_AREA_SIZE + FAULTY_AREA_SIZE)

        # Read GPR AREA (64 bytes)
        gpr_area = f.read(GPR_AREA_SIZE)

        # Parse first 6 registers (each 8 bytes, little endian)
        gpr_values = {}
        for i, reg in enumerate(registers):
            offset = i * 8
            value_bytes = gpr_area[offset:offset+8]
            value = struct.unpack("<Q", value_bytes)[0]  # Little-endian unsigned 64-bit
            gpr_values[reg] = value

    # Output
    if not interactive:
        print("MAIN + FAULTY AREA (8192 bytes):")
        hexdump(main_faulty_area)
        print("GPR Registers:")
        for reg, val in gpr_values.items():
            print(f"  {reg}: 0x{val:016x}")
    
    # === Interactive reader loop ===
    print("Interactive memory + register simulator.")
    print("Commands:")
    print("  regs                            : View registers")
    print("  getmem <offset> <width>         : Read bytes at offset")
    print("  setmem <offset> <width> <val>   : Set memory at offset")
    print("  setreg <reg> <value>            : Set GPR register")
    print("  exit                            : Quit")
    print("  commit                          : Commit all changes done to the binary")
    print("  flags <bitmask>                 : Interpret RFLAGS content")

    memory = bytearray(main_faulty_area)

    while True:
        cmd = input("> ").strip()
        if cmd.lower() in ["exit", "quit"]:
            break
        elif cmd == "commit":
            # Rebuild the 64-byte GPR area, updating only the first 6 regs (rax..rdi)
            new_gpr_area = bytearray(gpr_area)  # start from original, preserve bytes beyond the first 6 regs
            for i, reg in enumerate(registers):
                new_gpr_area[i*8:(i+1)*8] = struct.pack("<Q", gpr_values[reg])

            # Sanity checks
            if len(memory) != (MAIN_AREA_SIZE + FAULTY_AREA_SIZE):
                print(f"❌ Internal error: unexpected memory size ({len(memory)}). Aborting commit.")
                continue
            if len(new_gpr_area) != GPR_AREA_SIZE:
                print(f"❌ Internal error: unexpected GPR area size ({len(new_gpr_area)}). Aborting commit.")
                continue

            # Write in-place without truncating the rest of the file
            with open(input_binary_path, "r+b") as wf:
                # MAIN + FAULTY area at offset 0
                wf.seek(0)
                wf.write(memory)

                # GPR area immediately after (offset = 8192)
                wf.seek(MAIN_AREA_SIZE + FAULTY_AREA_SIZE)
                wf.write(new_gpr_area)

                wf.flush()
                os.fsync(wf.fileno())

            print("✅ Changes committed to disk.")

            # Refresh our local copy so subsequent edits start from what we wrote
            gpr_area = new_gpr_area
        elif cmd == "regs":
            print_regs(gpr_values)
        else:
            parts = cmd.split()
            if not parts:
                continue
            try:
                if parts[0] == "getmem" and len(parts) == 3:
                    offset = int(parts[1])
                    width = int(parts[2])
                    if offset + width > len(memory):
                        print("❌ Out of bounds.")
                        continue
                    val = int.from_bytes(memory[offset:offset+width], "little")
                    print(f"✅ Value at {offset} (width {width}): 0x{val:0{width*2}x} ({val})")

                elif parts[0] == "setmem" and len(parts) == 4:
                    offset = int(parts[1])
                    width = int(parts[2])
                    val = int(parts[3], 0)
                    if offset + width > len(memory):
                        print("❌ Out of bounds.")
                        continue
                    memory[offset:offset+width] = val.to_bytes(width, "little")
                    print(f"✅ Memory at {offset} updated.")

                elif parts[0] == "setreg" and len(parts) == 3:
                    reg = parts[1].lower()
                    val = int(parts[2], 0)
                    if reg not in gpr_values:
                        print("❌ Unknown register.")
                        continue
                    gpr_values[reg] = val
                    print(f"✅ Register {reg} updated.")
                    print_regs(gpr_values)

                elif parts[0] == "flags" and len(parts) == 2:
                    try:
                        mask = int(parts[1], 0)
                        set_flags = interpret_rflags(mask)
                        print("✅ Flags set:", ", ".join(set_flags) if set_flags else "(none)")
                    except ValueError:
                        print("❌ Invalid mask value.")
                else:
                    print("❌ Unknown command or wrong format.")
            except Exception as e:
                print(f"❌ Error: {e}")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Error: usage: parse_revizor_input.py <input_binary_path>")
        exit(1)
    elif not sys.argv[1].endswith(".bin"):
        print("Error: must provide a .bin file!")
        exit(1)
    
    input_binary_path = sys.argv[1]

    if not os.path.isfile(input_binary_path): 
        print(f"Error: {input_binary_path} isn't a valid file!")
        exit(1)
    
    parse_input(input_binary_path, interactive=True)