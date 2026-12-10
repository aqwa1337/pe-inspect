# pe-inspect

Zero-dependency **C++20** CLI and header-only parser (`include/pe_inspect.hpp`) for inspecting **PE32 / PE32+** (`x86`, `x64`, `ARM64`) Windows binaries.

## Features

- **Portable & bounds-checked**: Parses raw byte buffers (`std::span<const uint8_t>`) without `<Windows.h>`, validating every offset and RVA translation.
- **Security mitigations**: Detects `ASLR`, `High-Entropy ASLR`, `DEP/NX`, `Control Flow Guard (CFG)`, and `NO_SEH`.
- **Rich Header decoder**: Extracts the MSVC linker XOR key and decodes `(prod_id, build_id, count)` toolchain records.
- **Section entropy**: Computes per-section Shannon entropy (`0.000–8.000` bits/byte) alongside `R/W/X` permissions to spot packed or encrypted segments.
- **Imports & Exports**: Enumerates imported DLLs/thunks (32-bit & 64-bit, ordinal & named) and exported symbols including forwarder strings.
- **JSON & human-readable output**: Pass `--json` for machine-readable triage pipelines.

## Build

```powershell
cmake -S . -B build
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

## Sample Output

```text
=== pe-inspect: pe-inspect.exe ===
Format       : PE32+ (64-bit)
Machine      : x64 (AMD64) (0x8664)
Subsystem    : Windows CUI
ImageBase    : 0x0000000140000000
EntryPoint   : 0x00009860
SizeOfImage  : 0x00014000 (81920 bytes)
Mitigations  : ASLR HE-ASLR DEP/NX
Rich Header  : XOR key 0x9DD1E885 (10 toolchain records)

Sections (6):
  Name      RVA         VSize       RawOff      RawSize     Perm  Entropy
  --------  ----------  ----------  ----------  ----------  ----  -------
  .text     0x00001000  0x0000960B  0x00000400  0x00009800  R-X   6.110
  .rdata    0x0000B000  0x000041BE  0x00009C00  0x00004200  R--   5.065
  .data     0x00010000  0x000003D8  0x0000DE00  0x00000400  RW-   3.139
  .pdata    0x00011000  0x0000090C  0x0000E200  0x00000A00  R--   4.137
  .rsrc     0x00012000  0x000001E0  0x0000EC00  0x00000200  R--   4.697
  .reloc    0x00013000  0x00000090  0x0000EE00  0x00000200  R--   2.078
```

## License

MIT © [aqwa1337](https://github.com/aqwa1337)
