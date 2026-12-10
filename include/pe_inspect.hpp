#pragma once

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace pe {

#pragma pack(push, 1)
struct DosHeader {
    uint16_t e_magic;
    uint16_t e_cblp;
    uint16_t e_cp;
    uint16_t e_crlc;
    uint16_t e_cparhdr;
    uint16_t e_minalloc;
    uint16_t e_maxalloc;
    uint16_t e_ss;
    uint16_t e_sp;
    uint16_t e_csum;
    uint16_t e_ip;
    uint16_t e_cs;
    uint16_t e_lfarlc;
    uint16_t e_ovno;
    uint16_t e_res[4];
    uint16_t e_oemid;
    uint16_t e_oeminfo;
    uint16_t e_res2[10];
    int32_t  e_lfanew;
};

struct FileHeader {
    uint16_t machine;
    uint16_t number_of_sections;
    uint32_t time_date_stamp;
    uint32_t pointer_to_symbol_table;
    uint32_t number_of_symbols;
    uint16_t size_of_optional_header;
    uint16_t characteristics;
};

struct DataDirectory {
    uint32_t virtual_address;
    uint32_t size;
};

struct OptionalHeader32 {
    uint16_t magic;
    uint8_t  major_linker_version;
    uint8_t  minor_linker_version;
    uint32_t size_of_code;
    uint32_t size_of_initialized_data;
    uint32_t size_of_uninitialized_data;
    uint32_t address_of_entry_point;
    uint32_t base_of_code;
    uint32_t base_of_data;
    uint32_t image_base;
    uint32_t section_alignment;
    uint32_t file_alignment;
    uint16_t major_os_version;
    uint16_t minor_os_version;
    uint16_t major_image_version;
    uint16_t minor_image_version;
    uint16_t major_subsystem_version;
    uint16_t minor_subsystem_version;
    uint32_t win32_version_value;
    uint32_t size_of_image;
    uint32_t size_of_headers;
    uint32_t check_sum;
    uint16_t subsystem;
    uint16_t dll_characteristics;
    uint32_t size_of_stack_reserve;
    uint32_t size_of_stack_commit;
    uint32_t size_of_heap_reserve;
    uint32_t size_of_heap_commit;
    uint32_t loader_flags;
    uint32_t number_of_rva_and_sizes;
};

struct OptionalHeader64 {
    uint16_t magic;
    uint8_t  major_linker_version;
    uint8_t  minor_linker_version;
    uint32_t size_of_code;
    uint32_t size_of_initialized_data;
    uint32_t size_of_uninitialized_data;
    uint32_t address_of_entry_point;
    uint32_t base_of_code;
    uint64_t image_base;
    uint32_t section_alignment;
    uint32_t file_alignment;
    uint16_t major_os_version;
    uint16_t minor_os_version;
    uint16_t major_image_version;
    uint16_t minor_image_version;
    uint16_t major_subsystem_version;
    uint16_t minor_subsystem_version;
    uint32_t win32_version_value;
    uint32_t size_of_image;
    uint32_t size_of_headers;
    uint32_t check_sum;
    uint16_t subsystem;
    uint16_t dll_characteristics;
    uint64_t size_of_stack_reserve;
    uint64_t size_of_stack_commit;
    uint64_t size_of_heap_reserve;
    uint64_t size_of_heap_commit;
    uint32_t loader_flags;
    uint32_t number_of_rva_and_sizes;
};

struct SectionHeaderRaw {
    char     name[8];
    uint32_t virtual_size;
    uint32_t virtual_address;
    uint32_t size_of_raw_data;
    uint32_t pointer_to_raw_data;
    uint32_t pointer_to_relocations;
    uint32_t pointer_to_linenumbers;
    uint16_t number_of_relocations;
    uint16_t number_of_linenumbers;
    uint32_t characteristics;
};

struct ImportDescriptorRaw {
    uint32_t original_first_thunk;
    uint32_t time_date_stamp;
    uint32_t forwarder_chain;
    uint32_t name_rva;
    uint32_t first_thunk;
};

struct ExportDirectoryRaw {
    uint32_t characteristics;
    uint32_t time_date_stamp;
    uint16_t major_version;
    uint16_t minor_version;
    uint32_t name_rva;
    uint32_t base;
    uint32_t number_of_functions;
    uint32_t number_of_names;
    uint32_t address_of_functions;
    uint32_t address_of_names;
    uint32_t address_of_name_ordinals;
};
#pragma pack(pop)

struct RichEntry {
    uint16_t prod_id{};
    uint16_t build_id{};
    uint32_t count{};
};

struct SectionInfo {
    std::string name;
    uint32_t    virtual_address{};
    uint32_t    virtual_size{};
    uint32_t    raw_offset{};
    uint32_t    raw_size{};
    uint32_t    characteristics{};
    double      entropy{};

    [[nodiscard]] std::string permissions() const {
        std::string p;
        p += (characteristics & 0x40000000u) ? 'R' : '-';
        p += (characteristics & 0x80000000u) ? 'W' : '-';
        p += (characteristics & 0x20000000u) ? 'X' : '-';
        return p;
    }
};

struct ImportModule {
    std::string              dll_name;
    std::vector<std::string> symbols;
};

struct ExportSymbol {
    uint32_t    ordinal{};
    uint32_t    rva{};
    std::string name;
    std::string forwarder;
};

struct SecurityMitigations {
    bool aslr{};
    bool high_entropy_va{};
    bool dep_nx{};
    bool cfg{};
    bool no_seh{};
    bool force_integrity{};
};

struct PeReport {
    bool                       is_pe64{};
    uint16_t                   machine{};
    uint16_t                   subsystem{};
    uint16_t                   dll_characteristics{};
    uint32_t                   timestamp{};
    uint32_t                   entry_point_rva{};
    uint64_t                   image_base{};
    uint32_t                   size_of_image{};
    uint32_t                   size_of_headers{};
    uint32_t                   checksum{};
    SecurityMitigations        mitigations{};
    std::optional<uint32_t>    rich_xor_key;
    std::vector<RichEntry>     rich_entries;
    std::array<DataDirectory, 16> directories{};
    std::vector<SectionInfo>   sections;
    std::vector<ImportModule>  imports;
    std::string                export_module_name;
    std::vector<ExportSymbol>  exports;
};

struct ParseResult {
    bool        ok{};
    std::string error;
    PeReport    report;
};

[[nodiscard]] inline std::string_view machine_name(uint16_t m) noexcept {
    switch (m) {
        case 0x014Cu: return "x86 (I386)";
        case 0x8664u: return "x64 (AMD64)";
        case 0xAA64u: return "ARM64";
        case 0x01C4u: return "ARMNT";
        default:      return "Unknown";
    }
}

[[nodiscard]] inline std::string_view subsystem_name(uint16_t s) noexcept {
    switch (s) {
        case 1:  return "Native";
        case 2:  return "Windows GUI";
        case 3:  return "Windows CUI";
        case 9:  return "Windows CE";
        case 10: return "EFI Application";
        case 16: return "Windows Boot Application";
        default: return "Other";
    }
}

[[nodiscard]] inline double shannon_entropy(std::span<const uint8_t> data) noexcept {
    if (data.empty()) return 0.0;
    std::array<size_t, 256> freq{};
    for (uint8_t b : data) ++freq[b];
    const double inv_len = 1.0 / static_cast<double>(data.size());
    double ent = 0.0;
    for (size_t c : freq) {
        if (c == 0) continue;
        const double p = static_cast<double>(c) * inv_len;
        ent -= p * std::log2(p);
    }
    return ent;
}

template <typename T>
[[nodiscard]] inline bool read_struct(std::span<const uint8_t> buf, size_t offset, T& out) noexcept {
    if (offset > buf.size() || buf.size() - offset < sizeof(T)) return false;
    std::memcpy(&out, buf.data() + offset, sizeof(T));
    return true;
}

[[nodiscard]] inline std::optional<size_t> rva_to_offset(
    uint32_t rva,
    uint32_t size_of_headers,
    std::span<const SectionInfo> sections,
    size_t file_size) noexcept
{
    if (rva == 0) return std::nullopt;
    for (const auto& s : sections) {
        const uint32_t span = std::max(s.virtual_size, s.raw_size);
        if (rva >= s.virtual_address && span > 0 && (rva - s.virtual_address) < span) {
            const uint32_t delta = rva - s.virtual_address;
            if (delta >= s.raw_size) return std::nullopt;
            const size_t off = static_cast<size_t>(s.raw_offset) + delta;
            if (off < file_size) return off;
            return std::nullopt;
        }
    }
    if (rva < size_of_headers && static_cast<size_t>(rva) < file_size) {
        return static_cast<size_t>(rva);
    }
    return std::nullopt;
}

[[nodiscard]] inline std::string read_cstr(std::span<const uint8_t> buf, size_t offset, size_t max_len = 256) {
    if (offset >= buf.size()) return {};
    const size_t limit = std::min(buf.size() - offset, max_len);
    std::string out;
    out.reserve(32);
    for (size_t i = 0; i < limit; ++i) {
        const char c = static_cast<char>(buf[offset + i]);
        if (c == '\0') break;
        if (static_cast<unsigned char>(c) >= 0x20 && static_cast<unsigned char>(c) < 0x7F) {
            out.push_back(c);
        }
    }
    return out;
}

inline void parse_rich_header(std::span<const uint8_t> buf, size_t nt_offset, PeReport& rep) {
    if (nt_offset <= 0x80 || nt_offset > buf.size()) return;
    size_t rich_pos = 0;
    for (size_t pos = 0x80; pos + 8 <= nt_offset; pos += 4) {
        uint32_t tag = 0;
        if (!read_struct(buf, pos, tag)) break;
        if (tag == 0x68636952u) { // "Rich"
            rich_pos = pos;
            break;
        }
    }
    if (rich_pos == 0) return;
    uint32_t key = 0;
    if (!read_struct(buf, rich_pos + 4, key)) return;

    size_t dans_pos = 0;
    bool found_dans = false;
    for (size_t pos = 0x80; pos + 16 <= rich_pos; pos += 4) {
        uint32_t v = 0;
        if (read_struct(buf, pos, v) && (v ^ key) == 0x536E6144u) { // "DanS"
            dans_pos = pos;
            found_dans = true;
            break;
        }
    }
    if (!found_dans) return;

    rep.rich_xor_key = key;
    for (size_t pos = dans_pos + 16; pos + 8 <= rich_pos && rep.rich_entries.size() < 64; pos += 8) {
        uint32_t comp = 0, cnt = 0;
        if (!read_struct(buf, pos, comp) || !read_struct(buf, pos + 4, cnt)) break;
        comp ^= key;
        cnt ^= key;
        rep.rich_entries.push_back(RichEntry{
            static_cast<uint16_t>(comp >> 16),
            static_cast<uint16_t>(comp & 0xFFFFu),
            cnt
        });
    }
}

[[nodiscard]] inline ParseResult inspect_bytes(std::span<const uint8_t> buf, size_t max_exports = 256) {
    ParseResult res{};
    DosHeader dos{};
    if (!read_struct(buf, 0, dos) || dos.e_magic != 0x5A4Du) {
        res.error = "Invalid DOS MZ signature";
        return res;
    }
    if (dos.e_lfanew < 0 || static_cast<size_t>(dos.e_lfanew) > buf.size() - 4) {
        res.error = "e_lfanew out of file bounds";
        return res;
    }

    const size_t nt_off = static_cast<size_t>(dos.e_lfanew);
    uint32_t pe_sig = 0;
    if (!read_struct(buf, nt_off, pe_sig) || pe_sig != 0x00004550u) {
        res.error = "Invalid PE\\0\\0 signature";
        return res;
    }

    FileHeader fh{};
    if (!read_struct(buf, nt_off + 4, fh)) {
        res.error = "Truncated COFF FileHeader";
        return res;
    }
    if (fh.number_of_sections > 96) {
        res.error = "Implausible section count (>96)";
        return res;
    }

    auto& rep = res.report;
    rep.machine = fh.machine;
    rep.timestamp = fh.time_date_stamp;
    parse_rich_header(buf, nt_off, rep);

    const size_t opt_off = nt_off + 4 + sizeof(FileHeader);
    uint16_t opt_magic = 0;
    if (!read_struct(buf, opt_off, opt_magic)) {
        res.error = "Missing OptionalHeader magic";
        return res;
    }

    uint32_t num_dirs = 0;
    size_t dirs_off = 0;
    if (opt_magic == 0x20Bu) {
        OptionalHeader64 opt{};
        if (!read_struct(buf, opt_off, opt)) {
            res.error = "Truncated PE32+ OptionalHeader";
            return res;
        }
        rep.is_pe64 = true;
        rep.entry_point_rva = opt.address_of_entry_point;
        rep.image_base = opt.image_base;
        rep.size_of_image = opt.size_of_image;
        rep.size_of_headers = opt.size_of_headers;
        rep.checksum = opt.check_sum;
        rep.subsystem = opt.subsystem;
        rep.dll_characteristics = opt.dll_characteristics;
        num_dirs = std::min<uint32_t>(opt.number_of_rva_and_sizes, 16u);
        dirs_off = opt_off + sizeof(OptionalHeader64);
    } else if (opt_magic == 0x10Bu) {
        OptionalHeader32 opt{};
        if (!read_struct(buf, opt_off, opt)) {
            res.error = "Truncated PE32 OptionalHeader";
            return res;
        }
        rep.is_pe64 = false;
        rep.entry_point_rva = opt.address_of_entry_point;
        rep.image_base = opt.image_base;
        rep.size_of_image = opt.size_of_image;
        rep.size_of_headers = opt.size_of_headers;
        rep.checksum = opt.check_sum;
        rep.subsystem = opt.subsystem;
        rep.dll_characteristics = opt.dll_characteristics;
        num_dirs = std::min<uint32_t>(opt.number_of_rva_and_sizes, 16u);
        dirs_off = opt_off + sizeof(OptionalHeader32);
    } else {
        res.error = "Unsupported OptionalHeader magic";
        return res;
    }

    const uint16_t dc = rep.dll_characteristics;
    rep.mitigations.high_entropy_va = (dc & 0x0020u) != 0;
    rep.mitigations.aslr            = (dc & 0x0040u) != 0;
    rep.mitigations.force_integrity = (dc & 0x0080u) != 0;
    rep.mitigations.dep_nx          = (dc & 0x0100u) != 0;
    rep.mitigations.no_seh          = (dc & 0x0400u) != 0;
    rep.mitigations.cfg             = (dc & 0x4000u) != 0;

    const size_t sec_table_off = opt_off + fh.size_of_optional_header;
    for (uint32_t i = 0; i < num_dirs; ++i) {
        const size_t d_off = dirs_off + static_cast<size_t>(i) * sizeof(DataDirectory);
        if (d_off + sizeof(DataDirectory) > sec_table_off) break;
        (void)read_struct(buf, d_off, rep.directories[i]);
    }

    rep.sections.reserve(fh.number_of_sections);
    for (uint16_t i = 0; i < fh.number_of_sections; ++i) {
        SectionHeaderRaw sh{};
        const size_t s_off = sec_table_off + static_cast<size_t>(i) * sizeof(SectionHeaderRaw);
        if (!read_struct(buf, s_off, sh)) {
            res.error = "Truncated SectionHeader table";
            return res;
        }
        size_t nlen = 0;
        while (nlen < 8 && sh.name[nlen] != '\0') ++nlen;
        SectionInfo info{};
        info.name.assign(sh.name, nlen);
        info.virtual_address = sh.virtual_address;
        info.virtual_size = sh.virtual_size;
        info.raw_offset = sh.pointer_to_raw_data;
        info.raw_size = sh.size_of_raw_data;
        info.characteristics = sh.characteristics;

        if (sh.size_of_raw_data > 0 && static_cast<size_t>(sh.pointer_to_raw_data) < buf.size()) {
            const size_t avail = std::min<size_t>(sh.size_of_raw_data, buf.size() - sh.pointer_to_raw_data);
            info.entropy = shannon_entropy(buf.subspan(sh.pointer_to_raw_data, avail));
        }
        rep.sections.push_back(std::move(info));
    }

    // Parse Exports (Directory 0)
    const auto exp_dir = rep.directories[0];
    if (exp_dir.virtual_address != 0 && exp_dir.size >= sizeof(ExportDirectoryRaw)) {
        if (auto exp_off = rva_to_offset(exp_dir.virtual_address, rep.size_of_headers, rep.sections, buf.size())) {
            ExportDirectoryRaw ed{};
            if (read_struct(buf, *exp_off, ed)) {
                if (auto nm = rva_to_offset(ed.name_rva, rep.size_of_headers, rep.sections, buf.size())) {
                    rep.export_module_name = read_cstr(buf, *nm);
                }
                const uint32_t n_funcs = std::min<uint32_t>(ed.number_of_functions, 16384u);
                const uint32_t n_names = std::min<uint32_t>(ed.number_of_names, 16384u);
                auto fn_off  = rva_to_offset(ed.address_of_functions, rep.size_of_headers, rep.sections, buf.size());
                auto nm_off  = rva_to_offset(ed.address_of_names, rep.size_of_headers, rep.sections, buf.size());
                auto ord_off = rva_to_offset(ed.address_of_name_ordinals, rep.size_of_headers, rep.sections, buf.size());

                if (fn_off && nm_off && ord_off) {
                    const size_t cap = std::min<size_t>(n_names, max_exports);
                    for (size_t i = 0; i < cap; ++i) {
                        uint32_t name_rva = 0;
                        uint16_t ord_idx = 0;
                        if (!read_struct(buf, *nm_off + i * 4, name_rva)) break;
                        if (!read_struct(buf, *ord_off + i * 2, ord_idx)) break;
                        if (ord_idx >= n_funcs) continue;

                        uint32_t fn_rva = 0;
                        if (!read_struct(buf, *fn_off + static_cast<size_t>(ord_idx) * 4, fn_rva)) continue;

                        ExportSymbol sym{};
                        sym.ordinal = ed.base + ord_idx;
                        sym.rva = fn_rva;
                        if (auto s_off = rva_to_offset(name_rva, rep.size_of_headers, rep.sections, buf.size())) {
                            sym.name = read_cstr(buf, *s_off);
                        }
                        if (fn_rva >= exp_dir.virtual_address && fn_rva < exp_dir.virtual_address + exp_dir.size) {
                            if (auto fw_off = rva_to_offset(fn_rva, rep.size_of_headers, rep.sections, buf.size())) {
                                sym.forwarder = read_cstr(buf, *fw_off);
                            }
                        }
                        rep.exports.push_back(std::move(sym));
                    }
                }
            }
        }
    }

    // Parse Imports (Directory 1)
    const auto imp_dir = rep.directories[1];
    if (imp_dir.virtual_address != 0 && imp_dir.size >= sizeof(ImportDescriptorRaw)) {
        if (auto imp_off = rva_to_offset(imp_dir.virtual_address, rep.size_of_headers, rep.sections, buf.size())) {
            for (size_t i = 0; i < 256; ++i) {
                ImportDescriptorRaw id{};
                if (!read_struct(buf, *imp_off + i * sizeof(ImportDescriptorRaw), id)) break;
                if (id.original_first_thunk == 0 && id.first_thunk == 0 && id.name_rva == 0) break;

                ImportModule mod{};
                if (auto dll_off = rva_to_offset(id.name_rva, rep.size_of_headers, rep.sections, buf.size())) {
                    mod.dll_name = read_cstr(buf, *dll_off);
                }
                const uint32_t thunk_rva = id.original_first_thunk ? id.original_first_thunk : id.first_thunk;
                if (auto th_off = rva_to_offset(thunk_rva, rep.size_of_headers, rep.sections, buf.size())) {
                    for (size_t t = 0; t < 2048; ++t) {
                        if (rep.is_pe64) {
                            uint64_t val = 0;
                            if (!read_struct(buf, *th_off + t * 8, val) || val == 0) break;
                            if (val & (1ull << 63)) {
                                mod.symbols.push_back("#" + std::to_string(val & 0xFFFFu));
                            } else if (auto ibn = rva_to_offset(static_cast<uint32_t>(val & 0x7FFFFFFFull), rep.size_of_headers, rep.sections, buf.size())) {
                                mod.symbols.push_back(read_cstr(buf, *ibn + 2));
                            }
                        } else {
                            uint32_t val = 0;
                            if (!read_struct(buf, *th_off + t * 4, val) || val == 0) break;
                            if (val & 0x80000000u) {
                                mod.symbols.push_back("#" + std::to_string(val & 0xFFFFu));
                            } else if (auto ibn = rva_to_offset(val, rep.size_of_headers, rep.sections, buf.size())) {
                                mod.symbols.push_back(read_cstr(buf, *ibn + 2));
                            }
                        }
                    }
                }
                rep.imports.push_back(std::move(mod));
            }
        }
    }

    res.ok = true;
    return res;
}

} // namespace pe
