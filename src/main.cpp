#include "pe_inspect.hpp"

#include <cstdio>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>

namespace {

std::string json_escape(std::string_view sv) {
    std::string out;
    out.reserve(sv.size() + 4);
    for (char c : sv) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:   out.push_back(c); break;
        }
    }
    return out;
}

std::string hex32(uint32_t v) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "0x%08X", v);
    return buf;
}

std::string hex64(uint64_t v) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "0x%016llX", static_cast<unsigned long long>(v));
    return buf;
}

void print_json(std::string_view path, const pe::PeReport& r) {
    std::cout << "{\n"
              << "  \"file\": \"" << json_escape(path) << "\",\n"
              << "  \"format\": \"" << (r.is_pe64 ? "PE32+" : "PE32") << "\",\n"
              << "  \"machine\": \"" << pe::machine_name(r.machine) << "\",\n"
              << "  \"subsystem\": \"" << pe::subsystem_name(r.subsystem) << "\",\n"
              << "  \"image_base\": \"" << hex64(r.image_base) << "\",\n"
              << "  \"entry_point_rva\": \"" << hex32(r.entry_point_rva) << "\",\n"
              << "  \"size_of_image\": " << r.size_of_image << ",\n"
              << "  \"mitigations\": {"
              << "\"aslr\": " << (r.mitigations.aslr ? "true" : "false") << ", "
              << "\"high_entropy_va\": " << (r.mitigations.high_entropy_va ? "true" : "false") << ", "
              << "\"dep_nx\": " << (r.mitigations.dep_nx ? "true" : "false") << ", "
              << "\"cfg\": " << (r.mitigations.cfg ? "true" : "false") << "},\n"
              << "  \"rich_entries\": " << r.rich_entries.size() << ",\n"
              << "  \"sections\": [\n";
    for (size_t i = 0; i < r.sections.size(); ++i) {
        const auto& s = r.sections[i];
        std::cout << "    {\"name\": \"" << json_escape(s.name)
                  << "\", \"rva\": \"" << hex32(s.virtual_address)
                  << "\", \"vsize\": " << s.virtual_size
                  << ", \"raw_size\": " << s.raw_size
                  << ", \"perm\": \"" << s.permissions()
                  << "\", \"entropy\": " << std::fixed << std::setprecision(3) << s.entropy << "}"
                  << (i + 1 < r.sections.size() ? "," : "") << "\n";
    }
    std::cout << "  ],\n"
              << "  \"import_dlls\": " << r.imports.size() << ",\n"
              << "  \"exports\": " << r.exports.size() << "\n"
              << "}\n";
}

void print_table(std::string_view path, const pe::PeReport& r) {
    std::cout << "=== pe-inspect: " << path << " ===\n";
    std::cout << "Format       : " << (r.is_pe64 ? "PE32+ (64-bit)" : "PE32 (32-bit)") << "\n"
              << "Machine      : " << pe::machine_name(r.machine) << " (0x" << std::hex << r.machine << std::dec << ")\n"
              << "Subsystem    : " << pe::subsystem_name(r.subsystem) << "\n"
              << "ImageBase    : " << hex64(r.image_base) << "\n"
              << "EntryPoint   : " << hex32(r.entry_point_rva) << "\n"
              << "SizeOfImage  : " << hex32(r.size_of_image) << " (" << r.size_of_image << " bytes)\n"
              << "Mitigations  : "
              << (r.mitigations.aslr ? "ASLR " : "")
              << (r.mitigations.high_entropy_va ? "HE-ASLR " : "")
              << (r.mitigations.dep_nx ? "DEP/NX " : "")
              << (r.mitigations.cfg ? "CFG " : "")
              << (r.mitigations.no_seh ? "NO_SEH " : "") << "\n";
    if (r.rich_xor_key) {
        std::cout << "Rich Header  : XOR key " << hex32(*r.rich_xor_key)
                  << " (" << r.rich_entries.size() << " toolchain records)\n";
    }

    std::cout << "\nSections (" << r.sections.size() << "):\n";
    std::cout << "  Name      RVA         VSize       RawOff      RawSize     Perm  Entropy\n";
    std::cout << "  --------  ----------  ----------  ----------  ----------  ----  -------\n";
    for (const auto& s : r.sections) {
        std::cout << "  " << std::left << std::setw(8) << s.name << "  "
                  << hex32(s.virtual_address) << "  "
                  << hex32(s.virtual_size) << "  "
                  << hex32(s.raw_offset) << "  "
                  << hex32(s.raw_size) << "  "
                  << std::setw(4) << s.permissions() << "  "
                  << std::fixed << std::setprecision(3) << s.entropy << "\n";
    }

    if (!r.imports.empty()) {
        std::cout << "\nImports (" << r.imports.size() << " modules):\n";
        for (const auto& m : r.imports) {
            std::cout << "  - " << m.dll_name << " (" << m.symbols.size() << " imports)\n";
        }
    }
    if (!r.exports.empty()) {
        std::cout << "\nExports (" << r.exports.size() << " shown";
        if (!r.export_module_name.empty()) std::cout << ", " << r.export_module_name;
        std::cout << "):\n";
        const size_t limit = std::min<size_t>(r.exports.size(), 15);
        for (size_t i = 0; i < limit; ++i) {
            const auto& e = r.exports[i];
            std::cout << "  [" << std::setw(4) << e.ordinal << "] " << hex32(e.rva) << "  " << e.name;
            if (!e.forwarder.empty()) std::cout << " -> " << e.forwarder;
            std::cout << "\n";
        }
        if (r.exports.size() > limit) {
            std::cout << "  ... (" << (r.exports.size() - limit) << " more)\n";
        }
    }
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "Usage: pe-inspect [--json] <path-to-pe>\n";
        return 1;
    }

    bool as_json = false;
    std::string path;
    for (int i = 1; i < argc; ++i) {
        std::string_view arg = argv[i];
        if (arg == "--json") as_json = true;
        else path = std::string(arg);
    }
    if (path.empty()) {
        std::cerr << "Error: missing file path\n";
        return 1;
    }

    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) {
        std::cerr << "Error: cannot open '" << path << "'\n";
        return 2;
    }
    const auto sz = f.tellg();
    if (sz <= 0 || sz > 512ll * 1024ll * 1024ll) {
        std::cerr << "Error: invalid or oversized file\n";
        return 2;
    }
    std::vector<uint8_t> buf(static_cast<size_t>(sz));
    f.seekg(0);
    if (!f.read(reinterpret_cast<char*>(buf.data()), sz)) {
        std::cerr << "Error: read failed\n";
        return 2;
    }

    const auto res = pe::inspect_bytes(buf);
    if (!res.ok) {
        std::cerr << "PE parse error: " << res.error << "\n";
        return 3;
    }

    if (as_json) print_json(path, res.report);
    else print_table(path, res.report);
    return 0;
}
