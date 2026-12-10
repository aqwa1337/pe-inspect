#include "pe_inspect.hpp"

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <vector>

#define REQUIRE(cond) do { if (!(cond)) { std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n"; std::exit(1); } } while (0)

int main(int argc, char** argv) {
    // 1. Reject empty and malformed buffers safely
    {
        std::vector<uint8_t> empty;
        REQUIRE(!pe::inspect_bytes(empty).ok);

        std::vector<uint8_t> bad_mz(128, 0x41);
        REQUIRE(!pe::inspect_bytes(bad_mz).ok);

        std::vector<uint8_t> oob(64, 0);
        oob[0] = 'M';
        oob[1] = 'Z';
        oob[60] = 0xFF;
        oob[61] = 0x7F;
        REQUIRE(!pe::inspect_bytes(oob).ok);
    }

    // 2. Entropy boundaries: uniform byte = 0.0, all 256 values equally = 8.0
    {
        std::vector<uint8_t> zeros(256, 0);
        REQUIRE(pe::shannon_entropy(zeros) == 0.0);

        std::vector<uint8_t> full(256);
        for (int i = 0; i < 256; ++i) full[i] = static_cast<uint8_t>(i);
        const double ent = pe::shannon_entropy(full);
        REQUIRE(ent > 7.999 && ent <= 8.001);
    }

    // 3. Parse our own compiled test executable on disk
    if (argc >= 1 && argv[0] != nullptr) {
        std::ifstream f(argv[0], std::ios::binary | std::ios::ate);
        if (f) {
            const auto sz = f.tellg();
            std::vector<uint8_t> self_bin(static_cast<size_t>(sz));
            f.seekg(0);
            f.read(reinterpret_cast<char*>(self_bin.data()), sz);

            const auto res = pe::inspect_bytes(self_bin);
            REQUIRE(res.ok);
            REQUIRE(!res.report.sections.empty());
            REQUIRE(res.report.entry_point_rva != 0);
            REQUIRE(!res.report.imports.empty());
            std::cout << "[PASS] Parsed self binary (" << self_bin.size() << " bytes, "
                      << res.report.sections.size() << " sections, "
                      << res.report.imports.size() << " imported DLLs)\n";
        }
    }

    std::cout << "[PASS] All pe-inspect tests succeeded.\n";
    return 0;
}
