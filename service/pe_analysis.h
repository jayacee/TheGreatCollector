// pe_analysis.h - static analysis of executables: hashes, Authenticode, imports,
// suspicious-API markers, section layout. Results are cached per file version.
#pragma once
#include "common.h"

namespace tgc {

struct PeReport {
    std::wstring path;          // as given (NT path)
    uint64_t fileSize = 0;
    uint8_t sha256[32]{};
    uint8_t imphash[16]{};
    uint32_t sigStatus = TGC_SIG_ERROR;
    uint32_t signerFlags = 0;
    std::wstring signer;
    uint32_t machine = 0, characteristics = 0, numSections = 0, rwxSections = 0;
    uint32_t importCount = 0, timeDateStamp = 0, peFlags = 0, maxEntropyX100 = 0;
    std::vector<std::wstring> suspicious;   // "Category|dll!func"
    std::vector<std::wstring> imports;      // "dll!func"
};

// Thread-safe; returns a cached report when the file's size+mtime are unchanged.
// `isNew` is true when the analysis was actually performed (emit a record once).
std::shared_ptr<const PeReport> AnalyzeImage(const std::wstring& ntPath, bool& isNew);

void EmitImageAnalysis(std::vector<uint8_t>& out, const PeReport& r, uint32_t pid);

} // namespace tgc
