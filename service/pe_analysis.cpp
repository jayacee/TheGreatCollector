// pe_analysis.cpp
//
// Every byte read from the file is bounds-checked: inputs are attacker-controlled.
#include "pe_analysis.h"
#include <softpub.h>
#include <wintrust.h>
#include <mscat.h>
#include <wincrypt.h>
#include <cmath>
#include <unordered_map>

#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "bcrypt.lib")

namespace tgc {
namespace {

// ------------------------------------------------------------------------------------
// Suspicious API catalogue. Names are matched after stripping a trailing A/W and
// mapping Zw* -> Nt*. Presence is a *marker*, not a verdict: the SIEM learns which
// combinations are normal per signer / path / parent.
// ------------------------------------------------------------------------------------
const std::unordered_map<std::string, const char*>& ApiCatalogue() {
    static const std::unordered_map<std::string, const char*> m = [] {
        std::unordered_map<std::string, const char*> t;
        auto add = [&](const char* cat, std::initializer_list<const char*> names) { for (auto n : names) t[n] = cat; };
        add("Injection", { "VirtualAllocEx", "VirtualAlloc2", "VirtualProtectEx", "WriteProcessMemory", "CreateRemoteThread",
                           "CreateRemoteThreadEx", "NtCreateThreadEx", "RtlCreateUserThread", "QueueUserAPC", "QueueUserAPC2",
                           "NtQueueApcThread", "NtQueueApcThreadEx", "SetThreadContext", "NtSetContextThread",
                           "Wow64SetThreadContext", "NtMapViewOfSection", "NtUnmapViewOfSection", "NtCreateSection",
                           "MapViewOfFile2", "MapViewOfFile3", "MapViewOfFileNuma2", "NtWriteVirtualMemory",
                           "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "SetWindowsHookEx", "SetWinEventHook",
                           "NtSuspendProcess", "NtResumeProcess", "RtlCreateProcessParametersEx", "NtCreateProcessEx",
                           "NtCreateUserProcess", "CreateProcessInternal" });
        add("ProcessAccess", { "OpenProcess", "NtOpenProcess", "OpenThread", "NtOpenThread", "ReadProcessMemory",
                               "NtReadVirtualMemory", "DuplicateHandle", "NtDuplicateObject", "GetThreadContext",
                               "Wow64GetThreadContext", "SuspendThread", "ResumeThread", "DebugActiveProcess" });
        add("Memory", { "VirtualAlloc", "VirtualProtect", "HeapCreate", "RtlMoveMemory", "RtlCopyMemory" });
        add("DynamicResolution", { "LoadLibrary", "LoadLibraryEx", "GetProcAddress", "LdrLoadDll", "LdrGetProcedureAddress",
                                   "LdrGetProcedureAddressForCaller", "GetModuleHandle", "LdrGetDllHandle" });
        add("AntiDebug", { "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
                           "NtSetInformationThread", "OutputDebugString", "NtQuerySystemInformation", "NtClose",
                           "NtYieldExecution", "NtDelayExecution", "NtGetContextThread", "UnhandledExceptionFilter",
                           "SetUnhandledExceptionFilter", "RtlAddVectoredExceptionHandler", "AddVectoredExceptionHandler" });
        add("Evasion", { "NtTraceEvent", "EtwEventWrite", "AmsiScanBuffer", "AmsiInitialize", "NtSetInformationProcess",
                         "SetProcessMitigationPolicy", "UpdateProcThreadAttribute", "InitializeProcThreadAttributeList",
                         "NtContinue", "RtlRestoreContext", "SetFileTime", "NtSetInformationFile", "Wow64DisableWow64FsRedirection" });
        add("Credential", { "MiniDumpWriteDump", "LsaEnumerateLogonSessions", "LsaGetLogonSessionData", "LsaRetrievePrivateData",
                            "LsaOpenPolicy", "LsaQueryInformationPolicy", "CredEnumerate", "CredRead", "CredBackupCredentials",
                            "CryptUnprotectData", "LogonUser", "SamConnect", "SamOpenUser", "SamQueryInformationUser",
                            "SamrQueryInformationUser", "LsaCallAuthenticationPackage", "AcquireCredentialsHandle",
                            "InitializeSecurityContext", "NCryptUnprotectSecret", "VaultEnumerateItems", "VaultGetItem" });
        add("Spying", { "GetAsyncKeyState", "GetKeyState", "GetKeyboardState", "RegisterRawInputDevices", "GetRawInputData",
                        "GetForegroundWindow", "GetWindowText", "BitBlt", "PrintWindow", "GetClipboardData", "OpenClipboard",
                        "SetClipboardViewer", "AddClipboardFormatListener", "waveInOpen", "capCreateCaptureWindow",
                        "MapVirtualKey", "AttachThreadInput", "SendInput", "keybd_event", "mouse_event" });
        add("Privilege", { "AdjustTokenPrivileges", "OpenProcessToken", "DuplicateToken", "DuplicateTokenEx",
                           "ImpersonateLoggedOnUser", "SetThreadToken", "CreateProcessWithToken", "CreateProcessAsUser",
                           "CreateProcessWithLogon", "LookupPrivilegeValue", "ImpersonateNamedPipeClient", "NtImpersonateThread",
                           "RevertToSelf", "SetTokenInformation", "NtSetInformationToken", "ImpersonateSelf" });
        add("Persistence", { "CreateService", "ChangeServiceConfig", "ChangeServiceConfig2", "StartService", "OpenSCManager",
                             "NetScheduleJobAdd", "RegSetKeyValue", "RegSaveKey", "RegRestoreKey", "RegReplaceKey",
                             "RegLoadKey", "SHSetValue", "WTSRegisterSessionNotification" });
        add("Execution", { "WinExec", "ShellExecute", "ShellExecuteEx", "CreateProcess", "system", "_wsystem", "_popen",
                           "_wpopen", "CreateJobObject", "AssignProcessToJobObject" });
        add("Network", { "InternetOpen", "InternetOpenUrl", "InternetConnect", "InternetReadFile", "InternetWriteFile",
                         "HttpOpenRequest", "HttpSendRequest", "HttpSendRequestEx", "WinHttpOpen", "WinHttpConnect",
                         "WinHttpOpenRequest", "WinHttpSendRequest", "WinHttpReadData", "URLDownloadToFile",
                         "URLDownloadToCacheFile", "WSAStartup", "WSASocket", "socket", "connect", "WSAConnect", "bind",
                         "listen", "accept", "send", "recv", "sendto", "recvfrom", "gethostbyname", "getaddrinfo",
                         "GetAddrInfo", "DnsQuery_", "DnsQueryEx", "WSAIoctl", "FtpPutFile", "FtpGetFile" });
        add("Crypto", { "CryptEncrypt", "CryptDecrypt", "CryptGenKey", "CryptAcquireContext", "CryptImportKey",
                        "CryptDeriveKey", "CryptExportKey", "CryptGenRandom", "BCryptEncrypt", "BCryptDecrypt",
                        "BCryptGenerateSymmetricKey", "BCryptImportKeyPair", "NCryptEncrypt", "CryptStringToBinary",
                        "CryptBinaryToString", "RtlDecompressBuffer", "RtlCompressBuffer" });
        add("Recon", { "CreateToolhelp32Snapshot", "Process32First", "Process32Next", "Module32First", "Module32Next",
                       "Thread32First", "EnumProcesses", "EnumProcessModules", "EnumProcessModulesEx", "NetUserEnum",
                       "NetLocalGroupGetMembers", "NetShareEnum", "NetSessionEnum", "NetWkstaUserEnum", "DsGetDcName",
                       "GetComputerName", "GetUserName", "GetSystemInfo", "GetNativeSystemInfo", "GlobalMemoryStatusEx",
                       "GetAdaptersInfo", "GetAdaptersAddresses", "GetIpNetTable", "GetExtendedTcpTable",
                       "EnumDeviceDrivers", "WNetEnumResource", "LsaEnumerateTrustedDomains", "GetLogicalDrives" });
        add("FileOps", { "FindFirstFile", "FindFirstFileEx", "FindNextFile", "MoveFileEx", "DeleteFile", "CopyFile",
                         "ReplaceFile", "SetFileAttributes", "CreateHardLink", "CreateSymbolicLink", "DefineDosDevice",
                         "DeviceIoControl", "NtFsControlFile", "SetFileInformationByHandle" });
        add("Kernel", { "NtLoadDriver", "NtUnloadDriver", "NtSetSystemInformation", "NtRaiseHardError",
                        "NtSystemDebugControl", "NtShutdownSystem", "ExitWindowsEx", "InitiateSystemShutdownEx" });
        add("Destructive", { "CreateFileMapping", "SHFileOperation", "SHEmptyRecycleBin", "SystemParametersInfo",
                             "SetEndOfFile", "FlushFileBuffers" });
        return t;
    }();
    return m;
}

const char* LookupApi(std::string name) {
    if (name.size() > 2 && name[0] == 'Z' && name[1] == 'w') { name[0] = 'N'; name[1] = 't'; }
    auto& m = ApiCatalogue();
    auto it = m.find(name);
    if (it != m.end()) return it->second;
    if (!name.empty() && (name.back() == 'A' || name.back() == 'W')) {
        name.pop_back();
        it = m.find(name);
        if (it != m.end()) return it->second;
    }
    return nullptr;
}

// ------------------------------------------------------------------------------------
struct View {
    const uint8_t* p = nullptr;
    size_t n = 0;
    bool In(uint64_t off, uint64_t len) const { return off <= n && len <= n - off; }
    template <class T> const T* At(uint64_t off) const { return In(off, sizeof(T)) ? reinterpret_cast<const T*>(p + off) : nullptr; }
    std::string CStr(uint64_t off, size_t max = 256) const {
        if (off >= n) return {};
        size_t lim = std::min<size_t>(max, n - (size_t)off);
        const char* s = reinterpret_cast<const char*>(p + off);
        size_t len = strnlen(s, lim);
        return std::string(s, len);
    }
};

std::wstring Widen(const std::string& s) {
    std::wstring w;
    w.reserve(s.size());
    for (unsigned char c : s) w.push_back((wchar_t)c);   // import names are ASCII
    return w;
}

bool Hash(const wchar_t* alg, const uint8_t* p, size_t n, uint8_t* out, ULONG outLen) {
    BCRYPT_ALG_HANDLE a = nullptr;
    BCRYPT_HASH_HANDLE h = nullptr;
    if (BCryptOpenAlgorithmProvider(&a, alg, nullptr, 0) < 0) return false;
    bool ok = BCryptCreateHash(a, &h, nullptr, 0, nullptr, 0, 0) >= 0;
    while (ok && n) {
        ULONG chunk = (ULONG)std::min<size_t>(n, 1u << 30);
        ok = BCryptHashData(h, (PUCHAR)p, chunk, 0) >= 0;
        p += chunk; n -= chunk;
    }
    ok = ok && BCryptFinishHash(h, out, outLen, 0) >= 0;
    if (h) BCryptDestroyHash(h);
    BCryptCloseAlgorithmProvider(a, 0);
    return ok;
}

uint32_t EntropyX100(const uint8_t* p, size_t n) {
    if (!n) return 0;
    size_t counts[256]{};
    for (size_t i = 0; i < n; i++) counts[p[i]]++;
    double e = 0;
    for (size_t c : counts) {
        if (!c) continue;
        double f = (double)c / (double)n;
        e -= f * std::log2(f);
    }
    return (uint32_t)(e * 100.0);
}

// ------------------------------------------------------------------------------------
// Authenticode
// ------------------------------------------------------------------------------------
std::wstring SignerFromState(HANDLE state, bool& windowsComponentEku) {
    windowsComponentEku = false;
    CRYPT_PROVIDER_DATA* pd = WTHelperProvDataFromStateData(state);
    if (!pd) return {};
    CRYPT_PROVIDER_SGNR* sg = WTHelperGetProvSignerFromChain(pd, 0, FALSE, 0);
    if (!sg || !sg->pasCertChain || !sg->csCertChain) return {};
    PCCERT_CONTEXT cert = sg->pasCertChain[0].pCert;
    wchar_t name[256] = {};
    CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, name, 256);

    // "Windows System Component Verification" EKU: name strings can be faked by a
    // trusted-but-rogue root; the EKU + Microsoft chain is the stronger signal.
    DWORD cb = 0;
    if (CertGetEnhancedKeyUsage(cert, 0, nullptr, &cb) && cb) {
        std::vector<uint8_t> buf(cb);
        auto* eku = reinterpret_cast<PCERT_ENHKEY_USAGE>(buf.data());
        if (CertGetEnhancedKeyUsage(cert, 0, eku, &cb)) {
            for (DWORD i = 0; i < eku->cUsageIdentifier; i++) {
                if (strcmp(eku->rgpszUsageIdentifier[i], "1.3.6.1.4.1.311.10.3.6") == 0) windowsComponentEku = true;
            }
        }
    }
    return name;
}

void ClassifySigner(PeReport& r, bool eku) {
    if (r.signer.rfind(L"Microsoft", 0) == 0) r.signerFlags |= TGC_SGF_MICROSOFT;
    if (eku && r.signer.rfind(L"Microsoft Windows", 0) == 0) r.signerFlags |= TGC_SGF_MS_WINDOWS;
}

LONG VerifyWith(WINTRUST_DATA& wd, PeReport& r) {
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    LONG st = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wd);
    if (wd.hWVTStateData) {
        bool eku = false;
        r.signer = SignerFromState(wd.hWVTStateData, eku);
        if (st == ERROR_SUCCESS) ClassifySigner(r, eku);
    }
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wd);
    return st;
}

void VerifySignature(HANDLE hFile, const std::wstring& path, PeReport& r) {
    WINTRUST_FILE_INFO fi{ sizeof(fi) };
    fi.pcwszFilePath = path.c_str();
    fi.hFile = hFile;
    WINTRUST_DATA wd{ sizeof(wd) };
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;          // no network on the hot path
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;

    LONG st = VerifyWith(wd, r);
    if (st == ERROR_SUCCESS) { r.sigStatus = TGC_SIG_VALID; return; }
    if (st != TRUST_E_NOSIGNATURE && st != TRUST_E_SUBJECT_FORM_UNKNOWN && st != TRUST_E_PROVIDER_UNKNOWN) {
        r.sigStatus = TGC_SIG_INVALID;                  // bad digest, revoked, untrusted root ...
        return;
    }

    // Catalog-signed (most inbox Windows binaries).
    r.sigStatus = TGC_SIG_UNSIGNED;
    for (const wchar_t* alg : { BCRYPT_SHA256_ALGORITHM, (const wchar_t*)nullptr /* SHA1 */ }) {
        HCATADMIN cat = nullptr;
        if (!CryptCATAdminAcquireContext2(&cat, nullptr, alg, nullptr, 0)) continue;
        DWORD cb = 0;
        std::vector<BYTE> hash;
        if (CryptCATAdminCalcHashFromFileHandle2(cat, hFile, &cb, nullptr, 0) || GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
            hash.resize(cb);
            if (!CryptCATAdminCalcHashFromFileHandle2(cat, hFile, &cb, hash.data(), 0)) hash.clear();
        }
        HCATINFO ci = hash.empty() ? nullptr : CryptCATAdminEnumCatalogFromHash(cat, hash.data(), cb, 0, nullptr);
        if (ci) {
            CATALOG_INFO info{ sizeof(info) };
            if (CryptCATCatalogInfoFromContext(ci, &info, 0)) {
                std::wstring tag;
                static const wchar_t* hex = L"0123456789ABCDEF";
                for (BYTE b : hash) { tag.push_back(hex[b >> 4]); tag.push_back(hex[b & 15]); }
                WINTRUST_CATALOG_INFO wci{ sizeof(wci) };
                wci.pcwszCatalogFilePath = info.wszCatalogFile;
                wci.pcwszMemberFilePath = path.c_str();
                wci.hMemberFile = hFile;
                wci.pcwszMemberTag = tag.c_str();
                wci.pbCalculatedFileHash = hash.data();
                wci.cbCalculatedFileHash = cb;
                wci.hCatAdmin = cat;
                WINTRUST_DATA wdc{ sizeof(wdc) };
                wdc.dwUIChoice = WTD_UI_NONE;
                wdc.fdwRevocationChecks = WTD_REVOKE_NONE;
                wdc.dwUnionChoice = WTD_CHOICE_CATALOG;
                wdc.pCatalog = &wci;
                wdc.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
                LONG cst = VerifyWith(wdc, r);
                r.signerFlags |= TGC_SGF_CATALOG;
                r.sigStatus = (cst == ERROR_SUCCESS) ? TGC_SIG_VALID : TGC_SIG_INVALID;
            }
            CryptCATAdminReleaseCatalogContext(cat, ci, 0);
        }
        CryptCATAdminReleaseContext(cat, 0);
        if (r.signerFlags & TGC_SGF_CATALOG) break;
    }
}

// ------------------------------------------------------------------------------------
// PE parsing
// ------------------------------------------------------------------------------------
void ParsePe(const View& v, PeReport& r) {
    auto* dos = v.At<IMAGE_DOS_HEADER>(0);
    if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE) { r.peFlags |= TGC_PEF_NOT_PE; return; }
    uint64_t ntOff = (uint32_t)dos->e_lfanew;
    auto* sig = v.At<DWORD>(ntOff);
    auto* fh = v.At<IMAGE_FILE_HEADER>(ntOff + 4);
    if (!sig || *sig != IMAGE_NT_SIGNATURE || !fh) { r.peFlags |= TGC_PEF_NOT_PE; return; }

    r.machine = fh->Machine;
    r.characteristics = fh->Characteristics;
    r.timeDateStamp = fh->TimeDateStamp;
    if (fh->Characteristics & IMAGE_FILE_DLL) r.peFlags |= TGC_PEF_DLL;

    uint64_t optOff = ntOff + 4 + sizeof(IMAGE_FILE_HEADER);
    auto* magic = v.At<WORD>(optOff);
    if (!magic) { r.peFlags |= TGC_PEF_PARSE_ERROR; return; }
    bool pe64 = (*magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC);
    const IMAGE_DATA_DIRECTORY* dirs = nullptr;
    DWORD numDirs = 0;
    uint64_t imageBase = 0;
    DWORD sizeOfHeaders = 0;
    if (pe64) {
        auto* oh = v.At<IMAGE_OPTIONAL_HEADER64>(optOff);
        if (!oh) { r.peFlags |= TGC_PEF_PARSE_ERROR; return; }
        dirs = oh->DataDirectory; numDirs = std::min<DWORD>(oh->NumberOfRvaAndSizes, 16);
        imageBase = oh->ImageBase; sizeOfHeaders = oh->SizeOfHeaders;
    } else if (*magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        auto* oh = v.At<IMAGE_OPTIONAL_HEADER32>(optOff);
        if (!oh) { r.peFlags |= TGC_PEF_PARSE_ERROR; return; }
        dirs = oh->DataDirectory; numDirs = std::min<DWORD>(oh->NumberOfRvaAndSizes, 16);
        imageBase = oh->ImageBase; sizeOfHeaders = oh->SizeOfHeaders;
    } else {
        r.peFlags |= TGC_PEF_PARSE_ERROR; return;
    }

    uint64_t secOff = optOff + fh->SizeOfOptionalHeader;
    uint32_t nsec = std::min<uint32_t>(fh->NumberOfSections, 96);
    if (!v.In(secOff, (uint64_t)nsec * sizeof(IMAGE_SECTION_HEADER))) { r.peFlags |= TGC_PEF_PARSE_ERROR; return; }
    auto* secs = reinterpret_cast<const IMAGE_SECTION_HEADER*>(v.p + secOff);
    r.numSections = nsec;

    uint64_t endOfRaw = sizeOfHeaders;
    static const char* packerNames[] = { "UPX0", "UPX1", "UPX2", ".aspack", ".adata", ".MPRESS1", ".MPRESS2", ".themida",
                                         ".vmp0", ".vmp1", ".vmp2", ".petite", ".nsp0", ".nsp1", "PEC2", ".enigma1", ".packed" };
    for (uint32_t i = 0; i < nsec; i++) {
        const auto& s = secs[i];
        DWORD ch = s.Characteristics;
        if ((ch & IMAGE_SCN_MEM_EXECUTE) && (ch & IMAGE_SCN_MEM_WRITE)) r.rwxSections++;
        char nm[9] = {};
        memcpy(nm, s.Name, 8);
        for (auto pn : packerNames) if (_stricmp(nm, pn) == 0) r.peFlags |= TGC_PEF_PACKER_NAME;
        uint64_t rawEnd = (uint64_t)s.PointerToRawData + s.SizeOfRawData;
        if (s.SizeOfRawData && v.In(s.PointerToRawData, s.SizeOfRawData)) {
            r.maxEntropyX100 = std::max(r.maxEntropyX100, EntropyX100(v.p + s.PointerToRawData, s.SizeOfRawData));
        }
        if (s.SizeOfRawData) endOfRaw = std::max(endOfRaw, rawEnd);
    }
    if (endOfRaw < v.n) r.peFlags |= TGC_PEF_OVERLAY;   // includes Authenticode blob; SIEM can subtract dir[4]

    auto rvaToOff = [&](uint64_t rva) -> uint64_t {
        for (uint32_t i = 0; i < nsec; i++) {
            const auto& s = secs[i];
            uint64_t span = std::max<uint64_t>(s.Misc.VirtualSize, s.SizeOfRawData);
            if (rva >= s.VirtualAddress && rva < (uint64_t)s.VirtualAddress + span) {
                uint64_t off = (uint64_t)s.PointerToRawData + (rva - s.VirtualAddress);
                return off < v.n ? off : UINT64_MAX;
            }
        }
        return rva < sizeOfHeaders && rva < v.n ? rva : UINT64_MAX;
    };
    auto dir = [&](int i) -> IMAGE_DATA_DIRECTORY { return (DWORD)i < numDirs ? dirs[i] : IMAGE_DATA_DIRECTORY{}; };

    if (dir(IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR).VirtualAddress) r.peFlags |= TGC_PEF_DOTNET;
    if (dir(IMAGE_DIRECTORY_ENTRY_TLS).VirtualAddress) r.peFlags |= TGC_PEF_TLS;

    std::string imphashInput;
    size_t budget = 65536;   // total thunks across all DLLs

    auto walkThunks = [&](const std::string& dll, uint64_t intRva, bool vaBased, bool forImphash) {
        uint64_t off = rvaToOff(vaBased ? intRva - imageBase : intRva);
        if (off == UINT64_MAX) return;
        std::string dllLower = dll;
        for (auto& c : dllLower) c = (char)tolower((unsigned char)c);
        std::string libForHash = dllLower;
        for (const char* ext : { ".dll", ".sys", ".ocx" }) {
            size_t el = strlen(ext);
            if (libForHash.size() > el && libForHash.compare(libForHash.size() - el, el, ext) == 0) {
                libForHash.resize(libForHash.size() - el);
                break;
            }
        }
        for (; budget; budget--) {
            uint64_t thunk;
            bool byOrdinal;
            uint32_t ordinal = 0;
            if (pe64) {
                auto* t = v.At<uint64_t>(off); if (!t || !*t) break;
                thunk = *t; byOrdinal = (thunk & IMAGE_ORDINAL_FLAG64) != 0; ordinal = (uint32_t)(thunk & 0xFFFF);
                off += 8;
            } else {
                auto* t = v.At<uint32_t>(off); if (!t || !*t) break;
                thunk = *t; byOrdinal = (thunk & IMAGE_ORDINAL_FLAG32) != 0; ordinal = (uint32_t)(thunk & 0xFFFF);
                off += 4;
            }
            std::string fn;
            if (byOrdinal) {
                fn = "ord" + std::to_string(ordinal);
            } else {
                uint64_t hnRva = (thunk & 0x7FFFFFFF);
                uint64_t hn = rvaToOff(vaBased ? hnRva - imageBase : hnRva);
                if (hn == UINT64_MAX) continue;
                fn = v.CStr(hn + 2);
            }
            r.importCount++;
            r.imports.push_back(Widen(dllLower + "!" + fn));
            if (!byOrdinal) {
                if (const char* cat = LookupApi(fn)) r.suspicious.push_back(Widen(std::string(cat) + "|" + dllLower + "!" + fn));
            }
            if (forImphash) {
                std::string f = fn;
                for (auto& c : f) c = (char)tolower((unsigned char)c);
                if (!imphashInput.empty()) imphashInput.push_back(',');
                imphashInput += libForHash + "." + f;
            }
        }
    };

    // Regular imports
    auto imp = dir(IMAGE_DIRECTORY_ENTRY_IMPORT);
    if (imp.VirtualAddress) {
        uint64_t off = rvaToOff(imp.VirtualAddress);
        for (int i = 0; off != UINT64_MAX && i < 4096; i++, off += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
            auto* d = v.At<IMAGE_IMPORT_DESCRIPTOR>(off);
            if (!d || (!d->Name && !d->FirstThunk)) break;
            uint64_t nameOff = rvaToOff(d->Name);
            std::string dll = nameOff == UINT64_MAX ? "?" : v.CStr(nameOff);
            walkThunks(dll, d->OriginalFirstThunk ? d->OriginalFirstThunk : d->FirstThunk, false, true);
        }
    }
    // Delay-load imports (often used to hide sensitive APIs from a casual look)
    auto dl = dir(IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT);
    if (dl.VirtualAddress) {
        uint64_t off = rvaToOff(dl.VirtualAddress);
        for (int i = 0; off != UINT64_MAX && i < 1024; i++, off += sizeof(IMAGE_DELAYLOAD_DESCRIPTOR)) {
            auto* d = v.At<IMAGE_DELAYLOAD_DESCRIPTOR>(off);
            if (!d || !d->DllNameRVA) break;
            bool vaBased = (d->Attributes.AllAttributes & 1) == 0;
            uint64_t nameOff = rvaToOff(vaBased ? d->DllNameRVA - imageBase : d->DllNameRVA);
            std::string dll = nameOff == UINT64_MAX ? "?" : v.CStr(nameOff);
            walkThunks(dll, d->ImportNameTableRVA, vaBased, false);
        }
    }
    if (r.importCount == 0) r.peFlags |= TGC_PEF_NO_IMPORTS;
    if (!imphashInput.empty()) Hash(BCRYPT_MD5_ALGORITHM, (const uint8_t*)imphashInput.data(), imphashInput.size(), r.imphash, 16);
}

// SEH wrapper: the mapped view can fault (file truncated underneath us, network share
// vanished). Kept free of objects with destructors so __try is allowed here.
bool HashAndParseGuarded(const uint8_t* p, size_t n, PeReport* r) {
    __try {
        Hash(BCRYPT_SHA256_ALGORITHM, p, n, r->sha256, 32);
        ParsePe(View{ p, n }, *r);
        return true;
    } __except (GetExceptionCode() == EXCEPTION_IN_PAGE_ERROR ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        r->peFlags |= TGC_PEF_PARSE_ERROR;
        return false;
    }
}

struct CacheEntry {
    uint64_t size;
    uint64_t mtime;
    std::shared_ptr<const PeReport> report;
};
std::mutex gCacheMu;
std::unordered_map<std::wstring, CacheEntry> gCache;

} // namespace

std::shared_ptr<const PeReport> AnalyzeImage(const std::wstring& ntPath, bool& isNew) {
    isNew = false;
    std::wstring win32 = NtPathToWin32(ntPath);
    HANDLE h = CreateFileW(win32.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return nullptr;

    BY_HANDLE_FILE_INFORMATION bhi{};
    GetFileInformationByHandle(h, &bhi);
    uint64_t size = ((uint64_t)bhi.nFileSizeHigh << 32) | bhi.nFileSizeLow;
    uint64_t mtime = ((uint64_t)bhi.ftLastWriteTime.dwHighDateTime << 32) | bhi.ftLastWriteTime.dwLowDateTime;
    std::wstring key = ToLower(ntPath);
    {
        std::lock_guard lk(gCacheMu);
        auto it = gCache.find(key);
        if (it != gCache.end() && it->second.size == size && it->second.mtime == mtime) {
            CloseHandle(h);
            return it->second.report;
        }
    }

    auto r = std::make_shared<PeReport>();
    r->path = ntPath;
    r->fileSize = size;
    VerifySignature(h, win32, *r);

    const uint64_t kMaxMap = 256ull << 20;
    if (size) {
        HANDLE m = CreateFileMappingW(h, nullptr, PAGE_READONLY, 0, 0, nullptr);
        if (m) {
            size_t viewSize = (size_t)std::min(size, kMaxMap);
            const uint8_t* p = (const uint8_t*)MapViewOfFile(m, FILE_MAP_READ, 0, 0, viewSize);
            if (p) {
                if (size > kMaxMap) r->peFlags |= TGC_PEF_HASH_PARTIAL;
                HashAndParseGuarded(p, viewSize, r.get());
                UnmapViewOfFile(p);
            }
            CloseHandle(m);
        }
    }
    CloseHandle(h);

    std::lock_guard lk(gCacheMu);
    if (gCache.size() > 100000) gCache.clear();   // crude bound
    gCache[key] = CacheEntry{ size, mtime, r };
    isNew = true;
    return r;
}

void EmitImageAnalysis(std::vector<uint8_t>& out, const PeReport& r, uint32_t pid) {
    RecordBuilder b(out);
    auto* e = b.Begin<TGC_IMAGE_ANALYSIS>(TGC_EV_IMAGE_ANALYSIS, pid);
    e->SignatureStatus = r.sigStatus;
    e->SignerFlags = r.signerFlags;
    e->Machine = r.machine;
    e->Characteristics = r.characteristics;
    e->NumberOfSections = r.numSections;
    e->RwxSections = r.rwxSections;
    e->ImportCount = r.importCount;
    e->SuspiciousCount = (uint32_t)r.suspicious.size();
    e->MaxSectionEntropyX100 = r.maxEntropyX100;
    e->PeFlags = r.peFlags;
    e->TimeDateStamp = r.timeDateStamp;
    e->FileSize = r.fileSize;
    memcpy(e->Sha256, r.sha256, 32);
    memcpy(e->ImpHash, r.imphash, 16);

    auto join = [](const std::vector<std::wstring>& v) {
        std::wstring s;
        for (auto& x : v) { s += x; s.push_back(L'\n'); }
        return s;
    };
    b.VarW(TGC_OFS(TGC_IMAGE_ANALYSIS, Path), r.path);
    b.VarW(TGC_OFS(TGC_IMAGE_ANALYSIS, Signer), r.signer);
    b.VarW(TGC_OFS(TGC_IMAGE_ANALYSIS, SuspiciousApis), join(r.suspicious));
    b.VarW(TGC_OFS(TGC_IMAGE_ANALYSIS, AllImports), join(r.imports));
    b.End();
}

} // namespace tgc
