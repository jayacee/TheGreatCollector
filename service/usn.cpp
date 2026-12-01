// usn.cpp - see usn.h.
#include "usn.h"
#include <winioctl.h>
#include <fstream>
#include <sstream>

namespace tgc {

void UsnJournalReader::Start() {
    if (!opt_.enabled) return;
    stop_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    th_ = std::thread([this] { Run(); });
}

void UsnJournalReader::Stop() {
    if (stop_) SetEvent(stop_);
    if (th_.joinable()) th_.join();
    for (auto& v : vols_) if (v.h != INVALID_HANDLE_VALUE) CloseHandle(v.h);
    vols_.clear();
    if (stop_) { CloseHandle(stop_); stop_ = nullptr; }
}

void UsnJournalReader::LoadState() {
    std::wifstream f(stateFile_);
    std::wstring vol;
    uint64_t id;
    int64_t usn;
    while (f >> vol >> id >> usn) saved_[vol] = { id, usn };
}

void UsnJournalReader::SaveState() {
    std::wstring tmp = stateFile_ + L".tmp";
    {
        std::wofstream f(tmp, std::ios::trunc);
        for (const auto& v : vols_) f << v.guidPath << L" " << v.journalId << L" " << v.nextUsn << L"\n";
    }
    MoveFileExW(tmp.c_str(), stateFile_.c_str(), MOVEFILE_REPLACE_EXISTING);
}

void UsnJournalReader::OpenVolumes() {
    wchar_t name[MAX_PATH];
    HANDLE fv = FindFirstVolumeW(name, MAX_PATH);
    if (fv == INVALID_HANDLE_VALUE) return;
    std::vector<uint8_t> out;
    do {
        std::wstring guid = name;                                     // volume GUID path, with trailing backslash
        wchar_t fs[MAX_PATH] = {};
        if (GetDriveTypeW(guid.c_str()) != DRIVE_FIXED) continue;
        if (!GetVolumeInformationW(guid.c_str(), nullptr, 0, nullptr, nullptr, nullptr, fs, MAX_PATH) || _wcsicmp(fs, L"NTFS") != 0) continue;
        std::wstring dev = guid.substr(0, guid.size() - 1);           // no trailing backslash: opens the volume
        HANDLE h = CreateFileW(dev.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) { Log(L"usn: cannot open %s (%lu)", dev.c_str(), GetLastError()); continue; }
        USN_JOURNAL_DATA_V0 jd{};
        DWORD n = 0;
        if (!DeviceIoControl(h, FSCTL_QUERY_USN_JOURNAL, nullptr, 0, &jd, sizeof(jd), &n, nullptr)) {
            // No journal on this volume. Creating one changes the volume, so we only report it.
            Log(L"usn: no active change journal on %s (%lu); not creating one", guid.c_str(), GetLastError());
            CloseHandle(h);
            continue;
        }
        Volume v;
        v.guidPath = guid;
        v.h = h;
        v.journalId = jd.UsnJournalID;
        auto s = saved_.find(guid);
        std::vector<uint8_t> rec;
        if (s == saved_.end()) {
            v.nextUsn = jd.NextUsn;                                   // first run: start now, not from history
        } else if (s->second.first == jd.UsnJournalID && s->second.second >= jd.FirstUsn && s->second.second <= jd.NextUsn) {
            v.nextUsn = s->second.second;                             // resume: catch up on what changed while stopped
            v.resumed = true;
        } else {
            // Journal deleted/recreated, or wrapped past our position: changes were lost.
            v.nextUsn = jd.NextUsn;
            RecordBuilder b(out);
            auto* e = b.Begin<TGC_USN_EVENT>(TGC_EV_USN, 0);
            e->H.Flags |= TGC_EVF_DATA_UNAVAILABLE;
            e->Flags = TGC_USNF_GAP;
            e->Usn = jd.NextUsn;
            b.VarW(TGC_OFS(TGC_USN_EVENT, Volume), guid);
            b.End();
            Log(L"usn: GAP on %s (journal %s, saved position no longer available)", guid.c_str(),
                s->second.first == jd.UsnJournalID ? L"wrapped" : L"recreated");
        }
        Log(L"usn: %s journal 0x%llx from usn %lld (%s)", guid.c_str(), v.journalId, v.nextUsn,
            v.resumed ? L"resumed" : L"new position");
        vols_.push_back(v);
    } while (FindNextVolumeW(fv, name, MAX_PATH));
    FindVolumeClose(fv);
    sink_.Append(out);
}

void UsnJournalReader::ReadVolume(Volume& v, std::vector<uint8_t>& out) {
    std::vector<uint8_t> buf(256 * 1024);
    for (int rounds = 0; rounds < 64; rounds++) {                    // bounded catch-up per poll
        READ_USN_JOURNAL_DATA_V0 rd{};
        rd.StartUsn = v.nextUsn;
        rd.ReasonMask = 0xFFFFFFFF;
        rd.ReturnOnlyOnClose = opt_.closeOnly ? 1 : 0;
        rd.UsnJournalID = v.journalId;
        DWORD n = 0;
        if (!DeviceIoControl(v.h, FSCTL_READ_USN_JOURNAL, &rd, sizeof(rd), buf.data(), (DWORD)buf.size(), &n, nullptr)) {
            DWORD e = GetLastError();
            if (e == ERROR_JOURNAL_ENTRY_DELETED || e == ERROR_JOURNAL_DELETE_IN_PROGRESS || e == ERROR_INVALID_PARAMETER) {
                Log(L"usn: journal on %s changed (%lu): reopening", v.guidPath.c_str(), e);
                CloseHandle(v.h);
                v.h = INVALID_HANDLE_VALUE;
            }
            return;
        }
        if (n < sizeof(USN)) return;
        USN next = *reinterpret_cast<USN*>(buf.data());
        size_t off = sizeof(USN);
        while (off + sizeof(USN_RECORD_V2) <= n) {
            auto* r = reinterpret_cast<USN_RECORD_V2*>(buf.data() + off);
            if (r->RecordLength == 0 || off + r->RecordLength > n) break;
            if (r->MajorVersion == 2 && (DWORD)r->FileNameOffset + r->FileNameLength <= r->RecordLength) {
                std::wstring_view fname(reinterpret_cast<const wchar_t*>(reinterpret_cast<const uint8_t*>(r) + r->FileNameOffset),
                                        r->FileNameLength / sizeof(wchar_t));
                // our own files would otherwise feed back into the journal stream
                bool own = fname == L"collector.log" || fname.rfind(L"tgcspool-", 0) == 0 || fname.rfind(L"usn_state", 0) == 0;
                if (!own) {
                    RecordBuilder b(out);
                    auto* e = b.Begin<TGC_USN_EVENT>(TGC_EV_USN, 0, 0, r->TimeStamp.QuadPart);
                    e->Usn = r->Usn;
                    e->FileReference = r->FileReferenceNumber;
                    e->ParentReference = r->ParentFileReferenceNumber;
                    e->Reason = r->Reason;
                    e->SourceInfo = r->SourceInfo;
                    e->FileAttributes = r->FileAttributes;
                    if (v.resumed) { e->Flags |= TGC_USNF_RESUMED; v.resumed = false; }
                    b.VarW(TGC_OFS(TGC_USN_EVENT, Volume), v.guidPath);
                    b.VarW(TGC_OFS(TGC_USN_EVENT, FileName), fname);
                    b.End();
                    records++;
                }
            }
            off += r->RecordLength;
        }
        v.nextUsn = next;
        if (out.size() > (512u << 10)) { sink_.Append(out); out.clear(); }
        if (n <= sizeof(USN) + 64) return;                           // caught up
    }
}

void UsnJournalReader::Run() {
    SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);
    LoadState();
    OpenVolumes();
    ULONGLONG lastSave = GetTickCount64(), lastReopen = GetTickCount64();
    do {
        std::vector<uint8_t> out;
        for (auto& v : vols_) if (v.h != INVALID_HANDLE_VALUE) ReadVolume(v, out);
        sink_.Append(out);
        if (GetTickCount64() - lastSave > 10000) { SaveState(); lastSave = GetTickCount64(); }
        bool lost = false;
        for (auto& v : vols_) lost |= v.h == INVALID_HANDLE_VALUE;
        if (lost && GetTickCount64() - lastReopen > 30000) {
            // Reopen with our current positions as the saved state, so a recreated or wrapped
            // journal is reported as a GAP instead of silently starting over.
            for (auto& v : vols_) {
                saved_[v.guidPath] = { v.journalId, v.nextUsn };
                if (v.h != INVALID_HANDLE_VALUE) CloseHandle(v.h);
            }
            vols_.clear();
            OpenVolumes();
            lastReopen = GetTickCount64();
        }
    } while (WaitForSingleObject(stop_, opt_.pollMs) == WAIT_TIMEOUT);
    // final drain so a clean stop leaves nothing unread
    std::vector<uint8_t> out;
    for (auto& v : vols_) if (v.h != INVALID_HANDLE_VALUE) ReadVolume(v, out);
    sink_.Append(out);
    SaveState();
}

} // namespace tgc
