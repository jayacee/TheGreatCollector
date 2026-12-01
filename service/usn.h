// usn.h - NTFS change journal reader (BLUEPRINT-USERMODE.md 2.2): the durable gap filler.
// ETW only sees what happens while the session runs; the journal also records what changed
// while the service was stopped, crashed or dropping buffers. The position per volume is saved,
// so a restart resumes exactly where it stopped, and a journal reset or wrap is reported as a gap.
#pragma once
#include "common.h"
#include <map>

namespace tgc {

struct UsnOptions {
    bool enabled = true;
    bool closeOnly = true;     // one record per closed handle, carrying all its change reasons
    uint32_t pollMs = 2000;
};

class UsnJournalReader {
public:
    UsnJournalReader(BatchingSink& sink, std::wstring stateFile, UsnOptions opt)
        : sink_(sink), stateFile_(std::move(stateFile)), opt_(opt) {}
    ~UsnJournalReader() { Stop(); }
    void Start();
    void Stop();
    std::atomic<uint64_t> records{ 0 };

private:
    struct Volume {
        std::wstring guidPath;     // \\?\Volume{...}\ (as FindFirstVolume returns it)
        HANDLE h = INVALID_HANDLE_VALUE;
        uint64_t journalId = 0;
        int64_t nextUsn = 0;
        bool resumed = false;
    };
    void Run();
    void OpenVolumes();
    void ReadVolume(Volume& v, std::vector<uint8_t>& out);
    void LoadState();
    void SaveState();

    BatchingSink& sink_;
    std::wstring stateFile_;
    UsnOptions opt_;
    std::vector<Volume> vols_;
    std::map<std::wstring, std::pair<uint64_t, int64_t>> saved_;   // volume -> (journal id, next usn)
    HANDLE stop_ = nullptr;
    std::thread th_;
};

} // namespace tgc
