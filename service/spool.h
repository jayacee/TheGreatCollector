// spool.h - encrypted on-disk queue for telemetry produced while no consumer is connected
// (BLUEPRINT-USERMODE.md 7.1): "too much rather than too little", so nothing is lost across
// consumer restarts or before the first consumer connects (start-up snapshots included).
//
//   directory   %ProgramData%\TheGreatCollector\spool  (DACL: SYSTEM only)
//   key         spool.key: 256-bit AES key protected with DPAPI under the service's own (SYSTEM)
//               credentials, so only a SYSTEM process on this machine can decrypt it
//   segments    tgcspool-<FILETIME hex>.bin, rotated at 64 MiB, oldest deleted at the size cap
//   record      [u32 plainLen][u8 nonce[12]][u8 tag[16]][ciphertext], AES-256-GCM,
//               AAD = "TGCSPOOL1" || plainLen. A tampered record ends that segment's replay.
#pragma once
#include "common.h"
#include <bcrypt.h>

namespace tgc {

class Spool {
public:
    ~Spool();
    bool Open(const std::wstring& dir, uint64_t maxBytes, std::wstring& err);
    bool Append(const std::vector<uint8_t>& batch);
    // Replays everything spooled, oldest first; send() returns false to stop (consumer gone):
    // the remaining segments stay for the next consumer. Returns batches replayed.
    // The lock is held only between segments, so Append() keeps working during a long replay
    // (new batches land behind the backlog and are replayed in the same call).
    size_t Drain(const std::function<bool(const uint8_t*, size_t)>& send);
    bool Empty();
    bool IsOpen() const { return key_ != nullptr; }

    std::atomic<uint64_t> bytesOnDisk{ 0 }, batchesWritten{ 0 }, batchesReplayed{ 0 }, bytesDropped{ 0 };

private:
    bool LoadOrCreateKey(std::wstring& err);
    bool OpenSegment();
    void CloseSegment();
    void EnforceCap();
    std::vector<std::wstring> Segments();     // oldest first

    std::wstring dir_;
    uint64_t maxBytes_ = 0;
    BCRYPT_KEY_HANDLE key_ = nullptr;
    std::mutex mu_;
    HANDLE seg_ = INVALID_HANDLE_VALUE;
    std::wstring segPath_;                    // segment being written (empty when none)
    std::wstring reading_;                    // segment being replayed: never deleted by the cap
    uint64_t segBytes_ = 0;
};

} // namespace tgc
