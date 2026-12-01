// secure_channel.h - authenticated, encrypted framing over a local named pipe.
//
// Threat model (local machine):
//   * Pipe squatting / fake server: a malicious process creates the pipe first or
//     impersonates the service. Defeated: the server proves possession of a
//     persisted, non-exportable ECDSA P-256 machine key whose public half the
//     client pins (pipe_identity.pub). Server also uses FILE_FLAG_FIRST_PIPE_INSTANCE.
//   * Unauthorised reader: blocked by the pipe DACL + token/group check on the
//     server side (OS authentication) before any data flows.
//   * Tampering / replay / reordering inside the stream: AES-256-GCM with the frame
//     header as AAD and a strictly increasing per-direction sequence in the nonce.
//   * Passive observation by another process: confidentiality from ephemeral ECDH
//     (forward secrecy per connection).
//   Out of scope: an attacker already running as SYSTEM / kernel on the box.
#pragma once
#include "tgc_protocol.h"
#include <bcrypt.h>
#include <ncrypt.h>
#include <cstdint>
#include <functional>
#include <vector>
#include <string>

namespace tgc {

bool PipeReadExact(HANDLE pipe, void* buf, DWORD len);
bool PipeWriteAll(HANDLE pipe, const void* buf, DWORD len);

class SecureChannel {
public:
    SecureChannel() = default;
    ~SecureChannel();
    SecureChannel(const SecureChannel&) = delete;
    SecureChannel& operator=(const SecureChannel&) = delete;

    // Server side: identityKey = persisted NCrypt ECDSA P-256 key.
    // `authorize` runs after the ClientHello has been read (a named-pipe server can only
    // impersonate its client once data has been read) and before anything is sent.
    bool ServerHandshake(HANDLE pipe, NCRYPT_KEY_HANDLE identityKey, uint32_t& subscribeMask, std::wstring& err,
                         const std::function<bool(std::wstring&)>& authorize);
    // Client side: pinnedServerKey = BCRYPT_ECCPUBLIC_BLOB exported by the server.
    bool ClientHandshake(HANDLE pipe, const std::vector<uint8_t>& pinnedServerKey, uint32_t subscribeMask, std::wstring& err);

    bool Send(HANDLE pipe, uint32_t frameType, const uint8_t* data, uint32_t len);
    bool Recv(HANDLE pipe, uint32_t& frameType, std::vector<uint8_t>& out);

private:
    bool DeriveKeys(BCRYPT_SECRET_HANDLE secret, const uint8_t th[32], bool isServer);

    BCRYPT_KEY_HANDLE sendKey_ = nullptr;
    BCRYPT_KEY_HANDLE recvKey_ = nullptr;
    uint32_t sendDir_ = 0, recvDir_ = 0;
    uint64_t sendSeq_ = 0, recvSeq_ = 0;
    std::vector<uint8_t> scratch_;
};

// Server identity key management (machine key store, non-exportable private key).
NCRYPT_KEY_HANDLE LoadOrCreateIdentityKey(std::vector<uint8_t>& publicBlob, std::wstring& err);

} // namespace tgc
