// secure_channel.cpp - see secure_channel.h for the threat model.
#include "secure_channel.h"
#include <sddl.h>
#include <cstring>
#include <initializer_list>
#include <utility>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "ncrypt.lib")
#pragma comment(lib, "advapi32.lib")

namespace tgc {
namespace {

constexpr char     kTranscriptLabel[] = "TGC-HS-v1";
constexpr char     kLabelC2S[] = "TGC c2s";
constexpr char     kLabelS2C[] = "TGC s2c";
constexpr uint32_t kDirS2C = 1;
constexpr uint32_t kDirC2S = 2;
constexpr wchar_t  kIdentityKeyName[] = L"TheGreatCollector-PipeIdentity-v1";

inline bool Ok(NTSTATUS s) { return s >= 0; }

HANDLE ThreadIoEvent() {
    thread_local struct Ev {
        HANDLE h = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        ~Ev() { if (h) CloseHandle(h); }
    } ev;
    return ev.h;
}

bool PipeIo(HANDLE pipe, void* buf, DWORD len, bool write) {
    auto* p = static_cast<uint8_t*>(buf);
    while (len) {
        OVERLAPPED ov{};
        ov.hEvent = ThreadIoEvent();
        ResetEvent(ov.hEvent);
        DWORD n = 0;
        BOOL ok = write ? WriteFile(pipe, p, len, &n, &ov) : ReadFile(pipe, p, len, &n, &ov);
        if (!ok && GetLastError() == ERROR_IO_PENDING) ok = GetOverlappedResult(pipe, &ov, &n, TRUE);
        if (!ok || n == 0) return false;
        p += n;
        len -= n;
    }
    return true;
}

bool Sha256(std::initializer_list<std::pair<const void*, size_t>> parts, uint8_t out[32]) {
    BCRYPT_HASH_HANDLE h = nullptr;
    if (!Ok(BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, &h, nullptr, 0, nullptr, 0, 0))) return false;
    bool ok = true;
    for (auto& part : parts) {
        ok = ok && Ok(BCryptHashData(h, (PUCHAR)part.first, (ULONG)part.second, 0));
    }
    ok = ok && Ok(BCryptFinishHash(h, out, 32, 0));
    BCryptDestroyHash(h);
    return ok;
}

struct Ephemeral {
    BCRYPT_KEY_HANDLE key = nullptr;
    uint8_t pub[64]{};
    ~Ephemeral() { if (key) BCryptDestroyKey(key); }
    bool Generate() {
        if (!Ok(BCryptGenerateKeyPair(BCRYPT_ECDH_P256_ALG_HANDLE, &key, 256, 0))) return false;
        if (!Ok(BCryptFinalizeKeyPair(key, 0))) return false;
        uint8_t blob[sizeof(BCRYPT_ECCKEY_BLOB) + 64];
        ULONG cb = 0;
        if (!Ok(BCryptExportKey(key, nullptr, BCRYPT_ECCPUBLIC_BLOB, blob, sizeof(blob), &cb, 0))) return false;
        if (cb != sizeof(blob)) return false;
        memcpy(pub, blob + sizeof(BCRYPT_ECCKEY_BLOB), 64);
        return true;
    }
};

// Imports the peer's X||Y. CNG validates that the point is on the curve.
BCRYPT_KEY_HANDLE ImportPeer(const uint8_t pub[64]) {
    uint8_t blob[sizeof(BCRYPT_ECCKEY_BLOB) + 64];
    auto* h = reinterpret_cast<BCRYPT_ECCKEY_BLOB*>(blob);
    h->dwMagic = BCRYPT_ECDH_PUBLIC_P256_MAGIC;
    h->cbKey = 32;
    memcpy(blob + sizeof(BCRYPT_ECCKEY_BLOB), pub, 64);
    BCRYPT_KEY_HANDLE k = nullptr;
    if (!Ok(BCryptImportKeyPair(BCRYPT_ECDH_P256_ALG_HANDLE, nullptr, BCRYPT_ECCPUBLIC_BLOB, &k, blob, sizeof(blob), 0)))
        return nullptr;
    return k;
}

BCRYPT_KEY_HANDLE KdfToAesKey(BCRYPT_SECRET_HANDLE secret, const char* label, const uint8_t th[32]) {
    BCryptBuffer bufs[3];
    bufs[0] = { (ULONG)((wcslen(BCRYPT_SHA256_ALGORITHM) + 1) * sizeof(wchar_t)), KDF_HASH_ALGORITHM,
                (PVOID)BCRYPT_SHA256_ALGORITHM };
    bufs[1] = { (ULONG)strlen(label), KDF_SECRET_PREPEND, (PVOID)label };
    bufs[2] = { 32, KDF_SECRET_APPEND, (PVOID)th };
    BCryptBufferDesc desc{ BCRYPTBUFFER_VERSION, 3, bufs };

    uint8_t key[32];
    ULONG cb = 0;
    BCRYPT_KEY_HANDLE k = nullptr;
    if (Ok(BCryptDeriveKey(secret, BCRYPT_KDF_HASH, &desc, key, sizeof(key), &cb, 0)) && cb == sizeof(key)) {
        if (!Ok(BCryptGenerateSymmetricKey(BCRYPT_AES_GCM_ALG_HANDLE, &k, nullptr, 0, key, sizeof(key), 0))) k = nullptr;
    }
    SecureZeroMemory(key, sizeof(key));
    return k;
}

void MakeNonce(uint8_t nonce[12], uint32_t dir, uint64_t seq) {
    memcpy(nonce, &dir, 4);
    memcpy(nonce + 4, &seq, 8);
}

bool Random(void* p, ULONG n) {
    return Ok(BCryptGenRandom(nullptr, (PUCHAR)p, n, BCRYPT_USE_SYSTEM_PREFERRED_RNG));
}

} // namespace

bool PipeReadExact(HANDLE pipe, void* buf, DWORD len) { return PipeIo(pipe, buf, len, false); }
bool PipeWriteAll(HANDLE pipe, const void* buf, DWORD len) { return PipeIo(pipe, const_cast<void*>(buf), len, true); }

SecureChannel::~SecureChannel() {
    if (sendKey_) BCryptDestroyKey(sendKey_);
    if (recvKey_) BCryptDestroyKey(recvKey_);
}

bool SecureChannel::DeriveKeys(BCRYPT_SECRET_HANDLE secret, const uint8_t th[32], bool isServer) {
    BCRYPT_KEY_HANDLE c2s = KdfToAesKey(secret, kLabelC2S, th);
    BCRYPT_KEY_HANDLE s2c = KdfToAesKey(secret, kLabelS2C, th);
    if (!c2s || !s2c) {
        if (c2s) BCryptDestroyKey(c2s);
        if (s2c) BCryptDestroyKey(s2c);
        return false;
    }
    if (isServer) { sendKey_ = s2c; recvKey_ = c2s; sendDir_ = kDirS2C; recvDir_ = kDirC2S; }
    else          { sendKey_ = c2s; recvKey_ = s2c; sendDir_ = kDirC2S; recvDir_ = kDirS2C; }
    sendSeq_ = recvSeq_ = 0;
    return true;
}

bool SecureChannel::ServerHandshake(HANDLE pipe, NCRYPT_KEY_HANDLE identityKey, uint32_t& subscribeMask, std::wstring& err,
                                    const std::function<bool(std::wstring&)>& authorize) {
    TGC_CLIENT_HELLO ch{};
    if (!PipeReadExact(pipe, &ch, sizeof(ch))) { err = L"read ClientHello"; return false; }
    if (authorize && !authorize(err)) return false;
    if (ch.Magic != TGC_HANDSHAKE_MAGIC || ch.Version != TGC_PROTOCOL_VERSION) { err = L"bad ClientHello"; return false; }
    subscribeMask = ch.SubscribeMask;

    Ephemeral eph;
    if (!eph.Generate()) { err = L"ECDH keygen"; return false; }

    TGC_SERVER_HELLO sh{};
    sh.Magic = TGC_HANDSHAKE_MAGIC;
    sh.Version = TGC_PROTOCOL_VERSION;
    memcpy(sh.EphemeralPublic, eph.pub, 64);
    if (!Random(sh.Nonce, sizeof(sh.Nonce))) { err = L"rng"; return false; }

    uint8_t th[32];
    if (!Sha256({ { kTranscriptLabel, sizeof(kTranscriptLabel) - 1 }, { &ch, sizeof(ch) },
                  { &sh, offsetof(TGC_SERVER_HELLO, Signature) } }, th)) { err = L"hash"; return false; }

    DWORD cbSig = 0;
    if (NCryptSignHash(identityKey, nullptr, th, sizeof(th), sh.Signature, sizeof(sh.Signature), &cbSig, NCRYPT_SILENT_FLAG) != ERROR_SUCCESS ||
        cbSig != sizeof(sh.Signature)) { err = L"sign"; return false; }

    if (!PipeWriteAll(pipe, &sh, sizeof(sh))) { err = L"write ServerHello"; return false; }

    BCRYPT_KEY_HANDLE peer = ImportPeer(ch.EphemeralPublic);
    if (!peer) { err = L"bad client public key"; return false; }
    BCRYPT_SECRET_HANDLE secret = nullptr;
    bool ok = Ok(BCryptSecretAgreement(eph.key, peer, &secret, 0)) && DeriveKeys(secret, th, true);
    if (secret) BCryptDestroySecret(secret);
    BCryptDestroyKey(peer);
    if (!ok) err = L"key agreement";
    return ok;
}

bool SecureChannel::ClientHandshake(HANDLE pipe, const std::vector<uint8_t>& pinnedServerKey, uint32_t subscribeMask, std::wstring& err) {
    Ephemeral eph;
    if (!eph.Generate()) { err = L"ECDH keygen"; return false; }

    TGC_CLIENT_HELLO ch{};
    ch.Magic = TGC_HANDSHAKE_MAGIC;
    ch.Version = TGC_PROTOCOL_VERSION;
    ch.SubscribeMask = subscribeMask;
    memcpy(ch.EphemeralPublic, eph.pub, 64);
    if (!Random(ch.Nonce, sizeof(ch.Nonce))) { err = L"rng"; return false; }
    if (!PipeWriteAll(pipe, &ch, sizeof(ch))) { err = L"write ClientHello"; return false; }

    TGC_SERVER_HELLO sh{};
    if (!PipeReadExact(pipe, &sh, sizeof(sh))) { err = L"read ServerHello"; return false; }
    if (sh.Magic != TGC_HANDSHAKE_MAGIC || sh.Version != TGC_PROTOCOL_VERSION) { err = L"bad ServerHello"; return false; }

    uint8_t th[32];
    if (!Sha256({ { kTranscriptLabel, sizeof(kTranscriptLabel) - 1 }, { &ch, sizeof(ch) },
                  { &sh, offsetof(TGC_SERVER_HELLO, Signature) } }, th)) { err = L"hash"; return false; }

    BCRYPT_KEY_HANDLE verify = nullptr;
    if (!Ok(BCryptImportKeyPair(BCRYPT_ECDSA_P256_ALG_HANDLE, nullptr, BCRYPT_ECCPUBLIC_BLOB, &verify,
                                (PUCHAR)pinnedServerKey.data(), (ULONG)pinnedServerKey.size(), 0))) {
        err = L"bad pinned server key"; return false;
    }
    bool sigOk = Ok(BCryptVerifySignature(verify, nullptr, th, sizeof(th), sh.Signature, sizeof(sh.Signature), 0));
    BCryptDestroyKey(verify);
    if (!sigOk) { err = L"SERVER IDENTITY CHECK FAILED (possible pipe impersonation)"; return false; }

    BCRYPT_KEY_HANDLE peer = ImportPeer(sh.EphemeralPublic);
    if (!peer) { err = L"bad server public key"; return false; }
    BCRYPT_SECRET_HANDLE secret = nullptr;
    bool ok = Ok(BCryptSecretAgreement(eph.key, peer, &secret, 0)) && DeriveKeys(secret, th, false);
    if (secret) BCryptDestroySecret(secret);
    BCryptDestroyKey(peer);
    if (!ok) err = L"key agreement";
    return ok;
}

bool SecureChannel::Send(HANDLE pipe, uint32_t frameType, const uint8_t* data, uint32_t len) {
    if (!sendKey_ || len > TGC_MAX_FRAME) return false;
    TGC_FRAME_HEADER hdr{ len, frameType, ++sendSeq_ };
    uint8_t nonce[12];
    MakeNonce(nonce, sendDir_, hdr.Sequence);

    scratch_.resize(sizeof(hdr) + len + 16);
    memcpy(scratch_.data(), &hdr, sizeof(hdr));

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai;
    BCRYPT_INIT_AUTH_MODE_INFO(ai);
    ai.pbNonce = nonce;
    ai.cbNonce = sizeof(nonce);
    ai.pbAuthData = reinterpret_cast<PUCHAR>(&hdr);
    ai.cbAuthData = sizeof(hdr);
    ai.pbTag = scratch_.data() + sizeof(hdr) + len;
    ai.cbTag = 16;
    uint8_t dummy = 0;
    ULONG cb = 0;
    if (!Ok(BCryptEncrypt(sendKey_, len ? (PUCHAR)data : &dummy, len, &ai, nullptr, 0,
                          len ? scratch_.data() + sizeof(hdr) : &dummy, len, &cb, 0))) return false;
    return PipeWriteAll(pipe, scratch_.data(), (DWORD)scratch_.size());
}

bool SecureChannel::Recv(HANDLE pipe, uint32_t& frameType, std::vector<uint8_t>& out) {
    TGC_FRAME_HEADER hdr{};
    if (!recvKey_ || !PipeReadExact(pipe, &hdr, sizeof(hdr))) return false;
    if (hdr.CipherLength > TGC_MAX_FRAME || hdr.Sequence != recvSeq_ + 1) return false;   // replay / reorder

    scratch_.resize((size_t)hdr.CipherLength + 16);
    if (!PipeReadExact(pipe, scratch_.data(), (DWORD)scratch_.size())) return false;

    uint8_t nonce[12];
    MakeNonce(nonce, recvDir_, hdr.Sequence);
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai;
    BCRYPT_INIT_AUTH_MODE_INFO(ai);
    ai.pbNonce = nonce;
    ai.cbNonce = sizeof(nonce);
    ai.pbAuthData = reinterpret_cast<PUCHAR>(&hdr);
    ai.cbAuthData = sizeof(hdr);
    ai.pbTag = scratch_.data() + hdr.CipherLength;
    ai.cbTag = 16;

    out.resize(hdr.CipherLength);
    uint8_t dummy = 0;
    ULONG cb = 0;
    if (!Ok(BCryptDecrypt(recvKey_, hdr.CipherLength ? scratch_.data() : &dummy, hdr.CipherLength, &ai, nullptr, 0,
                          hdr.CipherLength ? out.data() : &dummy, hdr.CipherLength, &cb, 0))) return false;  // tag mismatch
    recvSeq_ = hdr.Sequence;
    frameType = hdr.FrameType;
    return true;
}

NCRYPT_KEY_HANDLE LoadOrCreateIdentityKey(std::vector<uint8_t>& publicBlob, std::wstring& err) {
    NCRYPT_PROV_HANDLE prov = 0;
    NCRYPT_KEY_HANDLE key = 0;
    if (NCryptOpenStorageProvider(&prov, MS_KEY_STORAGE_PROVIDER, 0) != ERROR_SUCCESS) { err = L"KSP open"; return 0; }

    SECURITY_STATUS s = NCryptOpenKey(prov, &key, kIdentityKeyName, 0, NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG);
    if (s == NTE_BAD_KEYSET) {
        s = NCryptCreatePersistedKey(prov, &key, NCRYPT_ECDSA_P256_ALGORITHM, kIdentityKeyName, 0, NCRYPT_MACHINE_KEY_FLAG);
        if (s == ERROR_SUCCESS) {
            DWORD policy = 0;   // private key never exportable
            NCryptSetProperty(key, NCRYPT_EXPORT_POLICY_PROPERTY, (PBYTE)&policy, sizeof(policy), NCRYPT_PERSIST_FLAG);
            // Private key usable by SYSTEM and Administrators only (an admin can load
            // drivers anyway; tighten to "D:P(A;;GA;;;SY)" once console mode isn't needed).
            PSECURITY_DESCRIPTOR sd = nullptr;
            ULONG sdLen = 0;
            if (ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &sd, &sdLen)) {
                NCryptSetProperty(key, NCRYPT_SECURITY_DESCR_PROPERTY, (PBYTE)sd, sdLen, DACL_SECURITY_INFORMATION);
                LocalFree(sd);
            }
            s = NCryptFinalizeKey(key, NCRYPT_SILENT_FLAG);
        }
    }
    NCryptFreeObject(prov);
    if (s != ERROR_SUCCESS) { if (key) NCryptFreeObject(key); err = L"identity key open/create failed"; return 0; }

    DWORD cb = 0;
    if (NCryptExportKey(key, 0, BCRYPT_ECCPUBLIC_BLOB, nullptr, nullptr, 0, &cb, 0) == ERROR_SUCCESS) {
        publicBlob.resize(cb);
        if (NCryptExportKey(key, 0, BCRYPT_ECCPUBLIC_BLOB, nullptr, publicBlob.data(), cb, &cb, 0) != ERROR_SUCCESS) publicBlob.clear();
    }
    if (publicBlob.empty()) { NCryptFreeObject(key); err = L"export public key"; return 0; }
    return key;
}

} // namespace tgc
