// pipe_server.h - secure fan-out of telemetry batches to local consumers.
#pragma once
#include "common.h"
#include "../common/secure_channel.h"
#include "spool.h"
#include <deque>
#include <list>

namespace tgc {

struct PipeServerOptions {
    std::wstring pipeName = TGC_PIPE_NAME;
    std::wstring readersGroup = L"TheGreatCollector Readers";   // optional local group
    std::wstring publicKeyPath;                                  // where pipe_identity.pub is written
    size_t maxQueuedBatchesPerClient = 4096;                     // ~ slow-consumer budget
    // Called when an authorized client finishes the handshake (true) and when it leaves (false).
    // The user-mode sensor uses it to stop the consumer's own output writes feeding back as telemetry.
    std::function<void(uint32_t pid, bool connected)> onClient;
    // When set, batches published while no consumer is connected are spooled (encrypted) and
    // replayed to the next consumer before its live stream.
    Spool* spool = nullptr;
};

class PipeServer : public IBatchConsumer {
public:
    explicit PipeServer(PipeServerOptions opt) : opt_(std::move(opt)) {}
    ~PipeServer() override { Stop(); }

    bool Start(std::wstring& err);
    void Stop();
    void Publish(Batch b) override;

    uint32_t ClientCount();
    uint64_t DroppedBatches() const { return dropped_.load(); }

private:
    struct Client {
        HANDLE pipe = INVALID_HANDLE_VALUE;
        uint32_t pid = 0;
        std::mutex mu;
        std::condition_variable cv;
        std::deque<Batch> q;
        bool ready = false;     // receiving the live stream
        bool draining = false;  // replaying the spool; new batches keep going to the spool meanwhile
        bool dead = false;
        std::thread worker;
    };

    void AcceptLoop();
    void ClientLoop(std::shared_ptr<Client> c);
    HANDLE CreateInstance(bool first);
    bool AuthorizeClient(HANDLE pipe, uint32_t& pid, std::wstring& why);
    void Reap();

    PipeServerOptions opt_;
    NCRYPT_KEY_HANDLE identity_ = 0;
    PSECURITY_DESCRIPTOR sd_ = nullptr;
    HANDLE stopEvent_ = nullptr;
    std::thread acceptor_;
    std::mutex clientsMu_;
    std::list<std::shared_ptr<Client>> clients_;
    std::atomic<uint64_t> dropped_{ 0 };
    bool firstInstanceCreated_ = false;
};

} // namespace tgc
