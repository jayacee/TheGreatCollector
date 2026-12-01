// enrichment.cpp
#include "enrichment.h"

namespace tgc {

Enrichment::Enrichment(BatchingSink& sink, IPolicySink& link, PolicyOptions opt)
    : sink_(sink), link_(link), opt_(opt) {
    // Living-off-the-land binaries: Microsoft-signed, but the most common attacker
    // tooling. They always keep FULL content capture.
    for (const wchar_t* n : {
             L"powershell.exe", L"pwsh.exe", L"powershell_ise.exe", L"cmd.exe", L"wscript.exe", L"cscript.exe",
             L"mshta.exe", L"rundll32.exe", L"regsvr32.exe", L"certutil.exe", L"bitsadmin.exe", L"msbuild.exe",
             L"installutil.exe", L"regasm.exe", L"regsvcs.exe", L"wmic.exe", L"schtasks.exe", L"at.exe", L"sc.exe",
             L"reg.exe", L"net.exe", L"net1.exe", L"netsh.exe", L"msiexec.exe", L"cmstp.exe", L"forfiles.exe",
             L"mavinject.exe", L"odbcconf.exe", L"wmiprvse.exe", L"ftp.exe", L"curl.exe", L"tar.exe", L"expand.exe",
             L"extrac32.exe", L"esentutl.exe", L"ntdsutil.exe", L"vssadmin.exe", L"wbadmin.exe", L"bcdedit.exe",
             L"diskshadow.exe", L"msdt.exe", L"hh.exe", L"control.exe", L"pcalua.exe", L"scriptrunner.exe",
             L"wsl.exe", L"bash.exe", L"dllhost.exe", L"mmc.exe", L"psexesvc.exe", L"winrs.exe", L"wsmprovhost.exe",
             L"msxsl.exe", L"ieexec.exe", L"csc.exe", L"vbc.exe", L"jsc.exe", L"cdb.exe", L"ntsd.exe", L"dnscmd.exe",
             L"nltest.exe", L"dsquery.exe", L"whoami.exe", L"quser.exe", L"qwinsta.exe", L"tasklist.exe",
             L"taskkill.exe", L"systeminfo.exe", L"ipconfig.exe", L"arp.exe", L"route.exe", L"nslookup.exe",
             L"explorer.exe", L"lsass.exe", L"svchost.exe" /* service host: too valuable to reduce */ }) {
        lolbins_.insert(n);
    }
}

void Enrichment::Start(int workers) {
    for (int i = 0; i < workers; i++) workers_.emplace_back([this] { Worker(); });
}

void Enrichment::Stop() {
    {
        std::lock_guard lk(mu_);
        stop_ = true;
    }
    cv_.notify_all();
    for (auto& t : workers_) if (t.joinable()) t.join();
    workers_.clear();
}

void Enrichment::OnDriverRecord(const TGC_EVENT_HEADER* rec) {
    const uint8_t* base = reinterpret_cast<const uint8_t*>(rec);
    Job j{};
    if (rec->Type == TGC_EV_PROCESS_CREATE && rec->Size >= sizeof(TGC_PROCESS_CREATE)) {
        auto* e = reinterpret_cast<const TGC_PROCESS_CREATE*>(rec);
        j = Job{ Job::Process, rec->ProcessId, e->CreateTime, VarString(base, rec->Size, e->ImagePath) };
    } else if (rec->Type == TGC_EV_IMAGE_LOAD && rec->Size >= sizeof(TGC_IMAGE_LOAD)) {
        auto* e = reinterpret_cast<const TGC_IMAGE_LOAD*>(rec);
        j = Job{ Job::Image, rec->ProcessId, 0, VarString(base, rec->Size, e->ImagePath) };
    } else {
        return;
    }
    if (j.path.empty()) return;
    std::lock_guard lk(mu_);
    if (q_.size() > 200000) return;    // analysis backlog: drop (raw events are still forwarded)
    q_.push_back(std::move(j));
    cv_.notify_one();
}

void Enrichment::OnExistingProcess(uint32_t pid, int64_t createTime, const std::wstring& ntImagePath) {
    if (ntImagePath.empty()) return;
    std::lock_guard lk(mu_);
    q_.push_back(Job{ Job::Process, pid, createTime, ntImagePath });
    cv_.notify_one();
}

void Enrichment::Worker() {
    for (;;) {
        Job j;
        {
            std::unique_lock lk(mu_);
            cv_.wait(lk, [&] { return stop_ || !q_.empty(); });
            if (stop_) return;
            j = std::move(q_.front());
            q_.pop_front();
        }
        Handle(j);
    }
}

uint32_t Enrichment::DecideTier(const PeReport* r, const std::wstring& path, std::wstring& reason) {
    if (!opt_.tieringEnabled) { reason = L"tiering disabled"; return TGC_TIER_FULL; }
    if (!r) { reason = L"image unreadable"; return TGC_TIER_FULL; }
    std::wstring base = ToLower(std::wstring(BaseName(path)));
    if (lolbins_.count(base)) { reason = L"LOLBin/high-value: " + base; return TGC_TIER_FULL; }
    if (r->sigStatus != TGC_SIG_VALID) { reason = L"not validly signed"; return TGC_TIER_FULL; }
    if (!r->suspicious.empty() && !(r->signerFlags & TGC_SGF_MS_WINDOWS)) {
        reason = L"third-party with suspicious imports"; return TGC_TIER_FULL;
    }
    std::wstring lower = ToLower(path);
    bool systemPath = lower.find(L"\\windows\\system32\\") != std::wstring::npos ||
                      lower.find(L"\\windows\\syswow64\\") != std::wstring::npos ||
                      lower.find(L"\\windows\\winsxs\\") != std::wstring::npos ||
                      lower.find(L"\\windows\\systemapps\\") != std::wstring::npos;
    if (opt_.reduceWindowsSigned && (r->signerFlags & TGC_SGF_MS_WINDOWS) && systemPath) {
        reason = L"Windows component in system path: metadata only";
        return TGC_TIER_METADATA;
    }
    reason = L"default";
    return TGC_TIER_FULL;
}

void Enrichment::Handle(const Job& j) {
    bool isNew = false;
    auto report = AnalyzeImage(j.path, isNew);
    std::vector<uint8_t> out;
    if (report && isNew) EmitImageAnalysis(out, *report, j.pid);

    if (j.kind == Job::Process) {
        std::wstring reason;
        uint32_t tier = DecideTier(report.get(), j.path, reason);
        // Until this lands the driver applies Config.DefaultTier (FULL), so early activity
        // of every process is always captured in full.
        if (!link_.SetProcessPolicy(j.pid, j.createTime, tier)) reason += L" (sensor policy update failed)";
        RecordBuilder b(out);
        auto* e = b.Begin<TGC_POLICY_DECISION>(TGC_EV_POLICY_DECISION, j.pid);
        e->Tier = tier;
        e->CreateTime = j.createTime;
        b.VarW(TGC_OFS(TGC_POLICY_DECISION, Reason), reason);
        b.End();
    }
    sink_.Append(out);
}

} // namespace tgc
