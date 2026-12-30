#pragma once
// The change logs of a drive's volumes: each is held, so that no mount can start, and must have nothing left to do.
// What waits in a log would be lost or, worse, be written over the changed drive.
#include "TransactionManager.h"
#include "VolumePhysicalMedia.h"
#include <filesystem>
#include <map>
#include <memory>
#include <set>
#include <stdexcept>
namespace apfsaccess::rw
{
inline void CheckLog(const std::filesystem::path& path, const std::string& container, std::uint64_t oid, const RawSnapshotBinding* drive,
    std::vector<std::unique_ptr<WriteAheadLog>>& leases)
{
    const auto need = [](bool ok, const char* error) { if (!ok) throw std::runtime_error(error); };
    const auto plain = "apfs-vol:" + container + ":" + std::to_string(oid), owner = VolumeRecoveryIdentity(drive, container, oid);
    std::set<std::string> names{plain, owner}; if (drive) names.insert(VolumeRecoveryIdentity(nullptr, container, oid)); // Nor as an image without partitions.
    for (const auto& name : names) {
        auto log = std::make_unique<WriteAheadLog>(WriteAheadLog::Options{path, name}); need(log->AcquireWriterLeaseOnly(), "LogBusy"); leases.push_back(std::move(log)); }
    const auto all = WriteAheadLog::ReadAll(path, ""); need(all.status == WriteAheadLog::ReadStatus::Ok && !all.recovered_torn_tail, "LogUnreadable");
    const auto name = all.records.empty() ? owner : all.records.front().volume_identity; need(name == owner || name == plain, "LogOfAnotherVolume");
    for (const auto& record : all.records) need(record.volume_identity == name, "LogOfAnotherVolume");
    std::vector<TransactionManager::AcceptedTransaction> open; TransactionManager::DurabilityWatermarks done{}; std::string error;
    need(TransactionManager::InspectAcceptedTransactionsReadOnly(path, name, open, done, error), error.c_str());
    need(open.empty() && done.accepted_sequence == done.apfs_durable_sequence && done.apfs_durable_sequence == done.cleanup_sequence, "LogUnfinished");
}
// `drive` is null for an image. The logs stay held as long as `leases` lives.
inline void CheckLogs(const std::map<std::uint64_t, std::filesystem::path>& logs, const std::set<std::uint64_t>& volumes, const std::string& container,
    const RawSnapshotBinding* drive, std::vector<std::unique_ptr<WriteAheadLog>>& leases)
{
    for (const auto oid : volumes) {
        if (!logs.contains(oid)) throw std::runtime_error("DriveVolumesLogMissing: name the change log of every volume.");
        const auto& path = logs.at(oid); if (!std::filesystem::exists(path)) continue; // Never written to by this app.
        try { CheckLog(path, container, oid, drive, leases); }
        catch (const std::exception& e) {
            throw std::runtime_error("DriveVolumesUnfinishedChanges: a volume is in use or has changes that are not finished. Open it once and eject it. (" + std::string(e.what()) + ")"); }
    }
}
}
