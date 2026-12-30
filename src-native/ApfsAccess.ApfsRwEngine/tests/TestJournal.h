#pragma once
#include "TransactionManager.h"

// Opens a journal the way the app does; false when what it holds cannot be used.
inline bool OpenTestJournal(apfsaccess::rw::TransactionManager& manager, std::wstring path, std::wstring identity, std::string& error)
{
    manager.SetVolumeIdentity(std::move(identity));
    manager.SetJournalPath(std::move(path));
    error = manager.RecoveryStateValid() ? "" : "the journal cannot be used";
    return error.empty();
}
