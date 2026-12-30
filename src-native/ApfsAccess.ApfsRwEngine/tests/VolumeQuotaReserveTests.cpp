#include <windows.h>
#undef CreateFile
#undef CreateDirectory
#include "VolumeQuotaReserveTestHelpers.h"
#include <set>

namespace {
Fixture QuotaFixture() { auto spec=RenameSpec();std::string error;for(auto& v:spec.volumes)for(auto& r:v.filesystem_records)if(Type(r)==3){AppleInodeRecord i;Check(ApfsExtendedRecordCodec::DecodeInode(r,i,error),error);for(auto& x:i.extended_fields)x.flags=0;Check(EncodeAppleInodeRecord(i,r,error),error);}for(auto& v:spec.volumes)Check(SortAppleBtreeRecords(v.filesystem_records,AppleBtreeKeyOrder::FileSystemHashedDirectory,error),"sort fixture");Fixture f(spec); auto at=f.checkpoint.container_object_map.object.physical_block*kBlockSize; std::vector<std::byte> b(f.image.begin()+at,f.image.begin()+at+kBlockSize); PutU32LE(b,0x20,1);FletcherForBlock(b,b.size());std::copy(b.begin(),b.end(),f.image.begin()+at);f.Reload();return f; }
void ObserveLimits(const std::filesystem::path& path, const Fixture& f, std::uint64_t quota, std::uint64_t reserve) {
    auto bytes=ReadImage(path); VectorRandomAccessSource source(bytes); std::string error;
    auto cp=LoadAppleCheckpointView(source,0,source.SizeBytes(),error); Check(!!cp,"fresh native checkpoint: "+error);
    const auto& v=cp->volumes[0]; const auto& before=f.checkpoint.volumes[0];
    Check(v.superblock.space.quota_block_count==quota && v.superblock.space.reserve_block_count==reserve,"raw APSB pair atomic");
    Check(v.superblock.uuid_hex==before.superblock.uuid_hex && v.superblock.name_utf8==before.superblock.name_utf8 &&
        v.superblock.role_raw==before.superblock.role_raw,"label/role/UUID preserved");
    auto a=std::vector<std::byte>(f.image.begin()+before.superblock_object.physical_block*kBlockSize,
        f.image.begin()+(before.superblock_object.physical_block+1)*kBlockSize);
    auto b=std::vector<std::byte>(bytes.begin()+v.superblock_object.physical_block*kBlockSize,
        bytes.begin()+(v.superblock_object.physical_block+1)*kBlockSize);
    for(auto offset:{0u,0x10u,0x48u,0x50u,0x58u,0x80u,0xe0u,0xe8u}) { std::fill_n(a.begin()+offset,8,std::byte{});std::fill_n(b.begin()+offset,8,std::byte{}); }
    Check(a==b,"all unrelated APSB bytes including group/crypto identity unchanged");
    const auto& old=f.checkpoint.volumes[1];const auto& peer=cp->volumes[1];
    Check(std::equal(bytes.begin()+peer.superblock_object.physical_block*kBlockSize,
        bytes.begin()+(peer.superblock_object.physical_block+1)*kBlockSize,
        f.image.begin()+old.superblock_object.physical_block*kBlockSize),"sibling superblock byte-for-byte preserved");
    auto owner=OpenOwner(path);
    for(auto oid:{101ull,102ull}) {
        std::vector<std::byte> payload;auto* store=owner->FindSessionStore(oid);
        Check(store->ReadCommittedFileRange(L"\\clone0",0,4*kBlockSize,payload),"fresh owner reads existing file");
        Check(payload.size()==4*kBlockSize && std::equal(payload.begin(),payload.end(),f.image.begin()+(oid==101?128:144)*kBlockSize),"payload unchanged");
    }
}
void SuccessAndQuota() {
    auto f=QuotaFixture();auto path=std::filesystem::absolute("success.apfs");SaveImage(path,f.image);
    const auto charged=f.checkpoint.volumes[0].superblock.space.allocated_block_count;
    std::cout<<"source charged="<<charged<<" blocks\n";
    const std::pair<std::uint64_t,std::uint64_t> changes[]={{64,20},{256,32},{charged,0},{0,0},{0,24},{96,8}};
    unsigned n=0;
    for(auto [quota,reserve]:changes) {
        {
            Tx journal(L"Strict");Configure(journal,"success.wal");auto owner=OpenOwner(path);std::string error;
            VolumeQuotaReservePlan plan;
            const bool prepared=PrepareVolumeQuotaReserve(*owner,101,quota,reserve,plan,error); Check(prepared,"prepare lower/raise/clear pair: "+error);
            const auto before=ReadImage(path);auto watermark=journal.Watermarks().accepted_sequence;
            Check(before==ReadImage(path),"dry run unchanged");
            bool accepted_old=false;
            journal.SetJournalFaultInjectionHook([&](std::string_view stage){if(stage=="durable-flush"&&!accepted_old){Check(ReadImage(path)==before,"WAL acceptance before native bytes");accepted_old=true;}return false;});
            auto result=ApplyVolumeQuotaReserve(*owner,journal,plan);CheckSuccess(result);
            Check(accepted_old&&journal.Watermarks().accepted_sequence>watermark,"one durable WAL acceptance");
            auto published=ReadImage(path);Check(!ApplyVolumeQuotaReserve(*owner,journal,plan).committed&&ReadImage(path)==published,"single-use plan");
            Check(journal.Watermarks().cleanup_sequence==journal.Watermarks().accepted_sequence,"canonical cleanup");
            if(quota==charged) {
                auto* store=owner->FindSessionStore(101);
                store->SetFilePayloadProvider([](const std::wstring&,std::uint64_t size){return std::vector<std::byte>(size,std::byte{0x71});});
                Store::MutationRequest write;write.operation=Store::MutationOperation::Write;write.path=L"\\clone0";write.offset=4*kBlockSize;write.length=8*kBlockSize;
                auto refused=owner->Commit(101,{write});
                Check(!refused.committed&&refused.clean_prepublication_refusal&&refused.commit_status_code==static_cast<int>(Store::CommitStatus::CapacityBlocked),"live allocation beyond quota refused cleanly: "+refused.error);
                Check(ReadImage(path)==published,"quota allocation refusal preserves native bytes");
                std::vector<std::byte> payload;Check(store->ReadCommittedFileRange(L"\\clone0",0,4*kBlockSize,payload)&&payload.size()==4*kBlockSize,"continued readability after refusal");
            }
        }
        ObserveLimits(path,f,quota,reserve);std::cout<<"PASS lower/raise/clear "<<n++<<"\n";
    }
}
void QuotaRefusals() {
    auto f=QuotaFixture();auto path=std::filesystem::absolute("refused.apfs");SaveImage(path,f.image);
    auto owner=OpenOwner(path);Tx journal(L"Strict");Configure(journal,"refused.wal");std::string error;
    for(auto pair:std::vector<std::pair<std::uint64_t,std::uint64_t>>{{1,0},{128,129},{0,513},{0,500},{128,12}}) {
        VolumeQuotaReservePlan p;Check(!PrepareVolumeQuotaReserve(*owner,101,pair.first,pair.second,p,error),"invalid quota/reserve refuses: "+error);
        Check(ReadImage(path)==f.image&&journal.Watermarks().accepted_sequence==0,"refused plan has no native or accepted changes");
    }
    VolumeQuotaReservePlan p;Check(PrepareVolumeQuotaReserve(*owner,101,64,20,p,error),"valid before staleness");
    VolumeRenamePlan rename;Check(PrepareVolumeRename(*owner,101,"Later",rename,error),"integrated rename prepare");CheckSuccess(ApplyVolumeRename(*owner,journal,rename));
    auto latest=ReadImage(path);auto seq=journal.Watermarks().accepted_sequence;
    Check(!ApplyVolumeQuotaReserve(*owner,journal,p).committed&&ReadImage(path)==latest&&journal.Watermarks().accepted_sequence==seq,"stale quota plan refuses after durable rename");
    VolumeQuotaReservePlan busy;Check(PrepareVolumeQuotaReserve(*owner,101,64,20,busy,error),"plan before sibling reservation");
    Store::MutationRequest create;create.operation=Store::MutationOperation::CreateFile;create.path=L"\\pending";
    Check(owner->FindSessionStore(102)->StageMutation(create)==Store::MutationStatus::Applied,"active sibling staged reservation");
    Check(!ApplyVolumeQuotaReserve(*owner,journal,busy).committed&&ReadImage(path)==latest,"conflicting sibling staging refuses");
    owner.reset();
    owner=OpenOwner(path);VolumeQuotaReservePlan wrong;Check(PrepareVolumeQuotaReserve(*owner,101,64,20,wrong,error),"owner plan");
    auto secondpath=std::filesystem::absolute("other.apfs");SaveImage(secondpath,ReadImage(path));auto other=OpenOwner(secondpath);
    Check(!ApplyVolumeQuotaReserve(*other,journal,wrong).committed&&!ApplyVolumeQuotaReserve(*owner,journal,wrong).committed,"wrong owner attempt consumes plan");
    VolumeQuotaReservePlan expires;Check(PrepareVolumeQuotaReserve(*owner,101,64,20,expires,error),"expiry plan");expires.expires=std::chrono::steady_clock::now();
    Check(!ApplyVolumeQuotaReserve(*owner,journal,expires).committed,"expired plan refuses");
    Check(ReadImage(path)==latest,"all identity/expiry refusals preserve native bytes");
}
void CodecAndCensus() {
    auto f=QuotaFixture();auto path=std::filesystem::absolute("codec.apfs");SaveImage(path,f.image);
    auto owner=OpenOwner(path);std::string error;VolumeQuotaReservePlan p;
    Check(PrepareVolumeQuotaReserve(*owner,101,64,20,p,error),"codec prepare: "+error);
    NativeVolumeQuotaReserve intent;Check(DecodeNativeVolumeQuotaReserve(p.request.inline_payload,intent),"QRS2 roundtrip");
    NativeVolumeRename rename;Check(!DecodeNativeVolumeRename(p.request.inline_payload,rename),"WAL17 cannot decode operation20");
    auto verify=[&](NativeVolumeQuotaReserve bad){auto req=p.request;req.inline_payload=EncodeNativeVolumeQuotaReserve(bad);req.length=req.inline_payload.size();return ValidateVolumeMetadataMutation(*owner->FindSessionStore(101),req,error);};
    for(unsigned n=0;n<7;++n) {
        auto bad=intent;
        if(n==0)bad.container_uuid[0]=bad.container_uuid[0]=='a'?'b':'a';
        if(n==1)bad.volume_uuid[0]=bad.volume_uuid[0]=='a'?'b':'a';
        if(n==2)++bad.volume;
        if(n==3)++bad.checkpoint;
        if(n==4)bad.superblock[0x60]^=std::byte{1};
        if(n==5)bad.new_label="Changed";
        if(n==6)bad.quota_blocks=1;
        Check(!verify(bad),"wrong store/container/volume/OID/XID/label/quota proof refuses");
    }
    auto bytes=p.request.inline_payload;
    for(std::size_t size:{0u,8u,127u,512u}) {NativeVolumeQuotaReserve d;Check(!DecodeNativeVolumeQuotaReserve(std::span(bytes).first(size),d),"truncated intent refuses");}
    bytes.push_back(std::byte{});NativeVolumeQuotaReserve d;Check(!DecodeNativeVolumeQuotaReserve(bytes,d),"trailing data refuses");
    auto req=p.request;req.operation=Store::MutationOperation::RenameVolume;Check(!ValidateVolumeMetadataMutation(*owner->FindSessionStore(101),req,error),"wrong enum refuses");
    auto record=WriteAheadLog::Record{};record.operation=WriteAheadLog::OperationKind::SetVolumeQuotaReserve;record.inline_payload=p.request.inline_payload;
    record.object_id=intent.volume;record.parent_object_id=intent.checkpoint+1;record.path_utf8="\\";record.payload_length=record.inline_payload.size();
    BCRYPT_ALG_HANDLE alg=nullptr;Check(BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,nullptr,0)>=0,"hash provider");
    Check(BCryptHash(alg,nullptr,0,reinterpret_cast<PUCHAR>(record.inline_payload.data()),static_cast<ULONG>(record.inline_payload.size()),record.payload_sha256.data(),32)>=0,"hash intent");BCryptCloseAlgorithmProvider(alg,0);
    Check(WriteAheadLog::VolumeQuotaReserveIsConsistent(record),"WAL20 consistency");
    for(unsigned n=0;n<8;++n){auto bad=record;if(n==0)bad.flags=1;if(n==1)bad.logical_length=1;if(n==2)bad.payload_offset=1;if(n==3)bad.payload_spool_id=1;if(n==4)bad.secondary_path_utf8="x";if(n==5)bad.object_id++;if(n==6)bad.parent_object_id++;if(n==7)bad.payload_sha256[0]^=1;Check(!WriteAheadLog::VolumeQuotaReserveIsConsistent(bad),"malformed WAL refuses");}
    owner.reset();
    // A volume whose snapshot count and list disagree is not touched.
    auto bad=QuotaFixture(); const auto at=bad.checkpoint.volumes[0].superblock_object.physical_block*kBlockSize;
    std::vector<std::byte> apsb(bad.image.begin()+at,bad.image.begin()+at+kBlockSize);
    PutU64LE(apsb,0xd8,1);Check(FinalizeAppleObjectChecksum(apsb,error),"snapshot count fixture checksum");std::copy(apsb.begin(),apsb.end(),bad.image.begin()+at);
    auto badpath=std::filesystem::absolute("snapshot-count.apfs");SaveImage(badpath,bad.image);
    auto badowner=OpenOwner(badpath);VolumeQuotaReservePlan reject;
    Check(!PrepareVolumeQuotaReserve(*badowner,101,64,20,reject,error)&&error=="SnapshotInventoryCountMismatch","inconsistent snapshot list refused: "+error);
    Check(ReadImage(badpath)==bad.image,"refusal leaves the image unchanged");
}


void QuotaEnforcementTransitions() {
    auto f=QuotaFixture();auto path=std::filesystem::absolute("enforcement.apfs");SaveImage(path,f.image);
    std::string error;std::uint64_t final_size=0;
    {
        auto owner=OpenOwner(path);Tx journal(L"Strict");Configure(journal,"enforcement.wal");
        const auto change=[&](std::uint64_t quota,std::uint64_t reserve){VolumeQuotaReservePlan p;
            bool ok=PrepareVolumeQuotaReserve(*owner,101,quota,reserve,p,error);Check(ok,error);CheckSuccess(ApplyVolumeQuotaReserve(*owner,journal,p));};
        const auto grow=[&](std::uint64_t oid,std::uint64_t offset,std::uint64_t blocks){auto* store=owner->FindSessionStore(oid);
            std::vector<std::byte> prior;auto inode=store->LookupCommittedInodeByPath(L"\\clone0");Check(inode.has_value()&&store->ReadCommittedFileRange(L"\\clone0",0,inode->logical_size,prior),"capture prior payload for whole-file provider");
            store->SetFilePayloadProvider([prior](const std::wstring&,std::uint64_t size){std::vector<std::byte> bytes(size,std::byte{0x71});std::copy_n(prior.begin(),(std::min)(prior.size(),bytes.size()),bytes.begin());return bytes;});
            Store::MutationRequest write;write.operation=Store::MutationOperation::Write;write.path=L"\\clone0";write.offset=offset;write.length=blocks*kBlockSize;
            return owner->Commit(oid,{write});};
        change(10,0);const auto capped=ReadImage(path);auto denied=grow(101,4*kBlockSize,8);
        Check(!denied.committed&&denied.clean_prepublication_refusal&&ReadImage(path)==capped,"charged allocation cap denies actual growth");
        change(64,0);CheckSuccess(grow(101,4*kBlockSize,8));
        const auto limited=owner->LookupSharedSpace(owner->ContainerUuidHex(),101),beside=owner->LookupSharedSpace(owner->ContainerUuidHex(),102);
        Check(limited&&beside&&limited->total_bytes==64*kBlockSize&&limited->available_bytes<limited->total_bytes&&beside->total_bytes>limited->total_bytes,"a limit is the size of its volume only");
        Check(owner->FindSessionStore(101)->AuthoritativeAppleCheckpointView()->volumes[0].superblock.space.allocated_block_count>10,"raising quota allows growth beyond former cap");
        change(0,0);CheckSuccess(grow(101,12*kBlockSize,60));final_size=72*kBlockSize;
        Check(owner->FindSessionStore(101)->AuthoritativeAppleCheckpointView()->volumes[0].superblock.space.allocated_block_count>64,"zero quota permits growth beyond former maximum");
        const auto available=owner->LookupSharedSpace(owner->ContainerUuidHex(),102);Check(available.has_value(),"sibling shared-space observation");
        change(0,350);const auto protected_space=owner->LookupSharedSpace(owner->ContainerUuidHex(),102);
        Check(protected_space&&protected_space->available_bytes<available->available_bytes,"new reserve immediately protects space against sibling allocation");
        const auto protected_image=ReadImage(path);auto peer=grow(102,4*kBlockSize,128);
        Check(!peer.committed&&peer.clean_prepublication_refusal&&ReadImage(path)==protected_image,"sibling cannot spend selected volume reserve");
        change(0,0);auto released=owner->LookupSharedSpace(owner->ContainerUuidHex(),102);
        Check(released&&released->available_bytes>protected_space->available_bytes,"clearing reserve releases sibling availability");
    }
    auto owner=OpenOwner(path);std::vector<std::byte> data;
    Check(owner->FindSessionStore(101)->ReadCommittedFileRange(L"\\clone0",0,final_size,data)&&data.size()==final_size,"fresh owner reads growth after raise and clear");
    Check(std::equal(data.begin(),data.begin()+4*kBlockSize,f.image.begin()+128*kBlockSize)&&
        std::all_of(data.begin()+4*kBlockSize,data.end(),[](auto b){return b==std::byte{0x71};}),"original bytes and newly allocated bytes survive reopen");
    Check(owner->FindSessionStore(102)->ReadCommittedFileRange(L"\\clone0",0,4*kBlockSize,data)&&
        std::equal(data.begin(),data.end(),f.image.begin()+144*kBlockSize),"sibling remains readable after reserve refusal");
    std::cout<<"PASS actual allocation enforcement across raise, clear and sibling reserves\n";
}
void QuotaBindingAndRetainedReplay() {
    auto f=QuotaFixture();auto path=std::filesystem::absolute("binding.apfs");SaveImage(path,f.image);std::string error;
    {
        auto owner=OpenOwner(path);Tx journal(L"Strict");Configure(journal,"binding.wal");
        VolumeQuotaReservePlan p;
        Check(PrepareVolumeQuotaReserve(*owner,101,64,20,p,error),"prepare: "+error);
        Check(!owner->Commit(101,{p.request}).committed&&ReadImage(path)==f.image,"no coordinator publication without accepted WAL boundary");
        NativeVolumeQuotaReserve changed;Check(DecodeNativeVolumeQuotaReserve(p.request.inline_payload,changed),"decode sealed plan");
        changed.quota_blocks=96;p.request.inline_payload=EncodeNativeVolumeQuotaReserve(changed);p.request.length=p.request.inline_payload.size();
        Check(!ApplyVolumeQuotaReserve(*owner,journal,p).committed&&journal.Watermarks().accepted_sequence==0,"editing prepared limits invalidates single-use plan");
    }
    for(std::uint64_t subsequent:{0ull,101ull,102ull}) {
        auto stem="history-"+std::to_string(subsequent);auto image=std::filesystem::absolute(stem+".apfs");auto wal=std::filesystem::absolute(stem+".wal");SaveImage(image,f.image);
        std::vector<std::byte> accepted;
        {
            auto owner=OpenOwner(image);Tx journal(L"Strict");Configure(journal,wal);VolumeQuotaReservePlan p;
            Check(PrepareVolumeQuotaReserve(*owner,101,64,20,p,error),"retained proof plan");
            journal.SetJournalFaultInjectionHook([&](std::string_view stage){if(stage=="durable-flush"&&accepted.empty())accepted=ReadImage(wal);return false;});
            CheckSuccess(ApplyVolumeQuotaReserve(*owner,journal,p));Check(!accepted.empty(),"save actual accepted WAL prefix");
            Check(owner->UpdateRequiredCheckpointXids(subsequent==101?102:101,{f.checkpoint.container.superblock.xid,owner->CheckpointXid()},error,false),"retain proof chain");
            journal.SetJournalPath(L"");
            if(subsequent){Tx next(L"Strict");Configure(next,stem+"-later.wal");
                for(unsigned n=0;n<2;++n){Check(owner->RefreshSessionForRecovery(subsequent,error),error);VolumeRenamePlan rename;
                    Check(PrepareVolumeRename(*owner,subsequent,"Later"+std::to_string(n),rename,error),error);CheckSuccess(ApplyVolumeRename(*owner,next,rename));}
            }
        }
        SaveImage(wal,accepted);const auto before=ReadImage(image);
        for(unsigned reopened=0;reopened<2;++reopened){
            Tx journal(L"Strict");Configure(journal,wal);auto owner=OpenOwner(image,&journal);
            auto result=ReplayVolumeQuotaReserve(*owner,journal,101,error);
            Check(reopened? !result.has_value():result.value_or(false),"retained first-publication proof: "+error);
            Check(ReadImage(image)==before,"retained replay preserves later selected and sibling bytes");
        }
    }
    std::cout<<"PASS bindings and retained multi-checkpoint replay\n";
}

void ReviewReplayReservations() {
    auto f=QuotaFixture();std::string error;
    for(auto selected:{101ull,102ull}) {
        auto stem="review-reservation-"+std::to_string(selected);auto path=std::filesystem::absolute(stem+".apfs");SaveImage(path,f.image);
        Tx journal(L"Strict");Configure(journal,stem+".wal");auto owner=OpenOwner(path);VolumeQuotaReservePlan p;
        Check(PrepareVolumeQuotaReserve(*owner,101,64,20,p,error),error);
        p.fault_hook_for_tests=[](std::string_view stage){return stage=="before-cleanup";};
        Check(ApplyVolumeQuotaReserve(*owner,journal,p).commit_recovery_required,"retain published accepted owner");
        Check(owner->RefreshSessionForRecovery(selected,error),error);
        auto* store=owner->FindSessionStore(selected);Check(store->AllocateExtent(kBlockSize).has_value(),"stage allocation without mutation");
        const auto pending=store->DebugWorkingFreeExtentTotalBytes();Check(store->PendingMutationCount()==0,"allocation-only state");
        const auto before=ReadImage(path),wal=ReadImage(stem+".wal");const auto census=owner->CheckpointCensusSnapshot();
        const auto replay=ReplayVolumeQuotaReserve(*owner,journal,101,error);
        std::cout<<"review reservation oid="<<selected<<" replay="<<replay.value_or(false)<<" pending="<<store->PendingAllocationCount()<<" error="<<error<<"\n";
        Check(replay==std::optional<bool>{false}&&store->DebugWorkingFreeExtentTotalBytes()==pending&&ReadImage(path)==before&&ReadImage(stem+".wal")==wal,
            "published replay refuses active allocation before refresh or owner cleanup");
    }
}

void ReviewLateCheckpoint() {
    auto f=QuotaFixture();std::string error;auto path=std::filesystem::absolute("review-late-nx.apfs");SaveImage(path,f.image);
    auto owner=OpenOwner(path);Tx journal(L"Strict");Configure(journal,"review-late-nx.wal");VolumeQuotaReservePlan p;
    Check(!PrepareVolumeQuotaReserve(*owner,101,UINT64_MAX/4096,0,p,error)&&error=="VolumeQuotaReserveTooLarge","a limit no byte count can show: "+error);
    Check(PrepareVolumeQuotaReserve(*owner,101,64,20,p,error),error);
    auto changed=f.image;auto block=f.checkpoint.container.superblock_physical_block;
    std::vector<std::byte> raw(changed.begin()+block*kBlockSize,changed.begin()+(block+1)*kBlockSize);
    PutU64LE(raw,0x58,f.checkpoint.container.superblock.next_oid+1);Check(FinalizeAppleObjectChecksum(raw,error),error);
    std::copy(raw.begin(),raw.end(),changed.begin()+block*kBlockSize);
    p.fault_hook_for_tests=[&](std::string_view stage){if(stage=="before-acceptance")SaveImage(path,changed);return false;};
    const auto result=ApplyVolumeQuotaReserve(*owner,journal,p);
    std::cout<<"review late NX accepted="<<journal.Watermarks().accepted_sequence<<" error="<<result.error<<"\n";
    Check(!result.committed&&ReadImage(path)==changed,"a checkpoint that changed underneath is never written over");
}
void FaultsAndReplay() {
    for(const std::string mode:{"before-accept","acceptance","before-publish","switch","final-flush","durable-watermark","cleanup","after-cleanup"}) {
        auto f=QuotaFixture();auto stem="fault-"+mode;auto path=std::filesystem::absolute(stem+".apfs");SaveImage(path,f.image);
        bool accepted=false;
        {
            Tx journal(L"Strict");Configure(journal,stem+".wal");auto owner=OpenOwner(path);std::string error;VolumeQuotaReservePlan p;
            Check(PrepareVolumeQuotaReserve(*owner,101,64,20,p,error),"fault plan "+mode+": "+error);
            p.fault_hook_for_tests=[&](std::string_view stage){return
                (mode=="before-accept"&&stage=="before-acceptance") ||
                (mode=="durable-watermark"&&stage=="before-durable-watermark") ||
                (mode=="cleanup"&&stage=="before-cleanup") ||
                (mode=="after-cleanup"&&stage=="after-cleanup");};
            unsigned flushes=0;
            journal.SetJournalFaultInjectionHook([&](std::string_view stage){
                if(stage!="durable-flush")return false;++flushes;
                return mode=="acceptance"&&flushes==1;
            });
            owner->FindSessionStore(101)->SetCommitStageHook([&](std::string_view stage){
                if(mode=="final-flush"&&stage=="before-apple-final-flush")SetEnvironmentVariableW(L"APFSACCESS_RW_FAULT_FLUSH",L"1");
                return !((mode=="before-publish"&&stage=="before-apple-publish")||(mode=="switch"&&stage=="before-apple-checkpoint-switch"));
            });
            auto result=ApplyVolumeQuotaReserve(*owner,journal,p);SetEnvironmentVariableW(L"APFSACCESS_RW_FAULT_FLUSH",nullptr);
            accepted=journal.Watermarks().accepted_sequence>0; std::cout<<"fault "<<mode<<" result="<<result.error<<" accepted="<<journal.Watermarks().accepted_sequence<<" cleanup="<<journal.Watermarks().cleanup_sequence<<"\n";
            Check(!result.committed||result.commit_recovery_required,"fault never acknowledged "+mode);
            if(mode=="before-accept")Check(ReadImage(path)==f.image&&!accepted,"before acceptance untouched");
        }
        std::vector<std::byte> once;
        for(unsigned reopen=0;reopen<2;++reopen) {
            Tx journal(L"Strict");Configure(journal,stem+".wal");auto owner=OpenOwner(path,&journal);std::string error;
            auto result=ReplayVolumeQuotaReserve(*owner,journal,101,error);std::cout<<"replay "<<mode<<" owner="<<reopen<<" result="<<(result.has_value()?(*result?"true":"false"):"empty")<<" error="<<error<<"\n";
            Check(!result.has_value()||*result,"fresh owner actual WAL replay "+mode+": "+error);
            Check(!journal.HasUnappliedAcceptedWork(),"replay cleans existing debt");
            if(reopen==0)once=ReadImage(path);else Check(ReadImage(path)==once&&!result.has_value(),"second fresh owner no duplicate publication");
        }
        ObserveLimits(path,f,mode=="before-accept"?128:64,mode=="before-accept"?12:20);
        std::cout<<"PASS fault/reopen "<<mode<<"\n";
    }
}
}
int main(int argc,char** argv) {
    try {
        if(argc<2||argc>3)throw std::runtime_error("VolumeQuotaReserveTests <evidence folder> [group]");
        std::string group=argc==3?argv[2]:"all";
        auto run=std::filesystem::path(argv[1])/("run-"+std::to_string(GetCurrentProcessId())+"-"+std::to_string(GetTickCount64()));
        std::filesystem::create_directories(run);std::filesystem::current_path(run);std::cout<<"Evidence "<<run.string()<<"\n";
        if(group=="all"||group=="review-replay")ReviewReplayReservations();
        if(group=="all"||group=="review-late-nx")ReviewLateCheckpoint();
        if(group=="all"||group=="success")SuccessAndQuota();
        if(group=="all"||group=="refusal")QuotaRefusals();
        if(group=="all"||group=="codec")CodecAndCensus();
        if(group=="all"||group=="faults")FaultsAndReplay();
        if(group=="all"||group=="bindings")QuotaBindingAndRetainedReplay();
        if(group=="all"||group=="enforcement")QuotaEnforcementTransitions();
        std::cout<<"PASS quota/reserve "<<checks<<" checks\n";return 0;
    }catch(const std::exception& x){std::cerr<<"FAIL after "<<checks<<" checks: "<<x.what()<<"\n";return 1;}
}

