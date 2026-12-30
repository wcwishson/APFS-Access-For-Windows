#define APPLE_CLONE_TEST_HELPERS_ONLY
#include "AppleCloneCowTests.cpp"
#include "SnapshotTools.h"
#include "ContainerMountCoordinator.h"
#include "TransactionManager.h"
#include "VolumeMetadata.h"
#include "SnapshotRuntimeSource.h"
#include "NativeApfsReader.h"
#include <fstream>
#include <filesystem>
#include <bcrypt.h>
namespace {
using Store=MetadataStore;using Owner=ContainerMountCoordinator;using Tx=TransactionManager;
void Save(const std::filesystem::path&p,const std::vector<std::byte>&b){std::ofstream f(p,std::ios::binary);f.write(reinterpret_cast<const char*>(b.data()),b.size());Check(!!f,"save image");}
std::vector<std::byte> Bytes(const std::filesystem::path&p){std::ifstream f(p,std::ios::binary);std::vector<char> b((std::istreambuf_iterator<char>(f)),{});std::vector<std::byte> r(b.size());memcpy(r.data(),b.data(),b.size());return r;}
BuilderStore RuntimeSpec(unsigned owners=1){auto spec=CloneSpec(owners);spec.block_count=2048;spec.authoritative_checkpoint_ring_blocks=64;spec.authoritative_internal_pool_blocks=64;
    for(auto&r:spec.volumes[0].filesystem_records)if(Type(r)==3){AppleInodeRecord i;std::string e;Check(ApfsExtendedRecordCodec::DecodeInode(r,i,e),e);for(auto&f:i.extended_fields)f.flags=0;Check(EncodeAppleInodeRecord(i,r,e),e);}
    for(auto& seed:spec.authoritative_seeded_main_blocks)seed.first+=384;
    for(auto&r:spec.volumes[0].filesystem_records)if(Type(r)==8)PutU64LE(r.value,8,512);
    PutU64LE(spec.volumes[0].extentref_records[0].key,0,(2ull<<60)|512);
    AppleXattrRecord fork;fork.object_id=17;fork.name_utf8="com.apple.ResourceFork";fork.flags=kAppleXattrDataEmbedded;fork.data={std::byte{1},std::byte{2},std::byte{3}};apfsaccess::catalog::BtreeRecord encoded;std::string error;Check(EncodeAppleXattrRecord(fork,encoded,error),error);spec.volumes[0].filesystem_records.push_back(encoded);std::stable_sort(spec.volumes[0].filesystem_records.begin(),spec.volumes[0].filesystem_records.end(),[](const auto&a,const auto&b){return std::tuple(Id(a),Type(a),Type(a)==4?std::vector<std::byte>(a.key.begin()+10,a.key.end()):std::vector<std::byte>{})<std::tuple(Id(b),Type(b),Type(b)==4?std::vector<std::byte>(b.key.begin()+10,b.key.end()):std::vector<std::byte>{});});
    auto sibling=spec.volumes[0];sibling.oid=102;sibling.uuid_hex=std::string(32,'c');
    for(auto&r:sibling.filesystem_records)if(Type(r)==8)PutU64LE(r.value,8,528);
    PutU64LE(sibling.extentref_records[0].key,0,(2ull<<60)|528);spec.volumes.push_back(sibling);
    for(unsigned i=0;i<4;++i)spec.authoritative_seeded_main_blocks.push_back({528+i,std::vector<std::byte>(kBlockSize,std::byte(90+i))});return spec;
}
void Configure(Tx&j,const std::filesystem::path&p){j.SetJournalPath(std::filesystem::absolute(p).wstring());j.SetVolumeIdentity(L"apfs-vol:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:101");}
std::unique_ptr<Owner> Open(const std::filesystem::path&p,Tx&j){std::string e;auto o=Owner::Open(std::filesystem::absolute(p).string(),0,e,CatalogLoadPolicy::StrictApple,true,true);Check(!!o,"owner: "+e);
    std::vector<VolumeCheckpointPins> census;
    for(auto oid:{101ull,102ull}){ContainerVolumeSession s;s.volume_object_id=oid;s.container_uuid_hex=o->ContainerUuidHex();s.requested_write=true;s.use_canonical_transaction=true;
        Check(o->MountVolume(s,e),"session: "+e);VolumeCheckpointPins pins;pins.volume_object_id=oid;if(oid==101){const bool loaded=j.LoadRequiredCheckpointXidsSinceCleanup(pins.required_checkpoint_xids,&e);Check(loaded,"wal pins ("+p.string()+"): "+e);pins.unapplied_accepted_work=j.HasUnappliedAcceptedWork();}census.push_back(pins);}
    Check(o->InitializeRequiredCheckpointCensus(census,e),"census: "+e);return o;
}
void Success(const ContainerCommitResult&r){Check(r.committed&&!r.commit_recovery_required&&r.commit_status_code==static_cast<int>(Store::CommitStatus::Committed),"commit: "+r.error+" stage="+r.commit_stage);}
std::vector<ApfsSnapshotInfo> List(Owner&o){auto*store=o.FindSessionStore(101);const auto&cp=*store->AuthoritativeAppleCheckpointView();SnapshotRuntimeDeviceSource s(store->Device(),cp.container.superblock);
    ApfsSnapshotScope scope{0,s.SizeBytes(),o.ContainerUuidHex(),cp.volumes[0].superblock.uuid_hex,101,o.CheckpointXid()};std::vector<ApfsSnapshotInfo> out;std::string e;Check(s.IsValid()&&apfsaccess::testfixture::EnumerateFully(s,scope,out,e),"list: "+e);return out;}
// These plan a snapshot with the engine's planner, write it to the image and let the mounted volumes read it again.
void Publish(Owner&o,const AppleCheckpointPublicationPlan&p){
    auto&device=const_cast<BlockDevice&>(o.Device());std::string e;
    for(const auto&w:p.before_superblock_writes)Check(device.Write(w.physical_block*p.block_size,w.bytes),"snapshot block");
    Check(device.Flush()&&device.Write(p.superblock_write.physical_block*p.block_size,p.superblock_write.bytes)&&device.Flush(),"snapshot checkpoint");
    for(auto oid:{101ull,102ull})Check(o.RefreshSessionForRecovery(oid,e)&&o.RefreshCheckpointFromSession(oid,e),"reload after snapshot change: "+e);
}
std::vector<std::uint64_t> Pins(Owner&o){std::set<std::uint64_t> pins{o.CheckpointXid()};
    for(const auto&v:o.CheckpointCensusSnapshot())pins.insert(v.required_checkpoint_xids.begin(),v.required_checkpoint_xids.end());return {pins.begin(),pins.end()};}
void Create(Owner&o,Tx&,const char*name,std::uint64_t oid=101){
    const auto&store=*o.FindSessionStore(oid);const auto&cp=*store.AuthoritativeAppleCheckpointView();SnapshotRuntimeDeviceSource source(store.Device(),cp.container.superblock);
    AppleSnapshotCreateRequest r;r.volume_object_id=oid;r.name_utf8=name;r.creation_time_ns=1700000000000000000ull;r.required_checkpoint_xids=Pins(o);
    AppleSnapshotPlan plan;std::string e;const bool ok=PlanAppleSnapshotCreate(source,cp,r,plan,e);Check(ok,"plan snapshot: "+e);Publish(o,plan.commit.publication);
}
void Delete(Owner&o,Tx&,const ApfsSnapshotIdentity&id){
    const auto&store=*o.FindSessionStore(id.scope.volume_oid);const auto&cp=*store.AuthoritativeAppleCheckpointView();SnapshotRuntimeDeviceSource source(store.Device(),cp.container.superblock);
    AppleSnapshotDeleteRequest r;r.expected=id;r.required_checkpoint_xids=Pins(o);
    AppleSnapshotPlan plan;std::string e;const bool ok=PlanAppleSnapshotDelete(source,cp,r,plan,e);Check(ok,"plan snapshot removal: "+e);Publish(o,plan.commit.publication);
}

Fixture Fresh(const std::filesystem::path&path,BuilderStore spec=RuntimeSpec()){
    Fixture f(spec);PutU32LE(f.image,2*kBlockSize+0x20,1);std::vector<std::byte> omap(f.image.begin()+2*kBlockSize,f.image.begin()+3*kBlockSize);FletcherForBlock(omap,kBlockSize);std::copy(omap.begin(),omap.end(),f.image.begin()+2*kBlockSize);f.Reload();Save(path,f.image);return f;
}
void HashPayload(std::span<const std::byte>b,std::array<std::uint8_t,32>&h){BCRYPT_ALG_HANDLE a=nullptr;Check(BCryptOpenAlgorithmProvider(&a,BCRYPT_SHA256_ALGORITHM,nullptr,0)>=0,"hash provider");Check(BCryptHash(a,nullptr,0,reinterpret_cast<PUCHAR>(const_cast<std::byte*>(b.data())),static_cast<ULONG>(b.size()),h.data(),32)>=0,"hash");BCryptCloseAlgorithmProvider(a,0);}
void Live(Owner&o,Tx&j,Store::MutationRequest request,const std::vector<std::byte>&payload={}){
    const auto operation=request.operation;const auto preimage=o.CheckpointXid();std::uint64_t seq=0;
    auto source_payload=payload;
    if(operation!=Store::MutationOperation::Write){auto*store=o.FindSessionStore(101);const auto inode=store->LookupCommittedInodeByPath(request.path);if(inode)Check(store->ReadCommittedFileRange(request.path,0,inode->logical_size,source_payload),"read live mutation source");}
    if(operation==Store::MutationOperation::SetFileSize && request.length>source_payload.size())source_payload.resize(request.length,std::byte{0});

    auto result=o.Commit(101,{request},[&](const auto&requests,const auto&ids,std::uint64_t xid,auto&pins,std::string&e){
        Tx::MutationIntent intent;intent.path=requests[0].path;intent.secondary_path=requests[0].secondary_path;intent.object_id=ids[0].object_id;intent.generation=ids[0].generation;intent.offset=requests[0].offset;intent.length=requests[0].length;
        if(operation==Store::MutationOperation::Write){intent.kind=Tx::MutationKind::Write;intent.inline_payload=payload;}
        else if(operation==Store::MutationOperation::SetFileSize)intent.kind=Tx::MutationKind::SetFileSize;
        else if(operation==Store::MutationOperation::SetExtendedAttribute){intent.kind=Tx::MutationKind::SetExtendedAttribute;intent.length=0;intent.inline_payload=requests[0].inline_payload;}
        else return false;
        if(!intent.inline_payload.empty()){intent.payload_length=intent.inline_payload.size();HashPayload(intent.inline_payload,intent.payload_checksum);}
        if(!j.Begin()||!j.RecordMutation(intent)||!j.Accept(xid)){e="live acceptance";return false;}seq=j.Watermarks().accepted_sequence;return j.LoadRequiredCheckpointXidsSinceCleanup(pins,&e);
    },[&](std::size_t,const auto&,const auto&,std::string&){o.FindSessionStore(101)->SetFilePayloadRangeProvider([&](const auto&,auto,auto at,std::span<std::byte>b){if(at>source_payload.size()||b.size()>source_payload.size()-at)return false;std::copy_n(source_payload.begin()+at,b.size(),b.begin());return true;});return true;},{},false,{}, {},
    [&](const Store&store,std::uint64_t,std::string&e){return store.ValidateRequiredRecoveryCheckpoints({preimage},e);});
    // Ordinary live verification is independent of WAL sequence numbers.
    Success(result);
    Check(j.MarkApfsDurableThrough(seq)&&j.MarkCleanedThrough(seq),"live cleanup");std::vector<std::uint64_t>pins;std::string e;Check(j.LoadRequiredCheckpointXidsSinceCleanup(pins,&e)&&o.UpdateRequiredCheckpointXids(101,pins,e),"live pin retirement");
}
std::vector<std::byte> LiveBytes(Owner&o,const std::wstring&path){auto*s=o.FindSessionStore(101);auto i=s->LookupCommittedInodeByPath(path);Check(!!i,"live inode");std::vector<std::byte>b;Check(s->ReadCommittedFileRange(path,0,i->logical_size,b),"live bytes");return b;}
// The bytes of one file of a snapshot, read as the snapshot mount does.
bool ReadOld(const apfsaccess::catalog::RandomAccessSource&source,const auto&view,std::uint64_t inode,std::size_t size,std::vector<std::byte>&out){
    out.assign(size,std::byte{0});std::uint64_t done=0;const auto it=view.read_extents_by_inode.find(inode);if(it==view.read_extents_by_inode.end())return !size;
    for(const auto&e:it->second){if(e.logical_offset>=size)continue;const auto n=(std::min)(std::uint64_t(size)-e.logical_offset,e.bytes);std::vector<std::byte>b;
        if(e.physical_address){if(!source.Read(e.physical_address,static_cast<std::size_t>(n),b))return false;std::copy(b.begin(),b.end(),out.begin()+e.logical_offset);}done+=n;}
    return done==size;
}
void Observe(Owner&o,std::size_t index,const std::vector<std::byte>&expected,const std::vector<std::byte>&fork){
    auto id=List(o).at(index).identity;std::string e;auto*store=o.FindSessionStore(101);SnapshotRuntimeDeviceSource source(store->Device(),store->AuthoritativeAppleCheckpointView()->container.superblock);
    NativeSnapshotSelection wanted{id.scope.container_uuid_hex,101,id.snapshot_xid,{},{}};NativeApfsVolumeProjection view;std::wstring why;
    const bool loaded=NativeApfsReader::TryLoadSnapshotProjection(store->Device(),wanted,view,why);Check(loaded&&wanted.name_utf8==id.name_utf8,"read snapshot: "+std::string(why.begin(),why.end()));
    std::vector<std::byte>b;Check(ReadOld(source,view,17,expected.size(),b)&&b==expected,"historical payload hash/bytes exact");
    std::array<std::uint8_t,32>a{},c{};HashPayload(expected,a);HashPayload(b,c);Check(a==c,"historical SHA256");
    Check(view.extended_attributes_by_inode.at(17).at("com.apple.ResourceFork").data==fork,"historical resource fork exact");
    auto inode=std::find_if(view.inodes.begin(),view.inodes.end(),[](const auto&i){return i.object_id==17;});Check(inode!=view.inodes.end()&&inode->mode==0100640&&inode->owner==501&&inode->group==20&&inode->logical_size==expected.size(),"historical metadata exact");
    Check(inode->xid==id.snapshot_xid,"historical file-view XID preserved");
}
void Lifecycle(){
    auto f=Fresh("lifecycle.apfs");Tx j(L"Strict");Configure(j,"lifecycle.wal");auto o=Open("lifecycle.apfs",j);const auto original=LiveBytes(*o,L"\\clone0");Create(*o,j,"one");Observe(*o,0,original,{std::byte{1},std::byte{2},std::byte{3}});
    auto write=[&](const std::wstring&path,std::vector<std::byte>payload){Store::MutationRequest r;r.operation=Store::MutationOperation::Write;r.path=path;r.length=payload.size();Live(*o,j,r,payload);};
    std::vector<std::byte> second(original.size(),std::byte{0x42});write(L"\\clone0",second);Observe(*o,0,original,{std::byte{1},std::byte{2},std::byte{3}});
    Store::MutationRequest resize;resize.operation=Store::MutationOperation::SetFileSize;
    Store::MutationRequest attr;attr.operation=Store::MutationOperation::SetExtendedAttribute;attr.path=L"\\clone0";attr.secondary_path=L"com.apple.ResourceFork";attr.inline_payload={std::byte{9},std::byte{8}};attr.length=attr.inline_payload.size();Live(*o,j,attr);
    Create(*o,j,"two");Observe(*o,1,second,{std::byte{9},std::byte{8}});Observe(*o,0,original,{std::byte{1},std::byte{2},std::byte{3}});
    std::vector<std::byte> third(original.size(),std::byte{0x58});write(L"\\clone0",third);resize.path=L"\\clone0";resize.length=8192;Live(*o,j,resize);third.resize(8192);
    Observe(*o,0,original,{std::byte{1},std::byte{2},std::byte{3}});Observe(*o,1,second,{std::byte{9},std::byte{8}});
    Save("two-history.apfs",Bytes("lifecycle.apfs"));Delete(*o,j,List(*o)[0].identity);Observe(*o,0,second,{std::byte{9},std::byte{8}});Check(LiveBytes(*o,L"\\clone0")==third,"live preserved after oldest deletion");Delete(*o,j,List(*o)[0].identity);Check(List(*o).empty()&&LiveBytes(*o,L"\\clone0")==third,"last deletion preserves live");
    const auto sibling=f.checkpoint.volumes[1].superblock_object.physical_block;const auto now=Bytes("lifecycle.apfs");Check(std::equal(now.begin()+sibling*kBlockSize,now.begin()+(sibling+1)*kBlockSize,f.image.begin()+sibling*kBlockSize),"sibling APSB unchanged");

    std::cout<<"PASS actual snapshot/live/truncate/fork/oldest/newest/last lifecycle\n";
}
void Newest(){Fixture f(RuntimeSpec());const std::vector<std::byte> original(f.image.begin()+512*kBlockSize,f.image.begin()+516*kBlockSize);
    {Tx branch(L"Strict");Configure(branch,"newest.wal");Save("newest.apfs",Bytes("two-history.apfs"));auto other=Open("newest.apfs",branch);Delete(*other,branch,List(*other)[1].identity);Observe(*other,0,original,{std::byte{1},std::byte{2},std::byte{3}});Delete(*other,branch,List(*other)[0].identity);}
}


}
#ifndef SNAPSHOT_RUNTIME_TEST_HELPERS_ONLY
#include "SnapshotSiblingMutationTests.h"
int main(int argc, char** argv){try{
    // Isolate fixed filenames from the shared CTest working directory and from
    // reruns: each invocation runs in a fresh private directory.
    const auto root=std::filesystem::current_path();std::filesystem::path run_dir;
    for(unsigned n=0;n<1024;++n){auto path=root/("snapshot-runtime-run-"+std::to_string(n));
        if(std::filesystem::create_directory(path)){run_dir=std::move(path);break;}}
    Check(!run_dir.empty(),"fresh private snapshot-runtime evidence directory");
    std::filesystem::current_path(run_dir);
    try{if(argc==2 && std::string_view(argv[1])=="--test-sibling-mutations")SiblingSnapshotMutations();
        else if(argc==2 && std::string_view(argv[1])=="--test-snapshot-recovery") {Lifecycle();Newest();}
        else if(argc==1){Lifecycle();Newest();SiblingSnapshotMutations();}
        else throw std::runtime_error("Unknown focused snapshot test option");}
    catch(...){std::filesystem::current_path(root);throw;}
    std::filesystem::current_path(root);
    std::cout<<"SnapshotRuntimeTests: "<<checks<<" checks, 0 failures\n";return 0;}catch(const std::exception&e){std::cerr<<"FAIL after "<<checks<<" checks: "<<e.what()<<"\n";return 1;}}

#endif
