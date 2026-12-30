#pragma once
#include "NativeVolumeRename.h"
#include "ApfsSnapshotStore.h"
#include <array>

namespace apfsaccess::rw {
// What 1.0.7 wrote to its journal before it created or deleted a snapshot in a disk image. Nothing
// writes it any more; an old journal that still names an unfinished change keeps the volume read-only.
struct NativeSnapshotIntent {
    bool create = true;
    catalog::ApfsSnapshotScope scope;
    std::uint64_t snapshot_xid = 0, time_ns = 0, inum = 0;
    std::string name;
    catalog::ApfsSnapshotIdentity expected_identity;
    std::vector<catalog::ApfsSnapshotIdentity> inventory;
    std::vector<std::uint64_t> pins;
    std::array<std::uint8_t,32> preimage_hash{}, publication_hash{};
    std::uint64_t checkpoint_slot=0;
    std::vector<std::byte> checkpoint_slot_preimage;
};
namespace snapshot_wire {
inline void Put(std::vector<std::byte>& b, std::uint64_t n) { for(unsigned i=0;i<8;++i)b.push_back(std::byte((n>>(8*i))&255)); }
inline void Text(std::vector<std::byte>& b,const std::string& s){Put(b,s.size());for(unsigned char c:s)b.push_back(std::byte(c));}
inline void Identity(std::vector<std::byte>& b,const catalog::ApfsSnapshotIdentity& id) {
    Put(b,id.snapshot_xid);Text(b,id.name_utf8);
    for(auto n:{id.superblock_physical_block,id.omap_physical_block,id.omap_tree_physical_block,id.root_oid,id.root_physical_block,id.extentref_physical_block})Put(b,n);
}
}
inline std::vector<std::byte> EncodeNativeSnapshotIntent(const NativeSnapshotIntent& p) {
    using namespace snapshot_wire;std::vector<std::byte>b;
    Put(b,0x31504e53);Put(b,p.create?18:19);Put(b,p.scope.store_offset_bytes);Put(b,p.scope.store_size_bytes);
    Text(b,p.scope.container_uuid_hex);Text(b,p.scope.volume_uuid_hex);Put(b,p.scope.volume_oid);Put(b,p.scope.checkpoint_xid);
    Put(b,p.snapshot_xid);Text(b,p.name);Put(b,p.time_ns);Put(b,p.inum);
    Identity(b,p.expected_identity);
    Put(b,p.inventory.size());for(const auto& id:p.inventory)Identity(b,id);
    Put(b,p.pins.size());for(auto xid:p.pins)Put(b,xid);
    Put(b,p.checkpoint_slot);Put(b,p.checkpoint_slot_preimage.size());b.insert(b.end(),p.checkpoint_slot_preimage.begin(),p.checkpoint_slot_preimage.end());
    for(const auto& hash:{p.preimage_hash,p.publication_hash})for(auto c:hash)b.push_back(std::byte(c));
    return b;
}
inline bool DecodeNativeSnapshotIntent(std::span<const std::byte>b,NativeSnapshotIntent& out) {
    out={};if(b.size()<200 || b.size()>131072)return false;
    std::size_t at=0;bool ok=true;
    auto get=[&](){std::uint64_t n=0;if(b.size()-at<8){ok=false;return n;}for(unsigned i=0;i<8;++i)n|=std::uint64_t(std::to_integer<unsigned char>(b[at++]))<<(8*i);return n;};
    auto text=[&](std::string& s){auto n=get();if(!ok||n>255||n>b.size()-at){ok=false;return;}s.assign(reinterpret_cast<const char*>(b.data()+at),n);at+=n;};
    if(get()!=0x31504e53)return false;const auto op=get();if(op!=18&&op!=19)return false;
    NativeSnapshotIntent p;p.create=op==18;p.scope.store_offset_bytes=get();p.scope.store_size_bytes=get();
    text(p.scope.container_uuid_hex);text(p.scope.volume_uuid_hex);p.scope.volume_oid=get();p.scope.checkpoint_xid=get();
    p.snapshot_xid=get();text(p.name);p.time_ns=get();p.inum=get();
    const auto identity=[&](const catalog::ApfsSnapshotScope&scope){catalog::ApfsSnapshotIdentity id;id.scope=scope;id.snapshot_xid=get();text(id.name_utf8);
        id.superblock_physical_block=get();id.omap_physical_block=get();id.omap_tree_physical_block=get();id.root_oid=get();id.root_physical_block=get();id.extentref_physical_block=get();return id;};
    auto expected_scope=p.scope;if(p.create)++expected_scope.checkpoint_xid;p.expected_identity=identity(expected_scope);
    auto count=get();if(!ok||count>64)return false;
    std::uint64_t last=0;
    for(std::uint64_t i=0;i<count;++i){catalog::ApfsSnapshotIdentity id;id.scope=p.scope;id.snapshot_xid=get();text(id.name_utf8);
        id.superblock_physical_block=get();id.omap_physical_block=get();id.omap_tree_physical_block=get();id.root_oid=get();id.root_physical_block=get();id.extentref_physical_block=get();
        if(!ok||id.snapshot_xid<=last||id.snapshot_xid>p.scope.checkpoint_xid||!ValidNativeVolumeLabel(id.name_utf8)||!id.superblock_physical_block||!id.omap_physical_block||!id.omap_tree_physical_block||!id.root_oid||!id.root_physical_block||!id.extentref_physical_block)return false;
        if(std::any_of(p.inventory.begin(),p.inventory.end(),[&](const auto&prior){return prior.name_utf8==id.name_utf8;}))return false;
        last=id.snapshot_xid;p.inventory.push_back(std::move(id));}
    count=get();if(!ok||count>64)return false;last=0;
    for(std::uint64_t i=0;i<count;++i){auto xid=get();if(!ok||!xid||xid<=last||xid>p.scope.checkpoint_xid)return false;last=xid;p.pins.push_back(xid);}
    p.checkpoint_slot=get();count=get();if(!ok||count>65536||count>b.size()-at)return false;
    p.checkpoint_slot_preimage.assign(b.begin()+at,b.begin()+at+count);at+=count;
    if(!ok||b.size()-at!=64)return false;
    for(auto* hash:{&p.preimage_hash,&p.publication_hash})for(auto& c:*hash)c=std::to_integer<std::uint8_t>(b[at++]);
    if(p.scope.store_offset_bytes||!p.scope.store_size_bytes||!p.scope.volume_oid||!p.scope.checkpoint_xid||p.scope.checkpoint_xid==UINT64_MAX||
        !ValidRenameUuid(p.scope.container_uuid_hex)||!ValidRenameUuid(p.scope.volume_uuid_hex)||!ValidNativeVolumeLabel(p.name)||!p.time_ns||
        p.pins.empty()||p.pins.back()!=p.scope.checkpoint_xid)return false;
    const auto found=std::find_if(p.inventory.begin(),p.inventory.end(),[&](const auto& id){return id.snapshot_xid==p.snapshot_xid&&id.name_utf8==p.name;});
    const auto& target=p.expected_identity;
    if(target.snapshot_xid!=p.snapshot_xid||target.name_utf8!=p.name||!target.superblock_physical_block||!target.omap_physical_block||!target.omap_tree_physical_block||!target.root_oid||!target.root_physical_block||!target.extentref_physical_block)return false;
    if(p.create){if(p.snapshot_xid!=p.scope.checkpoint_xid+1||std::any_of(p.inventory.begin(),p.inventory.end(),[&](const auto& id){return id.name_utf8==p.name;}))return false;}
    else if(found==p.inventory.end()||p.inum||*found!=target)return false;
    out=std::move(p);return true;
}
}
