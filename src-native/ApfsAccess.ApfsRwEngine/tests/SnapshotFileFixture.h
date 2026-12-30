#pragma once
// A small volume with one snapshot: the same file, other contents then and now.
#include "NativeApfsReader.h"
#include "ApfsExtendedRecordCodec.h"
#include "SnapshotTestFixture.h"
#include <iostream>
#include <stdexcept>
#include <filesystem>
#include <fstream>

using namespace apfsaccess::catalog;
using namespace apfsaccess::rw;
using namespace apfsaccess::testfixture;
namespace {
unsigned cases=0, checks=0;
void Check(bool ok, const std::string& message) { ++checks; if(!ok) throw std::runtime_error(message); }
void Pass(const std::string& name) { ++cases; std::cout<<"PASS "<<name<<"\n"; }
using Record = apfsaccess::catalog::BtreeRecord;

template<class T, class F> Record Encode(const T& value, F encode) {
    Record out; std::string error; Check(encode(value,out,error),"fixture encode: "+error); return out;
}
Record Inode(std::uint64_t id, std::uint64_t size, unsigned links, bool directory=false) {
    AppleInodeRecord inode; inode.object_id=id;inode.parent_id=2;inode.private_id=id;
    inode.mode=directory?0040755:0100644; inode.children_or_links=links;
    inode.owner=501;inode.group=20;inode.bsd_flags=0x8000;inode.write_generation=17;
    inode.create_time=123456700;inode.modification_time=223456700;inode.change_time=323456700;inode.access_time=423456700;
    if(!directory) { inode.uncompressed_size=size;AppleExtendedField stream{8,0,Bytes(40)};
        PutU64LE(stream.data,0,size);PutU64LE(stream.data,8,4096);inode.extended_fields.push_back(stream); }
    return Encode(inode,EncodeAppleInodeRecord);
}
Record Drec(const std::string& name, std::uint64_t sibling_id = 0) {
    AppleDirectoryRecord d;d.parent_id=2;d.file_id=30;d.name_utf8=name;d.flags=8;d.date_added=987654300;
    if(sibling_id){AppleExtendedField sibling{1,0,Bytes(8)};PutU64LE(sibling.data,0,sibling_id);d.extended_fields.push_back(std::move(sibling));}
    Record out;std::string error;Check(EncodeAppleDirectoryRecord(d,out,error),"drec encode");return out;
}
struct Fixture : SnapshotFixture {
    std::vector<Record> fs, refs;
    Fixture() {
        fs={Inode(2,0,1,true),Drec("report.txt"),Inode(30,8,1),
            Encode(AppleFileExtentRecord{30,0,4096,220,0,4096},EncodeAppleFileExtentRecord),
            Encode(AppleDataStreamIdRecord{30,1},EncodeAppleDataStreamIdRecord),
            Encode(AppleXattrRecord{30,"com.apple.FinderInfo",kAppleXattrDataEmbedded,Bytes(32,std::byte{0x42})},EncodeAppleXattrRecord)};
        refs={Encode(ApplePhysicalExtentRecord{220,1,1,30,1},EncodeApplePhysicalExtentRecord)};
        Trees();
        auto live=fs;
        for(auto& r:live) if((ReadU64LE(r.key,0).value()>>60)==8) PutU64LE(r.value,8,221);
        PutRecords(7,live,20,root_oid,2,14);
        PutRecords(8,{Encode(ApplePhysicalExtentRecord{221,1,1,30,1},EncodeApplePhysicalExtentRecord)},20,8,kObjectPhysical|2,15);
        Bytes old(bs),current(bs);PutBytes(old,0,"snapshot",8);PutBytes(current,0,"LIVEVIEW",8);Put(220,old,false);Put(221,current,false);
    }
    void PutRecords(std::uint64_t block,std::vector<Record> records,std::uint64_t xid,std::uint64_t oid,
        std::uint32_t type,std::uint32_t subtype) {
        std::string error;
        if(subtype==14) Check(SortAppleBtreeRecords(records,AppleBtreeKeyOrder::FileSystemCaseSensitive,error),"sort fixture: "+error);
        std::vector<Bytes> k,v;for(auto& r:records){k.push_back(r.key);v.push_back(r.value);}
        Put(block,BuildRawLeafNode(k,v,xid,bs,0,oid,type,subtype));
    }
    void Trees() { PutRecords(183,fs,10,root_oid,2,14);PutRecords(184,refs,10,184,kObjectPhysical|2,15); }
    ApfsSnapshotIdentity Identity() const {std::vector<ApfsSnapshotInfo> out;std::string error;
        Check(Enumerate(out,error)&&out.size()==1,"fixture enumerate: "+error);return out[0].identity;}
    void External() {
        Bytes descriptor(48);PutU64LE(descriptor,0,40);PutU64LE(descriptor,8,9);PutU64LE(descriptor,16,4096);
        fs.push_back(Encode(AppleXattrRecord{30,"com.apple.ResourceFork",kAppleXattrDataStream,descriptor},EncodeAppleXattrRecord));
        fs.push_back(Encode(AppleDataStreamIdRecord{40,1},EncodeAppleDataStreamIdRecord));
        fs.push_back(Encode(AppleFileExtentRecord{40,0,4096,222,0,4096},EncodeAppleFileExtentRecord));
        refs.push_back(Encode(ApplePhysicalExtentRecord{222,1,1,30,1},EncodeApplePhysicalExtentRecord));
        Bytes bytes(bs);PutBytes(bytes,0,"fork-past",9);Put(222,bytes,false);Trees();
    }
    void Hardlinks() {
        fs[0]=Inode(2,0,2,true);fs[1]=Drec("report.txt",70);fs[2]=Inode(30,8,2);fs.push_back(Drec("alias.txt",71));
        fs.push_back(Encode(AppleSiblingLinkRecord{30,70,2,"report.txt"},EncodeAppleSiblingLinkRecord));
        fs.push_back(Encode(AppleSiblingLinkRecord{30,71,2,"alias.txt"},EncodeAppleSiblingLinkRecord));
        fs.push_back(Encode(AppleSiblingMapRecord{70,30},EncodeAppleSiblingMapRecord));
        fs.push_back(Encode(AppleSiblingMapRecord{71,30},EncodeAppleSiblingMapRecord));Trees();
    }
    void Multilevel(std::uint64_t mapping_xid=10,std::uint64_t header_xid=10) {
        AppleBtreeOptions opts;opts.block_size=4096;opts.xid=header_xid;opts.root_object_id=root_oid;opts.root_physical_block=183;
        // Force a real multilevel tree with 28 reachable empty regular files.
        fs[0]=Inode(2,0,29,true);
        for(unsigned n=0;n<28;++n) {
            auto inode=Inode(100+n,0,1);PutU64LE(inode.value,inode.value.size()-32,0);fs.push_back(inode);
            auto d=Drec("child-"+std::to_string(n));PutU64LE(d.value,0,100+n);fs.push_back(d);
        }
        opts.first_child_object_id=0x7000;opts.first_child_physical_block=230;
        opts.subtype=14;opts.key_order=AppleBtreeKeyOrder::FileSystemCaseSensitive;
        AppleSerializedBtree tree;std::string error;Check(SerializeAppleBtree(fs,opts,tree,error),"serialize multilevel: "+error);
        Check(tree.height>0,"real multilevel");std::vector<OmapRecordSpec> mappings;
        for(auto& object:tree.objects) {Put(object.location.physical_block,object.bytes);
            if(object.location.physical_block!=183) mappings.push_back({object.location.object_id,object.location.physical_block,0,mapping_xid});}
        SetMappings(mappings);
    }
};
void SaveImage(const std::filesystem::path& path,const Bytes& bytes) {
    std::ofstream out(path,std::ios::binary|std::ios::trunc);
    out.write(reinterpret_cast<const char*>(bytes.data()),bytes.size());Check(bool(out),"save image fixture");
}
MetadataStore::VolumeContext Context(const std::filesystem::path& path,const ApfsSnapshotIdentity& id) {
    MetadataStore::VolumeContext c;c.device_path=std::filesystem::absolute(path).wstring();c.device_offset_bytes=id.scope.store_offset_bytes;
    c.volume_object_id=id.scope.volume_oid;c.container_uuid_hex=id.scope.container_uuid_hex;return c;
}
}
