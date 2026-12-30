#include "../include/NativeSnapshotIntent.h"
#include "WriteAheadLog.h"
#include "BlockDevice.h"
#include <bcrypt.h>
#include <iostream>
#include <fstream>
#include <iterator>
#include <limits>
#include <stdexcept>
#include <utility>
using namespace apfsaccess::rw;

namespace {
std::uint64_t ReadWire64(std::span<const std::byte> bytes,std::size_t at){
    if(at>bytes.size()||bytes.size()-at<8)throw std::runtime_error("test wire field truncated");
    std::uint64_t value=0;for(unsigned i=0;i<8;++i)value|=std::uint64_t(std::to_integer<unsigned char>(bytes[at+i]))<<(8*i);return value;
}
void PatchWire64(std::vector<std::byte>& bytes,std::size_t at,std::uint64_t value){
    (void)ReadWire64(bytes,at);for(unsigned i=0;i<8;++i)bytes[at+i]=std::byte((value>>(8*i))&255);
}
struct TextWire {std::size_t length=0,data=0,size=0;};
struct PeerWire {std::size_t oid=0;TextWire uuid,journal;};
struct ReceiptWire {
    std::size_t version=0,kind=0,bus=0,code_set=0,vpd_type=0,vpd_length=0,identifier=0;
    TextWire vendor,product,revision,serial,selected;
    std::size_t disk_guid=0,partition_guid=0,partition_offset=0,partition_length=0,base=0,limit=0,disk_size=0;
    std::size_t logical_sector=0,physical_sector=0,peer_count=0,end=0;
    std::vector<PeerWire> peers;
};
ReceiptWire LocateReceipt(std::span<const std::byte> bytes,std::size_t start){
    // Walk only the valid fixture to locate fields; malformed bytes never use the production encoder.
    std::size_t at=start;
    const auto word=[&](){const auto field=at;(void)ReadWire64(bytes,at);at+=8;return field;};
    const auto skip=[&](std::uint64_t count){if(at>bytes.size()||count>bytes.size()-at)throw std::runtime_error("test wire extent truncated");at+=static_cast<std::size_t>(count);};
    const auto text=[&](){TextWire field;field.length=word();field.data=at;const auto count=ReadWire64(bytes,field.length);skip(count);field.size=static_cast<std::size_t>(count);return field;};
    ReceiptWire result;result.version=word();result.kind=word();result.bus=word();
    result.vendor=text();result.product=text();result.revision=text();result.serial=text();
    result.code_set=word();result.vpd_type=word();result.vpd_length=word();result.identifier=at;skip(ReadWire64(bytes,result.vpd_length));
    result.disk_guid=at;skip(16);result.partition_guid=at;skip(16);
    result.partition_offset=word();result.partition_length=word();result.base=word();result.limit=word();result.disk_size=word();
    result.logical_sector=word();result.physical_sector=word();result.selected=text();result.peer_count=word();
    const auto count=ReadWire64(bytes,result.peer_count);if(count>100)throw std::runtime_error("test fixture peer count invalid");
    for(std::uint64_t i=0;i<count;++i){PeerWire peer;peer.oid=word();peer.uuid=text();peer.journal=text();result.peers.push_back(peer);}
    result.end=at;return result;
}
void ReplaceWireText(std::vector<std::byte>& bytes,const TextWire& field,std::string_view text){
    bytes.erase(bytes.begin()+field.data,bytes.begin()+field.data+field.size);
    std::vector<std::byte> replacement;for(unsigned char c:text)replacement.push_back(std::byte(c));
    bytes.insert(bytes.begin()+field.data,replacement.begin(),replacement.end());PatchWire64(bytes,field.length,text.size());
}
void ReplaceWireIdentifier(std::vector<std::byte>& bytes,const ReceiptWire& fields,std::span<const std::byte> identifier){
    const auto old=ReadWire64(bytes,fields.vpd_length);
    bytes.erase(bytes.begin()+fields.identifier,bytes.begin()+fields.identifier+static_cast<std::size_t>(old));
    bytes.insert(bytes.begin()+fields.identifier,identifier.begin(),identifier.end());PatchWire64(bytes,fields.vpd_length,identifier.size());
}
void AppendWalLe(std::vector<std::uint8_t>& bytes,std::uint64_t value,unsigned width){
    for(unsigned i=0;i<width;++i)bytes.push_back(static_cast<std::uint8_t>((value>>(8*i))&255));
}
void PatchWal32(std::vector<std::uint8_t>& bytes,std::size_t at,std::uint32_t value){
    for(unsigned i=0;i<4;++i)bytes.at(at+i)=static_cast<std::uint8_t>((value>>(8*i))&255);
}
void RepairWalChecksum(std::vector<std::uint8_t>& bytes){
    PatchWal32(bytes,12,0);std::uint32_t checksum=2166136261u;
    for(auto byte:bytes){checksum^=byte;checksum*=16777619u;}PatchWal32(bytes,12,checksum);
}
std::vector<std::uint8_t> IndependentSnapshotWal(const WriteAheadLog::Record& record){
    // Fixed v2 envelope construction bypasses EncodeForTest's shape rejection.
    std::vector<std::uint8_t> bytes;
    AppendWalLe(bytes,0x574c4141,4);AppendWalLe(bytes,2,2);AppendWalLe(bytes,152,2);AppendWalLe(bytes,0,4);AppendWalLe(bytes,0,4);
    AppendWalLe(bytes,record.transaction_id,8);AppendWalLe(bytes,record.sequence,8);
    AppendWalLe(bytes,static_cast<std::uint32_t>(record.operation),4);AppendWalLe(bytes,static_cast<std::uint32_t>(record.state),4);
    for(auto value:{record.object_id,record.parent_object_id,record.payload_spool_id,record.payload_offset,record.payload_length,
        record.logical_offset,record.logical_length,record.flags})AppendWalLe(bytes,value,8);
    for(auto size:{record.path_utf8.size(),record.secondary_path_utf8.size(),record.volume_identity.size(),record.inline_payload.size()})AppendWalLe(bytes,size,4);
    bytes.insert(bytes.end(),record.payload_sha256.begin(),record.payload_sha256.end());
    if(bytes.size()!=152)throw std::runtime_error("test v2 header size invalid");
    for(const auto* text:{&record.path_utf8,&record.secondary_path_utf8,&record.volume_identity})bytes.insert(bytes.end(),text->begin(),text->end());
    for(auto byte:record.inline_payload)bytes.push_back(std::to_integer<std::uint8_t>(byte));
    if(bytes.size()>UINT32_MAX)throw std::runtime_error("test WAL size overflow");
    PatchWal32(bytes,8,static_cast<std::uint32_t>(bytes.size()));RepairWalChecksum(bytes);return bytes;
}
bool IntentIsReset(const NativeSnapshotIntent& value){
    const NativeSnapshotIntent empty;
    return value.create==empty.create&&value.scope==empty.scope&&value.snapshot_xid==0&&value.time_ns==0&&value.inum==0&&value.name.empty()&&
        value.expected_identity==empty.expected_identity&&value.inventory.empty()&&value.pins.empty()&&value.preimage_hash==empty.preimage_hash&&
        value.publication_hash==empty.publication_hash&&value.checkpoint_slot==0&&value.checkpoint_slot_preimage.empty();
}
}

int main(){NativeSnapshotIntent p;p.scope={0,4096*1024,std::string(32,'a'),std::string(32,'b'),101,20};p.snapshot_xid=21;p.name="one";p.time_ns=1;p.pins={20};p.expected_identity={p.scope,21,"one",1,2,3,4,5,6};p.expected_identity.scope.checkpoint_xid=21;
    WriteAheadLog::Record r;r.operation=static_cast<WriteAheadLog::OperationKind>(18);r.object_id=101;r.parent_object_id=21;r.path_utf8="\\";r.inline_payload=EncodeNativeSnapshotIntent(p);r.payload_length=r.inline_payload.size();
    BCRYPT_ALG_HANDLE a=nullptr;if(BCryptOpenAlgorithmProvider(&a,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0)return 2;
    auto s=BCryptHash(a,nullptr,0,reinterpret_cast<PUCHAR>(r.inline_payload.data()),static_cast<ULONG>(r.inline_payload.size()),r.payload_sha256.data(),32);BCryptCloseAlgorithmProvider(a,0);if(s<0)return 2;
    unsigned checks=0;auto check=[&](bool value){++checks;if(!value)throw std::runtime_error("snapshot WAL invariant "+std::to_string(checks));};
    unsigned decoder_negatives=0,reset_checks=0,vpd_roundtrips=0,unknown_sector_roundtrips=0,wal_shape_negatives=0,wal_integrity_negatives=0,wal_rid_negatives=0,wal_controls=0;
    const auto require=[&](bool value,const std::string& label){++checks;if(!value)throw std::runtime_error(label+" (check "+std::to_string(checks)+")");};
    try{
        check(WriteAheadLog::InlinePayloadIsConsistent(r));
        r.volume_identity="apfs-vol:"+p.scope.container_uuid_hex+":101";r.transaction_id=1;r.sequence=1;
        const auto hash=[&](auto&record){BCRYPT_ALG_HANDLE a=nullptr;check(BCryptOpenAlgorithmProvider(&a,BCRYPT_SHA256_ALGORITHM,nullptr,0)>=0);check(BCryptHash(a,nullptr,0,reinterpret_cast<PUCHAR>(record.inline_payload.data()),static_cast<ULONG>(record.inline_payload.size()),record.payload_sha256.data(),32)>=0);BCryptCloseAlgorithmProvider(a,0);};
        for(auto version:{1,3,99})check(WriteAheadLog::EncodeForTest(r,static_cast<std::uint16_t>(version)).empty());
        const auto encoded=WriteAheadLog::EncodeForTest(r,2);check(!encoded.empty());{std::ofstream f("snapshot-envelope.wal",std::ios::binary);f.write(reinterpret_cast<const char*>(encoded.data()),encoded.size());}
        auto read=WriteAheadLog::ReadAll("snapshot-envelope.wal",r.volume_identity);check(read.status==WriteAheadLog::ReadStatus::Ok&&read.records.size()==1&&read.records[0].inline_payload==r.inline_payload);
        for(unsigned mode=0;mode<6;++mode){auto bad=r;if(mode==0)++bad.parent_object_id;if(mode==1)bad.operation=static_cast<WriteAheadLog::OperationKind>(17);if(mode==2)bad.operation=static_cast<WriteAheadLog::OperationKind>(19);if(mode==3)bad.inline_payload[0]^=std::byte{1};if(mode==4)bad.inline_payload.push_back(std::byte{});if(mode==5)bad.logical_length=1;hash(bad);check(WriteAheadLog::EncodeForTest(bad).empty());}
        for(unsigned mode=0;mode<5;++mode){auto bad=p;if(mode==0)bad.pins={0};if(mode==1)bad.pins={20,20};if(mode==2)bad.scope.container_uuid_hex=std::string(32,'0');if(mode==3)bad.name=std::string(256,'x');if(mode==4)bad.snapshot_xid=19;NativeSnapshotIntent decoded;check(!DecodeNativeSnapshotIntent(EncodeNativeSnapshotIntent(bad),decoded));}
        const auto original_snp1=EncodeNativeSnapshotIntent(p);NativeSnapshotIntent legacy;
        constexpr std::array<std::uint8_t,32> golden_snp1={
            0x5b,0x2d,0xce,0xce,0xa3,0x27,0x81,0x2e,0xd9,0x4a,0xd7,0x88,0xe6,0x33,0xe5,0xa6,
            0x05,0x23,0xd2,0x21,0x1d,0x51,0xce,0x61,0x69,0x73,0xfe,0xe2,0xa3,0xeb,0x9c,0xb3};
        check(original_snp1.size()==334&&r.payload_sha256==golden_snp1);
        check(DecodeNativeSnapshotIntent(original_snp1,legacy)&&EncodeNativeSnapshotIntent(legacy)==original_snp1);
        check(EncodeNativeSnapshotIntent(p)==original_snp1);
        for(std::size_t n=0;n<original_snp1.size();++n){NativeSnapshotIntent out;
            require(!DecodeNativeSnapshotIntent(std::span(original_snp1).first(n),out)&&IntentIsReset(out),"truncated intent refuses");}
        auto other=original_snp1;other[3]=std::byte{0x32};NativeSnapshotIntent out;
        require(!DecodeNativeSnapshotIntent(other,out)&&IntentIsReset(out),"unknown intent version refuses");
        other=original_snp1;other.push_back(std::byte{0});require(!DecodeNativeSnapshotIntent(other,out)&&IntentIsReset(out),"trailing byte refuses");
        std::cout<<"SnapshotRuntimeWalTests: "<<checks<<" checks, 0 failures\n";return 0;
    }catch(const std::exception&e){std::cerr<<e.what()<<"\n";return 1;}
}
