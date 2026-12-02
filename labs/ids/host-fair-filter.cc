/*
 * host-fair-filter.cc - อิมพลีเมนต์ SrcHostPacketFilter
 *
 * เอกสาร: docs/plans/2026-10-22-p1-round7.md §1
 */

#include "host-fair-filter.h"

#include "ns3/hash.h"
#include "ns3/ipv4-queue-disc-item.h"
#include "ns3/log.h"

namespace ns3
{
namespace lab
{

NS_LOG_COMPONENT_DEFINE("LabHostFairFilter");

NS_OBJECT_ENSURE_REGISTERED(SrcHostPacketFilter);

TypeId
SrcHostPacketFilter::GetTypeId()
{
    static TypeId tid = TypeId("ns3::lab::SrcHostPacketFilter")
                            .SetParent<Ipv4PacketFilter>()
                            .SetGroupName("Lab")
                            .AddConstructor<SrcHostPacketFilter>();
    return tid;
}

SrcHostPacketFilter::SrcHostPacketFilter()
{
    NS_LOG_FUNCTION(this);
}

SrcHostPacketFilter::~SrcHostPacketFilter()
{
    NS_LOG_FUNCTION(this);
}

int32_t
SrcHostPacketFilter::DoClassify(Ptr<QueueDiscItem> item) const
{
    // CheckProtocol ของ Ipv4PacketFilter รับประกันแล้วว่าเป็น Ipv4QueueDiscItem
    Ptr<Ipv4QueueDiscItem> ipItem = StaticCast<Ipv4QueueDiscItem>(item);
    uint8_t buf[4];
    ipItem->GetHeader().GetSource().Serialize(buf);
    // ตัดบิตเครื่องหมายทิ้ง: ค่าติดลบชนกับ PacketFilter::PF_NO_MATCH (-1) ซึ่ง FqCoDel จะทิ้งแพ็กเก็ต
    return static_cast<int32_t>(Hash32(reinterpret_cast<const char*>(buf), 4) & 0x7fffffffU);
}

} // namespace lab
} // namespace ns3
