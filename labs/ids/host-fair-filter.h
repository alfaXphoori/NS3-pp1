/*
 * host-fair-filter.h - ตัวจัดกลุ่มแพ็กเก็ตตาม IP ต้นทาง สำหรับ FqCoDel แบบ host-fair (round 7)
 *
 * FqCoDel ของ ns-3 แบ่งคิวตาม 5-tuple (flow-fair) ผู้โจมตีที่กระจายพอร์ตจึงได้หลายคิว
 * ตัวกรองนี้คืน hash ของ IP ต้นทางแทน ทุก flow ของ host เดียวกันจึงตกคิวเดียวกัน
 * (ใกล้เคียง CAKE dual-srchost แต่ไม่มี dual isolation) ใช้กับ --defense=fq_host ใน lab7
 *
 * เอกสาร: docs/plans/2026-10-22-p1-round7.md §1
 */

#ifndef LAB_IDS_HOST_FAIR_FILTER_H
#define LAB_IDS_HOST_FAIR_FILTER_H

#include "ns3/ipv4-packet-filter.h"

namespace ns3
{
namespace lab
{

/**
 * คืน hash ของ IP ต้นทาง (ไม่ติดลบ) ให้ FqCoDelQueueDisc ใช้เป็น flow hash
 *
 * ห้ามคืน IP ดิบ: FqCoDel เอาค่าที่คืนไป mod จำนวนคิว (1024) ซึ่งเหลือแค่ 10 บิตล่างของ
 * address ทุก host ใน 10.x.c.1 จะกองอยู่แค่ 4 คิว จึงต้องผ่าน Hash32 ก่อน
 */
class SrcHostPacketFilter : public Ipv4PacketFilter
{
  public:
    /**
     * \brief Get the type ID.
     * \return the object TypeId
     */
    static TypeId GetTypeId();

    SrcHostPacketFilter();
    ~SrcHostPacketFilter() override;

  private:
    int32_t DoClassify(Ptr<QueueDiscItem> item) const override;
};

} // namespace lab
} // namespace ns3

#endif /* LAB_IDS_HOST_FAIR_FILTER_H */
