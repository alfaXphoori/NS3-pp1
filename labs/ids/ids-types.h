/*
 * ids-types.h - ชนิดข้อมูลร่วมของระบบ IDS ใน Stage B
 *
 * ไฟล์นี้คือ "สัญญา" ระหว่างตัวสกัด Feature, ตัวตรวจจับ และตัวควบคุม
 * ทั้งสามส่วนพึ่งไฟล์นี้ไฟล์เดียว จึงพัฒนาแยกกันได้โดยไม่ต้องรอกัน
 *
 * เอกสารออกแบบ: docs/specs/2026-09-05-stage-b-closed-loop-ids-design.md §3
 */

#ifndef LAB_IDS_TYPES_H
#define LAB_IDS_TYPES_H

#include "ns3/ipv4-address.h"

#include <cstdint>

namespace ns3
{
namespace lab
{

/**
 * จำนวน Feature ที่โมเดลมองเห็น
 *
 * ค่านี้ผูกกับสามที่: kFeatureNames, บรรทัด features: ในไฟล์สเปกโมเดล
 * และหัวคอลัมน์ของ featureCsv ถ้าแก้ค่านี้ต้องแก้ให้ครบทั้งสามที่
 */
static constexpr uint32_t kNumFeatures = 9;

/**
 * ชื่อ Feature เรียงตามดัชนีในเวกเตอร์ - ห้ามสลับลำดับ
 *
 * ตัวโหลดโมเดลใช้รายการนี้ตรวจบรรทัด features: ในไฟล์สเปก ซึ่งทำหน้าที่สองอย่าง:
 * กันบั๊กลำดับ Feature สลับ (ซึ่งไม่มีอาการ ผลแค่ผิดเงียบๆ) และกัน Label Leakage
 * เพราะชื่อที่ไม่อยู่ในรายการนี้จะถูกปฏิเสธ
 */
extern const char* const kFeatureNames[kNumFeatures];

/**
 * หน่วยตัดสินของ IDS: (ต้นทาง, พอร์ตปลายทาง) ต่อหนึ่งหน้าต่างเวลา
 *
 * ไม่ใช้ 5-tuple เพราะผู้โจมตีสุ่มพอร์ตต้นทางแล้วทำให้ State ระเบิดได้
 * และเราเตอร์จริงก็บังคับใช้นโยบายที่ระดับ Source IP
 */
struct FlowKey
{
    Ipv4Address src;
    uint16_t dstPort;

    bool operator<(const FlowKey& o) const
    {
        if (src.Get() != o.src.Get())
        {
            return src.Get() < o.src.Get();
        }
        return dstPort < o.dstPort;
    }

    bool operator==(const FlowKey& o) const
    {
        return src.Get() == o.src.Get() && dstPort == o.dstPort;
    }
};

/**
 * ผลการสกัด Feature ของหนึ่งคีย์ในหนึ่งหน้าต่างเวลา
 *
 * f[] คือทุกอย่างที่โมเดลมองเห็น ส่วน labelAttack เป็นเฉลยที่อยู่ "นอกเวกเตอร์"
 * โดยตั้งใจ ใช้คำนวณตัวชี้วัดเท่านั้น ห้ามส่งเข้าโมเดลไม่ว่ากรณีใด (§3.2)
 */
struct FlowWindow
{
    FlowKey key;
    double tEnd;              //!< เวลาที่ปิดหน้าต่างนี้ (วินาที)
    double f[kNumFeatures];   //!< เวกเตอร์ Feature ตามลำดับใน kFeatureNames
    bool labelAttack;         //!< เฉลย: ต้นทางอยู่ในซับเน็ตผู้โจมตีหรือไม่
};

} // namespace lab
} // namespace ns3

#endif /* LAB_IDS_TYPES_H */
