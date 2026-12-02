/*
 * ids-types.cc - นิยามชื่อ Feature
 *
 * ลำดับในอาร์เรย์นี้คือลำดับของ FlowWindow::f[] และของคอลัมน์ใน featureCsv
 * การสลับลำดับที่นี่โดยไม่แก้ที่อื่นจะทำให้โมเดลอ่านค่าผิดช่องโดยไม่มีอาการใดๆ
 */

#include "ids-types.h"

namespace ns3
{
namespace lab
{

const char* const kFeatureNames[kNumFeatures] = {
    "pkt_rate",          // 0: แพ็กเก็ต/วินาที
    "byte_rate",         // 1: ไบต์/วินาที
    "mean_pkt_size",     // 2: ขนาดแพ็กเก็ตเฉลี่ย (ไบต์)
    "std_pkt_size",      // 3: ส่วนเบี่ยงเบนมาตรฐานของขนาดแพ็กเก็ต
    "iat_mean",          // 4: ระยะห่างระหว่างแพ็กเก็ตเฉลี่ย (วินาที)
    "iat_cv",            // 5: สัมประสิทธิ์การแปรผันของ IAT <- Feature ชี้ขาด
    "burstiness",        // 6: ความกระจุกตัวในหน้าต่างย่อย
    "dst_port_entropy",  // 7: เอนโทรปีของพอร์ตปลายทางของต้นทางนี้
    "share_of_total",    // 8: สัดส่วนของทราฟฟิกขาเข้าทั้งหมดในหน้าต่าง
};

} // namespace lab
} // namespace ns3
