/*
 * flow-feature-extractor.h - ตัวสกัด Feature ของ Stage B (ครึ่งขาสังเกตการณ์)
 *
 * สกัดสถิติของแต่ละคีย์ (source IP, destination port) ในหน้าต่างเวลา 1 วินาที
 * บนโหนดเราเตอร์ แล้วส่งต่อให้ตัวตรวจจับ (IdsDetector) ให้คะแนน
 *
 * เอกสารออกแบบ: docs/specs/2026-09-05-stage-b-closed-loop-ids-design.md §3
 */

#ifndef LAB_IDS_FLOW_FEATURE_EXTRACTOR_H
#define LAB_IDS_FLOW_FEATURE_EXTRACTOR_H

#include "ids-types.h"

#include "ns3/callback.h"
#include "ns3/ipv4-address.h"
#include "ns3/ipv4.h"
#include "ns3/nstime.h"
#include "ns3/packet.h"
#include "ns3/ptr.h"
#include "ns3/random-variable-stream.h"
#include "ns3/simple-ref-count.h"

#include <cstdint>
#include <map>
#include <set>
#include <vector>

namespace ns3
{
namespace lab
{

/**
 * ตัวสกัด Feature: ฟัง trace ขาเข้าที่เราเตอร์ สะสมสถิติต่อคีย์ในหน้าต่างปัจจุบัน
 * แล้วปิดหน้าต่างเป็นคาบด้วย Simulator::Schedule
 *
 * เก็บเฉพาะผลรวมสะสม (running sums) ต่อคีย์ ไม่เก็บ Timestamp ทีละแพ็กเก็ต
 * เพื่อให้หน่วยความจำต่อคีย์เป็น O(numSubWindows) ไม่ใช่ O(จำนวนแพ็กเก็ต)
 */
class FlowFeatureExtractor : public SimpleRefCount<FlowFeatureExtractor>
{
  public:
    /**
     * \param windowSec ความยาวหน้าต่างเวลา (วินาที)
     * \param numSubWindows จำนวนหน้าต่างย่อยต่อหน้าต่างใหญ่ ใช้คำนวณ burstiness
     */
    FlowFeatureExtractor(double windowSec, uint32_t numSubWindows);

    /**
     * กำหนดชุด Interface ขาเข้า (edge link) ที่จะนับ
     *
     * ต้องเรียกก่อน Start() มิฉะนั้นแพ็กเก็ตทั้งหมดจะถูกกรองทิ้ง
     */
    void SetIngressInterfaces(const std::set<uint32_t>& ifs);

    /** กำหนดซับเน็ตผู้โจมตี ใช้คำนวณ labelAttack (เฉลย ไม่ใช่ Feature) */
    void SetAttackerPrefix(Ipv4Address net, Ipv4Mask mask);

    /**
     * กำหนดช่วงเวลาที่ "การโจมตีกำลังเกิดขึ้นจริง" ใช้ร่วมกับซับเน็ตในการคิด labelAttack
     *
     * ทำไมต้องมี: ถ้าใช้ซับเน็ตต้นทางอย่างเดียว แถวของผู้โจมตีในหน้าต่างหลังจากที่มัน
     * หยุดยิงไปแล้ว (เหลือแค่แพ็กเก็ตหางๆ ระดับ 2 pps) ก็ยังถูกติดป้ายว่าเป็นการโจมตี
     * ตัวตรวจจับที่ตอบว่า "ปกติ" ที่ 2 pps ซึ่งเป็นคำตอบที่ถูกต้อง จะถูกนับเป็น
     * False Negative ส่วนตัวที่ยังตราหน้าผู้โจมตีที่หยุดไปแล้วกลับได้ Recall ฟรี
     * ทั้งที่ในหน้าต่างนั้นไม่มีอะไรให้สกัด นิยามที่ถูกคือ "ต้นทางเป็นผู้โจมตี และ
     * หน้าต่างนี้คาบเกี่ยวช่วงโจมตีจริง" ซึ่งทำให้การตราหน้านอกช่วงกลายเป็น
     * False Positive ตามที่ควรเป็น
     *
     * ถ้าไม่เรียก จะใช้ซับเน็ตอย่างเดียว (พฤติกรรมเดิม) - lab7 เรียกเสมอ
     */
    void SetAttackInterval(double startSec, double stopSec);

    /**
     * เปิด/ปิดโหมดใช้คีย์เป็น source IP อย่างเดียว (dstPort ในคีย์ถูกตั้งเป็น 0)
     *
     * ทำไมต้องมี: คีย์ (src, dstPort) ทำให้ผู้โจมตีที่กระจายไปหลายพอร์ตแบ่งอัตราต่อคีย์
     * ลงได้ ทั้งที่การป้องกันบังคับใช้ต่อ source IP โหมดนี้จึงให้ได้หนึ่ง FlowWindow ต่อ
     * source ต่อหน้าต่าง โดย dst_port_entropy คำนวณจากจำนวนแพ็กเก็ตต่อพอร์ตที่เก็บแยกไว้
     *
     * ค่าเริ่มต้นคือปิด (พฤติกรรมเดิมทุกประการ) ต้องเรียกก่อน Start()
     */
    void SetKeyBySourceOnly(bool enable);

    /**
     * campaign 22: sampled telemetry, 1:N packet sampling (as sFlow). n = 1 (default) = off, no random draw.
     * With n > 1 each packet is seen with probability 1/n (one rv->GetValue(0,1) draw per packet after the
     * ingress filter); a seen packet is accounted with weight n (counts by n, bytes by n*size, sums of squares
     * by n*size^2) so pps/bps are estimates of the true rates. Timing statistics (IAT) use the seen packets only.
     * Must be called before Start().
     */
    void SetSampling(uint32_t n, Ptr<UniformRandomVariable> rv);

    /** ตั้ง Callback ที่จะถูกเรียกทุกครั้งที่ปิดหน้าต่าง (แม้ไม่มีแพ็กเก็ตเลยก็ตาม) */
    void SetWindowCallback(Callback<void, const std::vector<FlowWindow>&> cb);

    /**
     * Callback สำหรับ trace source /NodeList/<id>/$ns3::Ipv4L3Protocol/Rx
     * Signature ต้องตรงกับ trace เป๊ะ: (Ptr<const Packet>, Ptr<Ipv4>, uint32_t iface)
     */
    void OnIpv4Rx(Ptr<const Packet> p, Ptr<Ipv4> ipv4, uint32_t iface);

    /** เริ่มจับเวลา: บันทึกจุดเริ่มหน้าต่าง แล้วตั้งคาบปิดหน้าต่างครั้งแรก */
    void Start();

  private:
    /** สถานะสะสมของหนึ่งคีย์ภายในหน้าต่างปัจจุบัน (ผลรวมล้วนๆ ไม่มี Timestamp รายแพ็กเก็ต) */
    struct FlowAccumulator
    {
        uint32_t n = 0;             //!< จำนวนแพ็กเก็ต (ที่เห็นจริง ใช้กับสถิติเวลา)
        uint32_t nw = 0;            //!< จำนวนแพ็กเก็ตถ่วงน้ำหนัก 1:N (= n เมื่อไม่ sample)
        double sumBytes = 0.0;      //!< ผลรวมขนาดแพ็กเก็ต
        double sumSqBytes = 0.0;    //!< ผลรวมกำลังสองของขนาดแพ็กเก็ต
        double tFirst = 0.0;        //!< เวลาแพ็กเก็ตแรก
        double tLast = 0.0;         //!< เวลาแพ็กเก็ตล่าสุด
        double tPrev = 0.0;         //!< เวลาแพ็กเก็ตก่อนหน้า (ใช้คำนวณ IAT)
        double sumIat = 0.0;        //!< ผลรวมระยะห่างระหว่างแพ็กเก็ต
        double sumSqIat = 0.0;      //!< ผลรวมกำลังสองของระยะห่างระหว่างแพ็กเก็ต
        std::vector<uint32_t> subWindowCounts; //!< จำนวนแพ็กเก็ตต่อหน้าต่างย่อย (ใช้คำนวณ burstiness)
        std::map<uint16_t, uint32_t> portCounts; //!< แพ็กเก็ตต่อ dstPort (เก็บเฉพาะโหมด source-only)
    };

    /**
     * ปิดหน้าต่างปัจจุบัน: คำนวณ Feature ของทุกคีย์ที่มีแพ็กเก็ต เรียก Callback
     * แล้วเริ่มหน้าต่างใหม่และตั้งเวลาปิดครั้งถัดไป
     *
     * ทำสองรอบเพราะ dst_port_entropy และ share_of_total ต้องรู้ยอดรวมข้ามคีย์ก่อน
     * (รอบแรกรวมยอดต่อ source และยอดรวมทั้งหน้าต่าง รอบสองจึงคำนวณ Feature ได้)
     */
    void CloseWindow();

    double m_windowSec;      //!< ความยาวหน้าต่าง W (วินาที)
    uint32_t m_numSubWindows; //!< จำนวนหน้าต่างย่อย S
    std::set<uint32_t> m_ingressIfs; //!< Interface ขาเข้าที่นับ (กันนับทราฟฟิกขากลับซ้ำ)
    Ipv4Address m_attackerNet;
    Ipv4Mask m_attackerMask;
    /**
     * ผู้เรียกได้กำหนดซับเน็ตผู้โจมตีแล้วหรือยัง
     *
     * ต้องมีตัวนี้เพราะค่าเริ่มต้น (0.0.0.0/0) ทำให้ CombineMask คืน 0.0.0.0 เสมอ
     * ซึ่งเท่ากับ m_attackerNet พอดี ผลคือ "ทุกต้นทางถูกติดป้ายว่าโจมตี" อย่างเงียบๆ
     * แล้ว tp/fp/tn/fn เพี้ยนทั้งหมดโดยไม่มีอาการใดๆ ให้จับได้
     * จึงเลือกให้ล้มดังๆ ตอนปิดหน้าต่างแรกแทนที่จะปล่อยผลผิดออกไป
     */
    bool m_attackerPrefixSet;
    //!< ช่วงเวลาที่การโจมตีเกิดขึ้นจริง ค่าเริ่มต้นครอบทั้งการจำลอง = ใช้ซับเน็ตอย่างเดียว
    double m_attackStart;
    double m_attackStop;
    bool m_keyBySourceOnly; //!< true = คีย์เป็น source IP อย่างเดียว (ค่าเริ่มต้น false)
    uint32_t m_sampleN;     //!< campaign 22: 1:N sampling (1 = off)
    Ptr<UniformRandomVariable> m_sampleRv; //!< draw for sampling (only used when m_sampleN > 1)
    Callback<void, const std::vector<FlowWindow>&> m_windowCb;

    double m_windowStart;    //!< เวลาเริ่มหน้าต่างปัจจุบัน
    std::map<FlowKey, FlowAccumulator> m_acc; //!< สถานะสะสมต่อคีย์ในหน้าต่างปัจจุบัน
};

} // namespace lab
} // namespace ns3

#endif /* LAB_IDS_FLOW_FEATURE_EXTRACTOR_H */
