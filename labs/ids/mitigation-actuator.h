/*
 * mitigation-actuator.h - ตัวบังคับใช้มาตรการตอบโต้ของ Stage B (ครึ่งขา actuation)
 *
 * MitigationPolicy เก็บสถานะที่ใช้ร่วมกันระหว่างตัวควบคุมต่อหน้าต่าง (ตัดสินว่าใครถูก
 * ตราหน้า) กับคิวแพ็กเก็ต (บังคับใช้จริงทีละแพ็กเก็ต) ส่วน MitigationQueueDisc คือ
 * FIFO ชั้นเดียวที่ปรึกษา MitigationPolicy ตอน Enqueue ทุกครั้ง
 *
 * ติดตั้งที่ขาออกของเราเตอร์ฝั่งคอขวด Router->Server ซึ่งเป็นที่คิวสะสมจริง
 *
 * เอกสารออกแบบ: docs/specs/2026-09-05-stage-b-closed-loop-ids-design.md §5
 */

#ifndef LAB_IDS_MITIGATION_ACTUATOR_H
#define LAB_IDS_MITIGATION_ACTUATOR_H

#include "ns3/ipv4-address.h"
#include "ns3/object.h"
#include "ns3/ptr.h"
#include "ns3/queue-disc.h"
#include "ns3/random-variable-stream.h"

#include <cstdint>
#include <map>
#include <set>
#include <vector>

namespace ns3
{
namespace lab
{

/**
 * สถานะร่วมของมาตรการตอบโต้: ใครถูกตราหน้า (flagged) และก้าวร้าวแค่ไหน (lambda)
 *
 * ตัวควบคุมต่อหน้าต่าง (OnWindow ใน lab7) เป็นผู้เขียนสถานะนี้ทุกวินาที ส่วน
 * MitigationQueueDisc เป็นผู้อ่านและทิ้งแพ็กเก็ตทีละใบผ่าน ShouldDrop() แยกกันเป็น
 * สองคลาสเพราะจังหวะเวลาต่างกันคนละสเกล (ต่อหน้าต่าง vs. ต่อแพ็กเก็ต)
 */
class MitigationPolicy : public Object
{
  public:
    /**
     * \brief Get the type ID.
     * \return the object TypeId
     */
    static TypeId GetTypeId();

    MitigationPolicy();

    /** ตั้งค่าความก้าวร้าว (aggressiveness) ของมาตรการตอบโต้ ค่าที่รับถูก clamp ให้อยู่ใน [0,1] เสมอ */
    void SetLambda(double l);

    /** อ่านค่า lambda ปัจจุบัน */
    double GetLambda() const;

    /** ตราหน้าต้นทางนี้ว่าเป็นผู้โจมตี (ตัวควบคุมเรียกทุกหน้าต่างสำหรับแถวที่ตัดสินว่าโจมตี) */
    void Flag(Ipv4Address src);

    /** ล้างรายการต้นทางที่ถูกตราหน้าทั้งหมด (ตัวควบคุมเรียกก่อนเริ่มตราหน้าใหม่ทุกหน้าต่าง) */
    void ClearFlags();

    /** ต้นทางนี้ถูกตราหน้าอยู่หรือไม่ */
    bool IsFlagged(Ipv4Address src) const;

    /** จำนวนต้นทางที่ถูกตราหน้าอยู่ในปัจจุบัน (ใช้บันทึกลง timeseries CSV) */
    uint32_t GetFlaggedCount() const;

    /**
     * ตัดสินว่าแพ็กเก็ตจากต้นทางนี้ควรถูกทิ้งหรือไม่ เรียกโดย MitigationQueueDisc::DoEnqueue
     * ทุกแพ็กเก็ต
     *
     * คืนค่า true เมื่อต้นทางถูกตราหน้าไว้ **และ** ค่าที่สุ่มได้จาก Uniform[0,1) น้อยกว่า
     * lambda ทิ้งแบบความน่าจะเป็นแทนการบล็อกทั้งหมด เพื่อให้ lambda กวาดเป็นค่าต่อเนื่องได้
     * (0..1) และเพื่อให้ Collateral Damage Ratio มีความหมายเมื่อโมเดลตราหน้าผู้ใช้สุจริตผิด
     * ที่ lambda=0 ฟังก์ชันนี้ต้องคืน false เสมอไม่ว่าต้นทางจะถูกตราหน้าหรือไม่ ดังนั้นการ
     * เทียบต้องเป็น "draw < lambda" ห้ามเป็น "draw <= lambda" มิฉะนั้น draw==0 พอดี (ซึ่งมี
     * โอกาสเกิดขึ้นได้จริงจาก Uniform[0,1)) จะทำให้เกิดการทิ้งทั้งที่ lambda เป็นศูนย์
     */
    bool ShouldDrop(Ipv4Address src);

    /** จำนวนแพ็กเก็ตทั้งหมดที่ถูกทิ้งโดยมาตรการตอบโต้ (ไม่รวมแพ็กเก็ตที่คิวเต็มแล้วทิ้งเอง) */
    uint64_t GetDropCount() const;

    /**
     * จำนวนแพ็กเก็ตที่ถูกทิ้งโดยมาตรการตอบโต้ ซึ่งต้นทางอยู่ในซับเน็ตผู้ใช้สุจริต (False Positive)
     *
     * ตัวเลขนี้คือกลไกสำคัญที่สุดของคลาสนี้: มันทำให้ Collateral Damage Ratio (CDR) ของ
     * เปเปอร์วัด "ความเสียหายที่เกิดจากมาตรการตอบโต้จริง" แยกออกจาก "ความเสียหายที่เกิดจาก
     * ความคับคั่งของการโจมตี" (Stage A ไม่มีตัวนับนี้จึงแยกสองสาเหตุไม่ได้) ถ้าไม่มีตัวเลขนี้
     * CDR จะตีความไม่ได้ว่าความเสียหายที่วัดได้มาจากไหน
     */
    uint64_t GetLegitDropCount() const;

    /** กำหนดซับเน็ตผู้ใช้สุจริต ใช้เทียบตอนนับ GetLegitDropCount() (เทียบแบบเดียวกับ FlowClass ใน lab6) */
    void SetLegitPrefix(Ipv4Address net, Ipv4Mask mask);

    /**
     * ผูกสตรีมสุ่มของ RV ภายในเข้ากับหมายเลขสตรีมที่กำหนด (ตามข้อบังคับสตรีมของเอกสารออกแบบ
     * §2: มาตรการตอบโต้ใช้บล็อก 4000+) ต้องเรียกก่อนเริ่มจำลองเสมอ ห้ามใช้ rand()/std::random
     * มิฉะนั้นผลจะไม่ทำซ้ำตาม RngSeed/RngRun ได้ และการเทียบข้าม seed จะไม่มีความหมาย
     * \param stream หมายเลขสตรีมเริ่มต้น
     * \return จำนวนสตรีมที่ถูกใช้ไป
     */
    int64_t AssignStreams(int64_t stream);

    // ---- paper 2: exploration holdout (spec §4.1) ค่าเริ่มต้นปิด = พฤติกรรม paper 1 ----

    /**
     * เปิด holdout: ที่ต้นของแต่ละ "spell" (ช่วงที่ source โดน flag ต่อเนื่อง) สุ่มยกเว้น
     * source นั้นด้วยความน่าจะเป็น eps เป็นเวลา spellWindows window
     * สุ่มต่อ spell ไม่ใช่ต่อ window เพราะ TCP มี state ค้าง: source ที่โดนทิ้งใน window t
     * จะยังอยู่ใน RTO backoff ใน window t+1 แม้ได้ยกเว้น
     * eps = 0 ไม่สร้าง RV ตัวที่สองเลย มิฉะนั้นเลข stream อัตโนมัติของ RV อื่นจะเลื่อน
     */
    void SetHoldout(double eps, uint32_t spellWindows, uint32_t maxConcurrent);

    /** holdout เปิดอยู่หรือไม่ (eps > 0) */
    bool HoldoutEnabled() const;

    /**
     * เรียกหลังตราหน้าครบทุกแถวของ window windowIdx: ลบ exemption ที่หมดอายุ แล้วสุ่ม
     * exemption ให้ spell ใหม่ flag ที่ตัดสินตอนนี้มีผลระหว่าง window windowIdx+1
     * จากนั้น source ที่ถูก flag และไม่ได้ยกเว้น (ถูกทิ้งจริง) ได้ propensity = 0 ทุกกรณี
     * รวมถึงยกเว้นหมดอายุขณะ spell ยังต่อเนื่อง ส่วนนี้ไม่ใช้ RNG จึงทำงานแม้ holdout ปิด (eps = 0)
     */
    void CommitWindow(uint64_t windowIdx);

    /** source นี้ได้ยกเว้นอยู่หรือไม่ */
    bool IsExempt(Ipv4Address src) const;

    /** จำนวน source ที่ได้ยกเว้นอยู่ */
    uint32_t GetExemptCount() const;

    /**
     * ความน่าจะเป็นที่ source นี้ไม่เคยโดน mitigation เลยจนถึงตอนนี้ = ผลคูณของ
     * (eps ถ้าได้ยกเว้น, 0 ถ้าไม่ได้) ของทุก spell ที่ผ่านมา และเป็น 0 ทันทีที่ source ถูก flag
     * โดยไม่ได้ยกเว้น (รวมตอนยกเว้นหมดอายุ) source ที่ไม่เคยโดน flag = 1
     * ใช้เป็น propensity ของ IPW (spec §4.3)
     */
    double Propensity(Ipv4Address src) const;

    /** ซับเน็ตผู้โจมตี ใช้แยกตัวนับ exempt_attack_pkts ออกจาก exempt_legit_pkts */
    void SetAttackerPrefix(Ipv4Address net, Ipv4Mask mask);

    /** จำนวนแพ็กเก็ตโจมตีที่รอดเพราะได้ยกเว้น (leakage ของ holdout) */
    uint64_t GetExemptAttackPkts() const;

    /** จำนวนแพ็กเก็ตผู้ใช้จริงที่ถูก flag แต่รอดเพราะได้ยกเว้น */
    uint64_t GetExemptLegitPkts() const;

    // ---- aggregate token-bucket limiter (B1-agg-RL) ค่าเริ่มต้นปิด = พฤติกรรมเดิม ----

    /**
     * ตั้ง token bucket รวมของทุกทราฟฟิกที่ผ่านคิวคอขวด rateBps <= 0 = ปิด (ค่าเริ่มต้น)
     * \param rateBps อัตราเติม token (bit/s)
     * \param burstBytes ขนาด bucket (byte) ต้อง > 0 เมื่อ rateBps > 0
     */
    void SetAggregateLimiter(double rateBps, uint32_t burstBytes);

    /**
     * controller เรียกทุก window เพื่อเปิด/ปิด limiter เมื่อเปลี่ยน false->true จะเติม
     * bucket เต็มและตั้งเวลาอัปเดตล่าสุดเป็น Simulator::Now()
     */
    void SetAggregateLimitActive(bool active);

    /** limiter ทำงานอยู่ใน window ปัจจุบันหรือไม่ */
    bool AggregateLimitActive() const;

    /**
     * เรียกโดย MitigationQueueDisc กับทุกแพ็กเก็ตที่ ShouldDrop() ไม่ได้ทิ้ง
     * ถ้า limiter ปิดหรือไม่ active คืน true ทันทีโดยไม่เปลี่ยน state ใด ๆ
     * มิฉะนั้นเติม token แบบ deterministic (ไม่ใช้ RNG) แล้วหัก bytes ถ้าพอ ไม่พอ = ทิ้งและนับ
     */
    bool AdmitAggregate(Ipv4Address src, uint32_t bytes);

    /** กำหนดซับเน็ต background (10.4.0.0/16) ใช้นับ GetBackgroundDropCount() */
    void SetBackgroundPrefix(Ipv4Address net, Ipv4Mask mask);

    /** จำนวนแพ็กเก็ต background ที่ถูกทิ้งโดยมาตรการตอบโต้ (ทั้งเส้นทาง lambda และ limiter) */
    uint64_t GetBackgroundDropCount() const;

    // ---- per-source token-bucket limiter (เทียบ iptables hashlimit) ค่าเริ่มต้นปิด ----

    /**
     * ตั้ง token bucket ต่อ source IP (หนึ่ง bucket ต่อหนึ่งต้นทาง) rateBps <= 0 = ปิด (ค่าเริ่มต้น)
     * \param rateBps อัตราเติม token ต่อต้นทาง (bit/s)
     * \param burstBytes ขนาด bucket ต่อต้นทาง (byte) ต้อง > 0 เมื่อ rateBps > 0
     */
    void SetPerSourceLimiter(double rateBps, uint32_t burstBytes);

    /**
     * controller เรียกทุก window เพื่อเปิด/ปิด limiter ต่อต้นทาง เมื่อเปลี่ยน false->true จะล้าง
     * bucket ของทุกต้นทาง (ต้นทางที่เจอใหม่เริ่มจาก bucket เต็ม)
     */
    void SetPerSourceLimitActive(bool active);

    /** limiter ต่อต้นทางทำงานอยู่ใน window ปัจจุบันหรือไม่ */
    bool PerSourceLimitActive() const;

    /**
     * เรียกโดยคิวกับทุกแพ็กเก็ตที่ผ่าน ShouldDrop() และ AdmitAggregate() ถ้า limiter ปิดหรือไม่
     * active คืน true ทันทีโดยไม่เปลี่ยน state ใด ๆ มิฉะนั้นเติม token ของ bucket ต้นทางนั้น
     * แบบ deterministic (ไม่ใช้ RNG) แล้วหัก bytes ถ้าพอ ไม่พอ = ทิ้งและนับแบบเดียวกับ AdmitAggregate
     */
    bool AdmitPerSource(Ipv4Address src, uint32_t bytes);

    // ---- signature-scoped aggregate limiter (ACC-style) ค่าเริ่มต้นปิด ----

    /**
     * controller เรียกทุก window ขณะ trigger ยังยิงอยู่ เพื่อกำหนด signature (ปลายทาง + พอร์ต
     * ปลายทาง) และอัตรา/ขนาด bucket ของ aggregate policer ที่ใช้กับ signature นั้น
     * ถ้า signature (dst หรือ port) เปลี่ยนจากค่าที่เก็บไว้ จะเติม bucket เต็มและตั้งเวลาอัปเดต
     * เป็น Simulator::Now() ถ้าเปลี่ยนแค่อัตรา token ที่เหลือคงไว้
     * rateBps <= 0 = ปิด
     */
    void SetSignatureLimiter(Ipv4Address dst, uint16_t dstPort, double rateBps, uint32_t burstBytes);

    /**
     * controller เรียกทุก window เพื่อเปิด/ปิด signature limiter เมื่อเปลี่ยน false->true จะ
     * เติม bucket เต็มและตั้งเวลาอัปเดตล่าสุดเป็น Simulator::Now()
     */
    void SetSignatureLimitActive(bool active);

    /** signature limiter ทำงานอยู่ใน window ปัจจุบันหรือไม่ */
    bool SignatureLimitActive() const;

    /**
     * เรียกโดยคิวกับทุกแพ็กเก็ตที่ผ่านด่านก่อนหน้า คืน true ทันทีโดยไม่เปลี่ยน state ถ้า limiter
     * ไม่ active หรืออัตรา <= 0 หรือ (dst, dstPort) ไม่ตรงกับ signature มิฉะนั้นเป็น token bucket
     * แบบเดียวกับ AdmitAggregate (deterministic ไม่ใช้ RNG) พร้อมการนับการทิ้งแบบเดียวกัน
     */
    bool AdmitSignature(Ipv4Address src, Ipv4Address dst, uint16_t dstPort, uint32_t bytes);

    /** พอร์ตปลายทางของ signature ปัจจุบัน (ใช้บันทึก CSV) */
    uint16_t GetSignaturePort() const;

    /** อัตราเติม token (bit/s) ของ signature limiter ปัจจุบัน (ใช้บันทึก CSV) */
    double GetSignatureRateBps() const;

    // ---- FlowSpec-style discard rule (round 8) ค่าเริ่มต้นปิด ----

    /**
     * controller เรียกทุก window ที่ trigger ยิง เพื่อกำหนดกฎทิ้งแบบ FlowSpec:
     * dst + UDP (โปรโตคอล 17) + พอร์ตปลายทาง + ความยาว IP ในช่วง [lenLo, lenHi] (รวมปลายทั้งสอง)
     */
    void SetFlowspecRule(Ipv4Address dst, uint16_t dstPort, uint32_t lenLo, uint32_t lenHi);

    /**
     * campaign 22: FlowSpec traffic-rate action. bps > 0: a packet that matches the active rule is admitted while
     * a token bucket (rate bps, depth max(bps * 0.1 s / 8, 1500) bytes, one bucket for the global rule and one per
     * view in per-view mode, full when the rule becomes active) has tokens for it, and dropped otherwise (drop
     * counters as for discard). 0 (default) = discard action, behaviour unchanged. Call before the run starts.
     */
    void SetFlowspecRateLimit(uint64_t bps);

    /** controller เรียกทุก window เพื่อเปิด/ปิดกฎ FlowSpec */
    void SetFlowspecActive(bool active);

    /** กฎ FlowSpec ทำงานอยู่ใน window ปัจจุบันหรือไม่ */
    bool FlowspecActive() const;

    /**
     * เรียกโดยคิวกับทุกแพ็กเก็ตที่ผ่านด่านก่อนหน้า คืน false (= ทิ้ง) เมื่อแพ็กเก็ตตรงกฎทุกเงื่อนไข
     * การทิ้งนับแบบเดียวกับ AdmitSignature (deterministic ไม่ใช้ RNG)
     * \param ipLen ความยาวแพ็กเก็ตระดับ IP (รวม IP header)
     */
    bool AdmitFlowspec(Ipv4Address src,
                       Ipv4Address dst,
                       uint8_t proto,
                       uint16_t dstPort,
                       uint32_t ipLen);

    // ---- Per-view FlowSpec rules (campaign 21) default off (view count 0 = single rule above) ----

    /** Number of ingress views; 0 (default) = use the single FlowSpec rule. Resets all per-view rules. */
    void SetFlowspecViewCount(uint32_t k);

    /** Map a source address to its view index (sources not in the map belong to view 0). */
    void SetSourceView(Ipv4Address src, uint32_t view);

    /** Install the rule of view k (same fields as SetFlowspecRule). */
    void SetFlowspecRuleView(uint32_t k, Ipv4Address dst, uint16_t dstPort, uint32_t lenLo, uint32_t lenHi);

    /** Switch the rule of view k on or off. */
    void SetFlowspecActiveView(uint32_t k, bool active);

    /** campaign 23: true = each active view rule is installed at every ingress (network-wide FlowSpec);
     *  a packet is checked against every active rule, the lowest-index match applies, and the rate action
     *  uses one bucket per (rule, ingress of the source). false (default) = only the source view's rule. */
    void SetFlowspecGlobalScope(bool global);

    /** campaign 27: the copy of view k's rule seen at the OTHER ingresses (network-wide scope only). Once called,
     *  remote mode is on: a packet from view v is checked against view v's own current rule and against the remote
     *  copies of every other view's rule. Never called (default) = every ingress sees the current rules (unchanged). */
    void SetFlowspecRemoteView(uint32_t k, Ipv4Address dst, uint16_t dstPort, uint32_t lenLo, uint32_t lenHi,
                               bool active);

    // ---- Port allow-list (round 15) always-on, detector-free; default off ----

    /**
     * Activate the port ACL: drop every UDP packet to dst whose destination port is in ports.
     * Always on once set (no detector involved).
     */
    void SetPortAcl(Ipv4Address dst, std::vector<uint16_t> ports);

    /** Whether the port ACL has been set */
    bool PortAclActive() const;

    /**
     * Called by the queue for each packet that passed the earlier stages; returns false (= drop) when
     * the packet is UDP to the ACL destination on a listed port. Drops are counted like AdmitFlowspec.
     */
    bool AdmitPortAcl(Ipv4Address src, Ipv4Address dst, uint8_t proto, uint16_t dstPort);

  private:
    double m_lambda;                     //!< ความก้าวร้าวของมาตรการตอบโต้ [0,1]
    std::set<Ipv4Address> m_flagged;     //!< ต้นทางที่ถูกตราหน้าอยู่ในหน้าต่างปัจจุบัน
    uint64_t m_dropCount;                //!< จำนวนแพ็กเก็ตที่ถูกทิ้งสะสมทั้งหมด
    uint64_t m_legitDropCount;           //!< จำนวนแพ็กเก็ตผู้ใช้สุจริตที่ถูกทิ้งสะสม (สำหรับ CDR)
    Ipv4Address m_legitNet;              //!< ซับเน็ตผู้ใช้สุจริต (network address หลัง mask)
    Ipv4Mask m_legitMask;                //!< mask ของซับเน็ตผู้ใช้สุจริต
    Ptr<UniformRandomVariable> m_uv;     //!< แหล่งสุ่มของการทิ้งความน่าจะเป็น (ns-3 RNG เท่านั้น)

    // ---- paper 2: holdout ----
    std::set<Ipv4Address> m_prevFlagged;           //!< flagged set ของ window ก่อน (ใช้หา spell ใหม่)
    double m_eps;                                  //!< ความน่าจะเป็นที่จะยกเว้นต่อ spell (0 = ปิด)
    uint32_t m_spellWindows;                       //!< H: จำนวน window ที่ยกเว้นต่อหนึ่งครั้ง
    uint32_t m_maxConcurrent;                      //!< ยกเว้นพร้อมกันได้สูงสุดกี่ source
    std::map<Ipv4Address, uint64_t> m_exempt;      //!< source -> windowIdx ที่หมดอายุ
    std::map<Ipv4Address, double> m_propensity;    //!< source -> ผลคูณ propensity ของทุก spell
    uint64_t m_exemptAttackPkts;                   //!< แพ็กเก็ตโจมตีที่รอดเพราะได้ยกเว้น
    uint64_t m_exemptLegitPkts;                    //!< แพ็กเก็ตผู้ใช้ที่รอดเพราะได้ยกเว้น
    Ipv4Address m_attackerNet;                     //!< ซับเน็ตผู้โจมตี
    Ipv4Mask m_attackerMask;                       //!< mask ของซับเน็ตผู้โจมตี
    bool m_attackerPrefixSet;                      //!< ตั้งซับเน็ตผู้โจมตีแล้วหรือยัง
    int64_t m_streamBase;                          //!< stream ที่ AssignStreams ได้รับ (-1 = ยังไม่ได้)
    Ptr<UniformRandomVariable> m_holdoutUv;        //!< RV ของ holdout (stream ฐาน+1) สร้างเมื่อ eps > 0 เท่านั้น

    // ---- aggregate token-bucket limiter (B1-agg-RL) และตัวนับ background ----
    double m_rlRateBps;       //!< อัตราเติม token (bit/s) 0 = ปิด
    uint32_t m_rlBurst;       //!< ขนาด bucket (byte)
    bool m_rlActive;          //!< limiter ทำงานใน window ปัจจุบันหรือไม่
    double m_rlTokens;        //!< token คงเหลือ (byte)
    double m_rlLastSec;       //!< เวลา (วินาที) ที่อัปเดต token ล่าสุด
    uint64_t m_bgDropCount;   //!< แพ็กเก็ต background ที่ถูกทิ้งโดยมาตรการตอบโต้สะสม
    Ipv4Address m_bgNet;      //!< ซับเน็ต background (network address หลัง mask)
    Ipv4Mask m_bgMask;        //!< mask ของซับเน็ต background
    bool m_bgPrefixSet;       //!< ตั้งซับเน็ต background แล้วหรือยัง

    // ---- per-source limiter ----
    /** bucket ของหนึ่งต้นทาง */
    struct SourceBucket
    {
        double tokens;  //!< token คงเหลือ (byte)
        double lastSec; //!< เวลา (วินาที) ที่อัปเดต token ล่าสุด
    };

    double m_psRateBps;                           //!< อัตราเติม token ต่อต้นทาง (bit/s) 0 = ปิด
    uint32_t m_psBurst;                           //!< ขนาด bucket ต่อต้นทาง (byte)
    bool m_psActive;                              //!< limiter ต่อต้นทางทำงานใน window ปัจจุบันหรือไม่
    std::map<Ipv4Address, SourceBucket> m_psBuckets; //!< ต้นทาง -> bucket

    // ---- signature limiter ----
    Ipv4Address m_sigDst;     //!< ปลายทางของ signature
    uint16_t m_sigPort;       //!< พอร์ตปลายทางของ signature
    double m_sigRateBps;      //!< อัตราเติม token (bit/s) 0 = ปิด
    uint32_t m_sigBurst;      //!< ขนาด bucket (byte)
    bool m_sigActive;         //!< limiter ทำงานใน window ปัจจุบันหรือไม่
    double m_sigTokens;       //!< token คงเหลือ (byte)
    double m_sigLastSec;      //!< เวลา (วินาที) ที่อัปเดต token ล่าสุด

    // ---- FlowSpec rule ----
    Ipv4Address m_fsDst;      //!< ปลายทางของกฎ
    uint16_t m_fsPort;        //!< พอร์ตปลายทางของกฎ (UDP)
    uint32_t m_fsLenLo;       //!< ความยาว IP ต่ำสุด (byte) รวมค่านี้
    uint32_t m_fsLenHi;       //!< ความยาว IP สูงสุด (byte) รวมค่านี้
    bool m_fsActive;          //!< กฎทำงานใน window ปัจจุบันหรือไม่
    double m_fsRateBps;       //!< campaign 22: rate action (bit/s), 0 = discard
    double m_fsDepth;         //!< campaign 22: bucket depth (byte)
    double m_fsTokens;        //!< campaign 22: bucket of the global rule (byte)
    double m_fsLastSec;       //!< campaign 22: time of the last update of the global bucket (s)

    // ---- Per-view FlowSpec rules ----
    /** one FlowSpec rule per ingress view */
    struct ViewRule
    {
        Ipv4Address dst;  //!< rule destination
        uint16_t port;    //!< rule destination port (0 = any)
        uint32_t lenLo;   //!< minimum IP length (inclusive)
        uint32_t lenHi;   //!< maximum IP length (inclusive)
        bool active;      //!< rule on in the current window
        double tokens = 0.0;  //!< campaign 22: rate-action bucket (byte)
        double lastSec = 0.0; //!< campaign 22: time of the last bucket update (s)
    };

    std::vector<ViewRule> m_fsViews;                //!< empty = per-view mode off
    bool m_fsGlobal = false;                        //!< campaign 23: per-view rules installed network-wide
    bool m_fsRemoteOn = false;                      //!< campaign 27: other ingresses use m_fsRemote
    std::vector<ViewRule> m_fsRemote;               //!< campaign 27: delayed copy of each view rule
    std::vector<double> m_fsgTokens;                //!< campaign 23: bucket per (rule k, ingress v), index k*K+v
    std::vector<double> m_fsgLast;                  //!< campaign 23: last update per (rule k, ingress v)
    std::map<Ipv4Address, uint32_t> m_srcView;      //!< source -> view index

    // ---- Port ACL ----
    Ipv4Address m_paDst;                //!< ACL destination
    std::vector<uint16_t> m_paPorts;    //!< dropped UDP destination ports
    bool m_paActive;                    //!< ACL set (always-on)
};

/**
 * FIFO ชั้นเดียว + การตัดสินทิ้งหนึ่งจุดตอน Enqueue โดยปรึกษา MitigationPolicy
 *
 * โครงสร้างและพฤติกรรมที่เหลือทั้งหมดจำลองตาม ns3::FifoQueueDisc ทุกประการ
 * (src/traffic-control/model/fifo-queue-disc.{h,cc}) ต่างกันแค่จุดเดียวที่ต้นของ
 * DoEnqueue ที่เพิ่มการเช็คนโยบายก่อนเข้าคิวปกติ
 *
 * **เหตุผลที่ต้องติดตั้งคิวนี้ในทุกเงื่อนไขทดลอง รวมทั้ง B0 (no-defense baseline):**
 * ns-3 รุ่นนี้ติดตั้ง FqCoDel (TrafficControlHelper::Default) ให้อัตโนมัติทุกอินเทอร์เฟซตอนกำหนด IP
 * (เดิมเขียนว่า pfifo_fast ซึ่งผิด) ถ้าปล่อยให้ B0 ใช้คิวเดิมแล้วให้ B1/B2/P เปลี่ยนมาใช้ MitigationQueueDisc
 * การเปรียบเทียบระหว่างเงื่อนไขจะปนกันระหว่าง "ผลของชนิดคิวที่เปลี่ยนไป" กับ "ผลของ
 * มาตรการตอบโต้" แยกไม่ออกว่าความต่างที่วัดได้มาจากอะไร ทางแก้คือติดตั้งคิวนี้เหมือนกัน
 * ทุกเงื่อนไข แล้วให้ B0 ใช้ lambda=0 และไม่ตราหน้าใครเลย (เทียบเท่า no-op ทาง Enqueue)
 */
class MitigationQueueDisc : public QueueDisc
{
  public:
    /**
     * \brief Get the type ID.
     * \return the object TypeId
     */
    static TypeId GetTypeId();

    /**
     * \brief MitigationQueueDisc constructor
     *
     * สร้างคิวความลึก 1000 แพ็กเก็ตโดยดีฟอลต์ (ตรงกับ default MaxSize ของ ns-3 เพื่อให้
     * พฤติกรรมการเข้าคิวเทียบกันได้กับการรันที่ไม่มีมาตรการตอบโต้)
     */
    MitigationQueueDisc();

    ~MitigationQueueDisc() override;

    /** เหตุผลการทิ้งแพ็กเก็ตเมื่อมาตรการตอบโต้ตัดสินทิ้ง (ไม่ใช่เพราะคิวเต็ม) */
    static constexpr const char* MITIGATION_DROP = "MitigationDrop";

    /** เหตุผลการทิ้งแพ็กเก็ตเมื่อคิวเต็ม (ตรงกับ FifoQueueDisc::LIMIT_EXCEEDED_DROP) */
    static constexpr const char* LIMIT_EXCEEDED_DROP = "Queue disc limit exceeded";

  private:
    bool DoEnqueue(Ptr<QueueDiscItem> item) override;
    Ptr<QueueDiscItem> DoDequeue() override;
    Ptr<const QueueDiscItem> DoPeek() override;
    bool CheckConfig() override;
    void InitializeParams() override;

    Ptr<MitigationPolicy> m_policy; //!< นโยบายที่ปรึกษาตอน Enqueue (ไม่ตั้ง = ไม่ทิ้งเลย)
};

/**
 * คิว classful ที่มี child เดียว: "FQ + attribution"
 *
 * นโยบายของ detector (MitigationPolicy: ShouldDrop -> AdmitAggregate -> AdmitPerSource ->
 * AdmitSignature) ตัดสินทิ้งที่ด้านหน้าก่อน แพ็กเก็ตที่รอดจะถูกส่งต่อให้ child (lab7 ติดตั้ง
 * FqCoDel) เป็นผู้จัดตาราง/ทิ้งตามกลไกของมันเอง ใช้เป็น baseline "FQ-CoDel + per-source drop"
 *
 * แพ็กเก็ตที่ policy ทิ้งถูกบันทึกด้วยเหตุผล MitigationQueueDisc::MITIGATION_DROP ส่วนแพ็กเก็ต
 * ที่ child ทิ้ง ns-3 จะรายงานมาที่คิวแม่ด้วยเหตุผลที่ลงท้ายว่า "(Dropped by child queue disc)"
 * ซึ่ง lab7 นับเป็น queue drops
 */
class MitigationWrapQueueDisc : public QueueDisc
{
  public:
    /**
     * \brief Get the type ID.
     * \return the object TypeId
     */
    static TypeId GetTypeId();

    /** สร้างคิวแม่แบบ NO_LIMITS (ขนาดถูกจำกัดโดย child) */
    MitigationWrapQueueDisc();

    ~MitigationWrapQueueDisc() override;

  private:
    bool DoEnqueue(Ptr<QueueDiscItem> item) override;
    Ptr<QueueDiscItem> DoDequeue() override;
    Ptr<const QueueDiscItem> DoPeek() override;
    bool CheckConfig() override;
    void InitializeParams() override;

    Ptr<MitigationPolicy> m_policy; //!< นโยบายที่ปรึกษาตอน Enqueue (ไม่ตั้ง = ส่งต่อ child ทั้งหมด)
};

} // namespace lab
} // namespace ns3

#endif /* LAB_IDS_MITIGATION_ACTUATOR_H */
