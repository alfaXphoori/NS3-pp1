/*
 * reactive-attacker.h - ผู้โจมตีที่ปรับตัวตามผลของ mitigation (paper 2, spec §2.3)
 *
 * ช่องทาง feedback ที่สองของ paper 2: botmaster ดูว่าแพ็กเก็ตถึงเหยื่อกี่ส่วน (delivered
 * fraction) ช้ากว่าจริง D window แล้วยกระดับกลยุทธ์ตามบันไดทางเดียวเมื่อค่าตกต่ำกว่า
 * baseline ของตัวเอง เกณฑ์เทียบ baseline ไม่ใช่เกณฑ์ตายตัว เพราะที่ 30 Mbps บนคอขวด
 * 20 Mbps delivered fraction ≈ 0.6 แม้ไม่มี mitigation ถ้าใช้เกณฑ์ตายตัว ผู้โจมตีจะยกระดับ
 * ในรัน counterfactual ด้วยจนการจับคู่ใช้ไม่ได้
 *
 * แบ่งเป็นสามคลาส:
 *   EscalationRule   - กฎยกระดับล้วนๆ ไม่มี event ของ ns-3 จึงทดสอบเดี่ยวได้
 *   AttackSource     - Application ส่ง UDP ที่เปลี่ยน rate, port, ขนาด และรูปทรงได้ระหว่างรัน
 *                      (OnOffApplication ทำไม่ได้ เพราะ DataRate = 0 ทำให้วนไม่รู้จบ)
 *   ReactiveAttacker - ตัวคุม pool ของ AttackSource วัด delivered fraction ต่อ window แล้ว
 *                      ใช้ EscalationRule เปลี่ยนขั้น
 */

#ifndef LAB_IDS_REACTIVE_ATTACKER_H
#define LAB_IDS_REACTIVE_ATTACKER_H

#include "ns3/application.h"
#include "ns3/event-id.h"
#include "ns3/ipv4-address.h"
#include "ns3/object.h"
#include "ns3/ptr.h"
#include "ns3/random-variable-stream.h"
#include "ns3/socket.h"

#include <cstdint>
#include <vector>

namespace ns3
{
namespace lab
{

/** กฎยกระดับแบบเทียบ baseline ของตัวเอง พร้อม delay การรับรู้และ hysteresis ทางเดียว */
class EscalationRule
{
  public:
    /**
     * \param delayWindows D: ผู้โจมตีเห็นค่าของ window k-D ตอนปิด window k
     * \param baselineWindows K0: baseline = ค่าเฉลี่ยของ window 0..K0-1
     * \param delta δ: ยกระดับเมื่อค่า < (1-δ) × baseline
     * \param consecutive K: ต้องต่ำติดกัน K window
     * \param maxStage ขั้นสูงสุดของบันได
     */
    EscalationRule(uint32_t delayWindows,
                   uint32_t baselineWindows,
                   double delta,
                   uint32_t consecutive,
                   uint32_t maxStage);

    /**
     * บันทึก delivered fraction ของ window ที่เพิ่งปิด (window ถัดไปตามลำดับ 0,1,2,...)
     * \param fraction ค่าใน [0,1] หรือ -1 ถ้า window นั้นไม่ได้ส่งเลย (ไม่นับ)
     * \return true ถ้าต้องยกระดับตอนนี้ (GetStage() เพิ่มแล้ว)
     */
    bool OnWindowClosed(double fraction);

    /** ขั้นปัจจุบัน */
    uint32_t GetStage() const;

    /** baseline (-1 ถ้ายังไม่ได้คำนวณ) */
    double GetBaseline() const;

  private:
    uint32_t m_delay;
    uint32_t m_baselineWindows;
    double m_delta;
    uint32_t m_consecutive;
    uint32_t m_maxStage;
    std::vector<double> m_fractions; //!< index = window k
    bool m_baselineReady;
    double m_baseline;
    uint32_t m_streak;
    uint32_t m_stage;
    int64_t m_lastEscalationWindow; //!< k ตอนยกระดับครั้งล่าสุด (-1 = ยังไม่เคย)
};

/** Application ส่ง UDP ไปยัง server ที่เปลี่ยน rate, ชุด port, ขนาด และรูปทรงได้ระหว่างรัน */
class AttackSource : public Application
{
  public:
    static TypeId GetTypeId();
    AttackSource();
    ~AttackSource() override;

    /** ปลายทาง (เหยื่อ) */
    void SetRemote(Ipv4Address server);

    /**
     * ตั้งค่าการส่ง มีผลทันทีถ้ากำลังรันอยู่
     * \param rateBps อัตราเฉลี่ย (bit/s) 0 = หยุดส่ง
     * \param ports port ปลายทาง วนทีละแพ็กเก็ต
     * \param sizes ขนาด payload ของแต่ละ port (ยาวเท่า ports)
     * \param shaped true = Pareto on/off duty 0.5 และอัตราขณะ on = 2 × rateBps
     */
    void Configure(uint64_t rateBps,
                   const std::vector<uint16_t>& ports,
                   const std::vector<uint32_t>& sizes,
                   bool shaped);

    /** อัตราเฉลี่ยที่ตั้งไว้ตอนนี้ */
    uint64_t GetRateBps() const;

    /** จำนวนแพ็กเก็ตที่ส่งสะสม */
    uint64_t GetTxPackets() const;

    /** จำนวนไบต์ payload ที่ส่งสะสม */
    uint64_t GetTxBytes() const;

    /** ผูก RV ของ on/off เข้ากับ stream, stream+1 คืน 2 */
    int64_t AssignStreams(int64_t stream) override;

  protected:
    void DoDispose() override;

  private:
    void StartApplication() override;
    void StopApplication() override;
    void Restart();
    void SendOne();
    void Toggle();

    Ptr<Socket> m_socket;
    Ipv4Address m_server;
    uint64_t m_rateBps;
    std::vector<uint16_t> m_ports;
    std::vector<uint32_t> m_sizes;
    bool m_shaped;
    bool m_running;
    bool m_on;
    uint32_t m_next;
    EventId m_sendEvent;
    EventId m_toggleEvent;
    Ptr<ParetoRandomVariable> m_onTime;
    Ptr<ParetoRandomVariable> m_offTime;
    uint64_t m_txPackets;
    uint64_t m_txBytes;
};

/** ค่าของหนึ่งขั้นในบันได: เครื่อง 0..activeSources-1 ส่ง ที่เหลือหยุด */
struct AttackStageSpec
{
    uint32_t activeSources;
    std::vector<uint16_t> ports;
    std::vector<uint32_t> sizes;
    bool shaped;
};

/** ตัวคุม pool ของ AttackSource วัด delivered fraction ต่อ window แล้วยกระดับตามกฎ */
class ReactiveAttacker : public Object
{
  public:
    static TypeId GetTypeId();
    ReactiveAttacker();

    /**
     * \param sources pool ทั้งหมด (ติดตั้งบนโหนดแล้ว ตั้ง start/stop เองภายนอก)
     * \param totalBps แรงโจมตีรวม คงที่ทุกขั้น
     * \param stages spec ของขั้น 0..N-1
     * \param rule กฎยกระดับ
     * \param forceStage >= 0 = ตรึงไว้ที่ขั้นนี้และไม่ยกระดับ (ใช้ใน CF-frozen และ gate 13), -1 = ปกติ
     */
    void Setup(const std::vector<Ptr<AttackSource>>& sources,
               uint64_t totalBps,
               const std::vector<AttackStageSpec>& stages,
               const EscalationRule& rule,
               int32_t forceStage);

    /** ตั้งขั้นเริ่มต้นทันที แล้วตั้งเวลาปิด window แรกที่ startSec + 1 */
    void Start(double startSec, double stopSec);

    /** แพ็กเก็ตโจมตีถึงเหยื่อ (lab7 เรียกจาก trace Rx ของ server) */
    void NotifyDelivered(uint32_t pkts);

    /** ขั้นปัจจุบัน */
    uint32_t GetStage() const;

    /** เวลาที่เข้าขั้นนี้ (วินาที) หรือ -1 ถ้าไม่ถึง */
    double GetStageTime(uint32_t stage) const;

    /** ผลรวมของ rate ที่ตั้งให้ทุกเครื่องในขั้นนี้ (ใช้ตรวจว่าแรงรวมคงที่) */
    uint64_t NominalTotalBps(uint32_t stage) const;

    /** ไบต์ payload ที่ทั้ง pool ส่งสะสม */
    uint64_t GetTxBytes() const;

  private:
    void ApplyStage(uint32_t stage);
    void CloseWindow();

    std::vector<Ptr<AttackSource>> m_sources;
    uint64_t m_totalBps;
    std::vector<AttackStageSpec> m_stages;
    EscalationRule m_rule;
    int32_t m_forceStage;
    uint32_t m_stage;
    std::vector<double> m_stageTime;
    double m_stopSec;
    uint64_t m_lastTxPackets;
    uint64_t m_deliveredThisWindow;
};

} // namespace lab
} // namespace ns3

#endif /* LAB_IDS_REACTIVE_ATTACKER_H */
