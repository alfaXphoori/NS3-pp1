/*
 * mitigation-actuator.cc - อิมพลีเมนต์ MitigationPolicy + MitigationQueueDisc
 *
 * เอกสารออกแบบ: docs/specs/2026-09-05-stage-b-closed-loop-ids-design.md §5
 */

#include "mitigation-actuator.h"

#include "ns3/abort.h"
#include "ns3/drop-tail-queue.h"
#include "ns3/ipv4-queue-disc-item.h"
#include "ns3/log.h"
#include "ns3/object-factory.h"
#include "ns3/pointer.h"
#include "ns3/simulator.h"
#include "ns3/tcp-header.h"
#include "ns3/udp-header.h"

#include <algorithm>

namespace ns3
{
namespace lab
{

NS_LOG_COMPONENT_DEFINE("LabMitigationActuator");

NS_OBJECT_ENSURE_REGISTERED(MitigationPolicy);

TypeId
MitigationPolicy::GetTypeId()
{
    static TypeId tid = TypeId("ns3::lab::MitigationPolicy")
                             .SetParent<Object>()
                             .SetGroupName("Lab")
                             .AddConstructor<MitigationPolicy>();
    return tid;
}

MitigationPolicy::MitigationPolicy()
    : m_lambda(0.0),
      m_dropCount(0),
      m_legitDropCount(0),
      m_legitNet(Ipv4Address::GetAny()),
      m_legitMask(Ipv4Mask::GetZero()),
      m_eps(0.0),
      m_spellWindows(0),
      m_maxConcurrent(0),
      m_exemptAttackPkts(0),
      m_exemptLegitPkts(0),
      m_attackerNet(Ipv4Address::GetAny()),
      m_attackerMask(Ipv4Mask::GetZero()),
      m_attackerPrefixSet(false),
      m_streamBase(-1),
      m_rlRateBps(0.0),
      m_rlBurst(0),
      m_rlActive(false),
      m_rlTokens(0.0),
      m_rlLastSec(0.0),
      m_bgDropCount(0),
      m_bgNet(Ipv4Address::GetAny()),
      m_bgMask(Ipv4Mask::GetZero()),
      m_bgPrefixSet(false),
      m_psRateBps(0.0),
      m_psBurst(0),
      m_psActive(false),
      m_sigDst(Ipv4Address::GetAny()),
      m_sigPort(0),
      m_sigRateBps(0.0),
      m_sigBurst(0),
      m_sigActive(false),
      m_sigTokens(0.0),
      m_sigLastSec(0.0)
{
    NS_LOG_FUNCTION(this);
    // ต้องเป็น UniformRandomVariable ของ ns-3 เท่านั้น (ห้าม rand()/std::random) เพราะสตรีมนี้
    // ถูกผูกกับหมายเลขที่กำหนดตายตัวผ่าน AssignStreams() มิฉะนั้นผลจะไม่ทำซ้ำตาม RngSeed/RngRun
    m_uv = CreateObject<UniformRandomVariable>();
}

void
MitigationPolicy::SetLambda(double l)
{
    NS_LOG_FUNCTION(this << l);
    m_lambda = std::clamp(l, 0.0, 1.0);
}

double
MitigationPolicy::GetLambda() const
{
    return m_lambda;
}

void
MitigationPolicy::Flag(Ipv4Address src)
{
    NS_LOG_FUNCTION(this << src);
    m_flagged.insert(src);
}

void
MitigationPolicy::ClearFlags()
{
    NS_LOG_FUNCTION(this);
    // เก็บ flagged set ของ window ก่อนไว้ให้ CommitWindow หา spell ใหม่ ไม่มีผลต่อการทิ้ง
    m_prevFlagged.swap(m_flagged);
    m_flagged.clear();
}

bool
MitigationPolicy::IsFlagged(Ipv4Address src) const
{
    return m_flagged.find(src) != m_flagged.end();
}

uint32_t
MitigationPolicy::GetFlaggedCount() const
{
    return static_cast<uint32_t>(m_flagged.size());
}

bool
MitigationPolicy::ShouldDrop(Ipv4Address src)
{
    if (!IsFlagged(src))
    {
        return false;
    }

    // paper 2: source ที่ได้ยกเว้นผ่านไปโดยไม่สุ่ม λ เมื่อ holdout ปิด m_exempt ว่างเสมอ
    // เส้นทางของ paper 1 จึงเหมือนเดิมทุกคำสั่ง รวมทั้งลำดับการใช้ stream 4000
    if (!m_exempt.empty() && m_exempt.find(src) != m_exempt.end())
    {
        if (m_attackerPrefixSet && src.CombineMask(m_attackerMask) == m_attackerNet)
        {
            ++m_exemptAttackPkts;
        }
        else if (src.CombineMask(m_legitMask) == m_legitNet)
        {
            ++m_exemptLegitPkts;
        }
        return false;
    }

    // draw ใน [0,1) เทียบด้วย "<" ไม่ใช่ "<=" กับ lambda: ที่ lambda=0 ต้องคืน false
    // เสมอไม่ว่าต้นทางจะถูกตราหน้าหรือไม่ ถ้าใช้ "<=" แล้ว draw สุ่มได้ 0.0 พอดี (มีโอกาส
    // เกิดขึ้นได้จริงจาก Uniform[0,1)) จะทำให้เกิดการทิ้งทั้งที่ lambda เป็นศูนย์ ซึ่งขัดกับ
    // สมบัติที่ tools/verify_lab7.sh ข้อ 2 ต้องพิสูจน์ (lambda=0 คือ no-op จริง)
    double draw = m_uv->GetValue();
    bool drop = draw < m_lambda;
    if (drop)
    {
        ++m_dropCount;
        // เทียบแบบเดียวกับ FlowClass ใน lab6_network_security_ids.cc: mask ต้นทางแล้วเทียบ
        // กับ network address ของซับเน็ตผู้ใช้สุจริต
        if (src.CombineMask(m_legitMask) == m_legitNet)
        {
            ++m_legitDropCount;
        }
        if (m_bgPrefixSet && src.CombineMask(m_bgMask) == m_bgNet)
        {
            ++m_bgDropCount;
        }
    }
    return drop;
}

void
MitigationPolicy::SetAggregateLimiter(double rateBps, uint32_t burstBytes)
{
    NS_LOG_FUNCTION(this << rateBps << burstBytes);
    NS_ABORT_MSG_IF(rateBps > 0 && burstBytes == 0,
                    "aggregate limiter needs burstBytes > 0 when rateBps > 0");
    m_rlRateBps = rateBps;
    m_rlBurst = burstBytes;
}

void
MitigationPolicy::SetAggregateLimitActive(bool active)
{
    NS_LOG_FUNCTION(this << active);
    if (active && !m_rlActive)
    {
        // เปิดใหม่: เริ่มจาก bucket เต็ม
        m_rlTokens = static_cast<double>(m_rlBurst);
        m_rlLastSec = Simulator::Now().GetSeconds();
    }
    m_rlActive = active;
}

bool
MitigationPolicy::AggregateLimitActive() const
{
    return m_rlActive;
}

bool
MitigationPolicy::AdmitAggregate(Ipv4Address src, uint32_t bytes)
{
    if (m_rlRateBps <= 0 || !m_rlActive)
    {
        return true;
    }

    double now = Simulator::Now().GetSeconds();
    m_rlTokens = std::min(static_cast<double>(m_rlBurst),
                          m_rlTokens + m_rlRateBps / 8.0 * (now - m_rlLastSec));
    m_rlLastSec = now;

    if (m_rlTokens >= static_cast<double>(bytes))
    {
        m_rlTokens -= static_cast<double>(bytes);
        return true;
    }

    ++m_dropCount;
    if (src.CombineMask(m_legitMask) == m_legitNet)
    {
        ++m_legitDropCount;
    }
    if (m_bgPrefixSet && src.CombineMask(m_bgMask) == m_bgNet)
    {
        ++m_bgDropCount;
    }
    return false;
}

void
MitigationPolicy::SetPerSourceLimiter(double rateBps, uint32_t burstBytes)
{
    NS_LOG_FUNCTION(this << rateBps << burstBytes);
    NS_ABORT_MSG_IF(rateBps > 0 && burstBytes == 0,
                    "per-source limiter needs burstBytes > 0 when rateBps > 0");
    m_psRateBps = rateBps;
    m_psBurst = burstBytes;
}

void
MitigationPolicy::SetPerSourceLimitActive(bool active)
{
    NS_LOG_FUNCTION(this << active);
    if (active && !m_psActive)
    {
        // เปิดใหม่: ล้าง bucket ทุกต้นทาง ต้นทางที่เจอใหม่เริ่มจาก bucket เต็ม
        m_psBuckets.clear();
    }
    m_psActive = active;
}

bool
MitigationPolicy::PerSourceLimitActive() const
{
    return m_psActive;
}

bool
MitigationPolicy::AdmitPerSource(Ipv4Address src, uint32_t bytes)
{
    if (m_psRateBps <= 0 || !m_psActive)
    {
        return true;
    }

    double now = Simulator::Now().GetSeconds();
    auto it = m_psBuckets.find(src);
    if (it == m_psBuckets.end())
    {
        it = m_psBuckets.emplace(src, SourceBucket{static_cast<double>(m_psBurst), now}).first;
    }
    SourceBucket& b = it->second;
    b.tokens = std::min(static_cast<double>(m_psBurst), b.tokens + m_psRateBps / 8.0 * (now - b.lastSec));
    b.lastSec = now;

    if (b.tokens >= static_cast<double>(bytes))
    {
        b.tokens -= static_cast<double>(bytes);
        return true;
    }

    ++m_dropCount;
    if (src.CombineMask(m_legitMask) == m_legitNet)
    {
        ++m_legitDropCount;
    }
    if (m_bgPrefixSet && src.CombineMask(m_bgMask) == m_bgNet)
    {
        ++m_bgDropCount;
    }
    return false;
}

void
MitigationPolicy::SetSignatureLimiter(Ipv4Address dst,
                                      uint16_t dstPort,
                                      double rateBps,
                                      uint32_t burstBytes)
{
    NS_LOG_FUNCTION(this << dst << dstPort << rateBps << burstBytes);
    NS_ABORT_MSG_IF(rateBps > 0 && burstBytes == 0,
                    "signature limiter needs burstBytes > 0 when rateBps > 0");
    if (dst != m_sigDst || dstPort != m_sigPort)
    {
        // signature ใหม่: เริ่มจาก bucket เต็ม (ถ้าเปลี่ยนแค่อัตรา token ที่เหลือคงไว้)
        m_sigTokens = static_cast<double>(burstBytes);
        m_sigLastSec = Simulator::Now().GetSeconds();
    }
    m_sigDst = dst;
    m_sigPort = dstPort;
    m_sigRateBps = rateBps;
    m_sigBurst = burstBytes;
}

void
MitigationPolicy::SetSignatureLimitActive(bool active)
{
    NS_LOG_FUNCTION(this << active);
    if (active && !m_sigActive)
    {
        // เปิดใหม่: เริ่มจาก bucket เต็ม
        m_sigTokens = static_cast<double>(m_sigBurst);
        m_sigLastSec = Simulator::Now().GetSeconds();
    }
    m_sigActive = active;
}

bool
MitigationPolicy::SignatureLimitActive() const
{
    return m_sigActive;
}

bool
MitigationPolicy::AdmitSignature(Ipv4Address src, Ipv4Address dst, uint16_t dstPort, uint32_t bytes)
{
    if (!m_sigActive || m_sigRateBps <= 0 || dst != m_sigDst || dstPort != m_sigPort)
    {
        return true;
    }

    double now = Simulator::Now().GetSeconds();
    m_sigTokens = std::min(static_cast<double>(m_sigBurst),
                           m_sigTokens + m_sigRateBps / 8.0 * (now - m_sigLastSec));
    m_sigLastSec = now;

    if (m_sigTokens >= static_cast<double>(bytes))
    {
        m_sigTokens -= static_cast<double>(bytes);
        return true;
    }

    ++m_dropCount;
    if (src.CombineMask(m_legitMask) == m_legitNet)
    {
        ++m_legitDropCount;
    }
    if (m_bgPrefixSet && src.CombineMask(m_bgMask) == m_bgNet)
    {
        ++m_bgDropCount;
    }
    return false;
}

uint16_t
MitigationPolicy::GetSignaturePort() const
{
    return m_sigPort;
}

double
MitigationPolicy::GetSignatureRateBps() const
{
    return m_sigRateBps;
}

void
MitigationPolicy::SetBackgroundPrefix(Ipv4Address net, Ipv4Mask mask)
{
    NS_LOG_FUNCTION(this << net << mask);
    m_bgNet = net;
    m_bgMask = mask;
    m_bgPrefixSet = true;
}

uint64_t
MitigationPolicy::GetBackgroundDropCount() const
{
    return m_bgDropCount;
}

uint64_t
MitigationPolicy::GetDropCount() const
{
    return m_dropCount;
}

uint64_t
MitigationPolicy::GetLegitDropCount() const
{
    return m_legitDropCount;
}

void
MitigationPolicy::SetLegitPrefix(Ipv4Address net, Ipv4Mask mask)
{
    NS_LOG_FUNCTION(this << net << mask);
    m_legitNet = net;
    m_legitMask = mask;
}

int64_t
MitigationPolicy::AssignStreams(int64_t stream)
{
    NS_LOG_FUNCTION(this << stream);
    m_streamBase = stream;
    m_uv->SetStream(stream);
    // stream+1 สงวนให้ holdout (4001 ใน lab7) จองไว้เสมอแม้ holdout ปิด เพื่อให้เลข stream
    // ที่ใช้ไม่ขึ้นกับว่าเปิด holdout หรือไม่
    if (m_holdoutUv)
    {
        m_holdoutUv->SetStream(stream + 1);
    }
    return 2;
}

void
MitigationPolicy::SetHoldout(double eps, uint32_t spellWindows, uint32_t maxConcurrent)
{
    NS_LOG_FUNCTION(this << eps << spellWindows << maxConcurrent);
    NS_ABORT_MSG_IF(eps < 0.0 || eps > 1.0, "MitigationPolicy::SetHoldout: eps ต้องอยู่ใน [0,1]");
    NS_ABORT_MSG_IF(eps > 0.0 && (spellWindows == 0 || maxConcurrent == 0),
                    "MitigationPolicy::SetHoldout: spellWindows และ maxConcurrent ต้องมากกว่า 0");
    m_eps = eps;
    m_spellWindows = spellWindows;
    m_maxConcurrent = maxConcurrent;
    if (m_eps > 0.0 && !m_holdoutUv)
    {
        m_holdoutUv = CreateObject<UniformRandomVariable>();
        if (m_streamBase >= 0)
        {
            m_holdoutUv->SetStream(m_streamBase + 1);
        }
    }
}

bool
MitigationPolicy::HoldoutEnabled() const
{
    return m_eps > 0.0;
}

void
MitigationPolicy::CommitWindow(uint64_t windowIdx)
{
    if (HoldoutEnabled())
    {
        for (auto it = m_exempt.begin(); it != m_exempt.end();)
        {
            if (windowIdx >= it->second)
            {
                it = m_exempt.erase(it);
            }
            else
            {
                ++it;
            }
        }
        // วนตามลำดับของ std::set (เรียงตาม address) ลำดับการสุ่มจึง deterministic ต่อ seed
        for (const Ipv4Address& src : m_flagged)
        {
            if (m_prevFlagged.count(src) > 0 || m_exempt.count(src) > 0)
            {
                continue; // spell เดิม หรือยังได้ยกเว้นอยู่
            }
            bool exempt = false;
            if (m_exempt.size() < m_maxConcurrent)
            {
                exempt = m_holdoutUv->GetValue() < m_eps;
            }
            if (exempt)
            {
                m_exempt[src] = windowIdx + m_spellWindows;
            }
            auto p = m_propensity.emplace(src, 1.0).first;
            p->second *= exempt ? m_eps : 0.0;
        }
    }
    // source ที่ถูก flag และไม่ได้ยกเว้นจะถูกทิ้งจริงตั้งแต่ window ถัดไป จึงไม่ใช่ "ไม่เคยโดน mitigation"
    // อีกต่อไป propensity ต้องเป็น 0 ไม่ว่าจะเพิ่งเริ่ม spell หรือยกเว้นหมดอายุขณะ spell ยังต่อเนื่อง
    // (ถ้าคูณ ε เฉพาะตอนเริ่ม spell แถวที่ถูกทิ้งแล้วจะยังมี p = ε และ IPW ให้น้ำหนักผิด)
    // ส่วนนี้ไม่ใช้ RNG จึงทำงานแม้ holdout ปิด และไม่กระทบเลข stream
    for (const Ipv4Address& src : m_flagged)
    {
        if (m_exempt.count(src) == 0)
        {
            m_propensity[src] = 0.0;
        }
    }
}

bool
MitigationPolicy::IsExempt(Ipv4Address src) const
{
    return m_exempt.find(src) != m_exempt.end();
}

uint32_t
MitigationPolicy::GetExemptCount() const
{
    return static_cast<uint32_t>(m_exempt.size());
}

double
MitigationPolicy::Propensity(Ipv4Address src) const
{
    auto it = m_propensity.find(src);
    return (it == m_propensity.end()) ? 1.0 : it->second;
}

void
MitigationPolicy::SetAttackerPrefix(Ipv4Address net, Ipv4Mask mask)
{
    NS_LOG_FUNCTION(this << net << mask);
    m_attackerNet = net;
    m_attackerMask = mask;
    m_attackerPrefixSet = true;
}

uint64_t
MitigationPolicy::GetExemptAttackPkts() const
{
    return m_exemptAttackPkts;
}

uint64_t
MitigationPolicy::GetExemptLegitPkts() const
{
    return m_exemptLegitPkts;
}

namespace
{

/**
 * อ่านพอร์ตปลายทางจากเฮดเดอร์ L4 ที่ด้านหน้าของ packet (เฮดเดอร์ IPv4 ไม่ได้อยู่ใน packet
 * แต่ Ipv4QueueDiscItem เก็บแยกไว้) UDP (17) / TCP (6) เท่านั้น โปรโตคอลอื่นคืน 0
 */
uint16_t
PeekDstPort(Ptr<Ipv4QueueDiscItem> ipItem)
{
    uint8_t proto = ipItem->GetHeader().GetProtocol();
    if (proto == 17)
    {
        UdpHeader udp;
        ipItem->GetPacket()->PeekHeader(udp);
        return udp.GetDestinationPort();
    }
    if (proto == 6)
    {
        TcpHeader tcp;
        ipItem->GetPacket()->PeekHeader(tcp);
        return tcp.GetDestinationPort();
    }
    return 0;
}

/**
 * ลำดับการตัดสินของนโยบายที่ใช้ร่วมกันทั้งสองคิว: ShouldDrop -> AdmitAggregate ->
 * AdmitPerSource -> AdmitSignature (หยุดที่ด่านแรกที่ตัดสินทิ้ง)
 * \return true เมื่อต้องทิ้ง พร้อมเหตุผลใน *why (ใช้เฉพาะ log)
 */
bool
PolicyDrops(Ptr<MitigationPolicy> policy,
            Ptr<Ipv4QueueDiscItem> ipItem,
            uint32_t size,
            const char** why)
{
    Ipv4Address src = ipItem->GetHeader().GetSource();
    if (policy->ShouldDrop(src))
    {
        *why = "Mitigation policy flags source";
        return true;
    }
    if (!policy->AdmitAggregate(src, size))
    {
        *why = "Aggregate limiter exceeded for source";
        return true;
    }
    if (!policy->AdmitPerSource(src, size))
    {
        *why = "Per-source limiter exceeded for source";
        return true;
    }
    if (policy->SignatureLimitActive())
    {
        Ipv4Address dst = ipItem->GetHeader().GetDestination();
        uint16_t port = PeekDstPort(ipItem);
        if (!policy->AdmitSignature(src, dst, port, size))
        {
            *why = "Signature limiter exceeded for source";
            return true;
        }
    }
    return false;
}

} // namespace

NS_OBJECT_ENSURE_REGISTERED(MitigationQueueDisc);

TypeId
MitigationQueueDisc::GetTypeId()
{
    static TypeId tid =
        TypeId("ns3::lab::MitigationQueueDisc")
            .SetParent<QueueDisc>()
            .SetGroupName("Lab")
            .AddConstructor<MitigationQueueDisc>()
            .AddAttribute("MaxSize",
                          "The max queue size",
                          QueueSizeValue(QueueSize("1000p")),
                          MakeQueueSizeAccessor(&QueueDisc::SetMaxSize, &QueueDisc::GetMaxSize),
                          MakeQueueSizeChecker())
            .AddAttribute("Policy",
                          "นโยบายมาตรการตอบโต้ที่ปรึกษาตอน Enqueue ทุกแพ็กเก็ต "
                          "(ไม่ตั้งค่า = ทำงานเหมือน FIFO ธรรมดา ไม่ทิ้งแพ็กเก็ตใดจากมาตรการนี้เลย)",
                          PointerValue(),
                          MakePointerAccessor(&MitigationQueueDisc::m_policy),
                          MakePointerChecker<MitigationPolicy>());
    return tid;
}

MitigationQueueDisc::MitigationQueueDisc()
    : QueueDisc(QueueDiscSizePolicy::SINGLE_INTERNAL_QUEUE)
{
    NS_LOG_FUNCTION(this);
}

MitigationQueueDisc::~MitigationQueueDisc()
{
    NS_LOG_FUNCTION(this);
}

bool
MitigationQueueDisc::DoEnqueue(Ptr<QueueDiscItem> item)
{
    NS_LOG_FUNCTION(this << item);

    // จุดตัดสินเดียวที่ต่างจาก FifoQueueDisc: ปรึกษานโยบายก่อนเข้าคิวปกติ
    // ต้นทางอ่านจากเฮดเดอร์ IPv4 เท่านั้น ถ้า cast ไม่ผ่าน (แพ็กเก็ตที่ไม่ใช่ IPv4) ให้ผ่าน
    // ไปเข้าคิวตามปกติ ไม่ทิ้ง เพราะมาตรการตอบโต้นี้ผูกกับ source IP โดยตรง
    Ptr<Ipv4QueueDiscItem> ipItem = DynamicCast<Ipv4QueueDiscItem>(item);
    if (ipItem && m_policy)
    {
        const char* why = "";
        if (PolicyDrops(m_policy, ipItem, item->GetSize(), &why))
        {
            NS_LOG_LOGIC(why << " " << ipItem->GetHeader().GetSource() << " -- dropping pkt");
            DropBeforeEnqueue(item, MITIGATION_DROP);
            return false;
        }
    }

    if (GetCurrentSize() + item > GetMaxSize())
    {
        NS_LOG_LOGIC("Queue full -- dropping pkt");
        DropBeforeEnqueue(item, LIMIT_EXCEEDED_DROP);
        return false;
    }

    bool retval = GetInternalQueue(0)->Enqueue(item);

    // If Queue::Enqueue fails, QueueDisc::DropBeforeEnqueue is called by the
    // internal queue because QueueDisc::AddInternalQueue sets the trace callback

    NS_LOG_LOGIC("Number packets " << GetInternalQueue(0)->GetNPackets());
    NS_LOG_LOGIC("Number bytes " << GetInternalQueue(0)->GetNBytes());

    return retval;
}

Ptr<QueueDiscItem>
MitigationQueueDisc::DoDequeue()
{
    NS_LOG_FUNCTION(this);

    Ptr<QueueDiscItem> item = GetInternalQueue(0)->Dequeue();

    if (!item)
    {
        NS_LOG_LOGIC("Queue empty");
        return nullptr;
    }

    return item;
}

Ptr<const QueueDiscItem>
MitigationQueueDisc::DoPeek()
{
    NS_LOG_FUNCTION(this);

    Ptr<const QueueDiscItem> item = GetInternalQueue(0)->Peek();

    if (!item)
    {
        NS_LOG_LOGIC("Queue empty");
        return nullptr;
    }

    return item;
}

bool
MitigationQueueDisc::CheckConfig()
{
    NS_LOG_FUNCTION(this);
    if (GetNQueueDiscClasses() > 0)
    {
        NS_LOG_ERROR("MitigationQueueDisc cannot have classes");
        return false;
    }

    if (GetNPacketFilters() > 0)
    {
        NS_LOG_ERROR("MitigationQueueDisc needs no packet filter");
        return false;
    }

    if (GetNInternalQueues() == 0)
    {
        // เพิ่มคิว DropTail หนึ่งคิว (single-band FIFO) ตรงกับ FifoQueueDisc::CheckConfig
        AddInternalQueue(
            CreateObjectWithAttributes<DropTailQueue<QueueDiscItem>>("MaxSize",
                                                                     QueueSizeValue(GetMaxSize())));
    }

    if (GetNInternalQueues() != 1)
    {
        NS_LOG_ERROR("MitigationQueueDisc needs 1 internal queue");
        return false;
    }

    return true;
}

void
MitigationQueueDisc::InitializeParams()
{
    NS_LOG_FUNCTION(this);
}

NS_OBJECT_ENSURE_REGISTERED(MitigationWrapQueueDisc);

TypeId
MitigationWrapQueueDisc::GetTypeId()
{
    static TypeId tid =
        TypeId("ns3::lab::MitigationWrapQueueDisc")
            .SetParent<QueueDisc>()
            .SetGroupName("Lab")
            .AddConstructor<MitigationWrapQueueDisc>()
            .AddAttribute("Policy",
                          "นโยบายมาตรการตอบโต้ที่ปรึกษาตอน Enqueue ทุกแพ็กเก็ตก่อนส่งต่อ child "
                          "(ไม่ตั้งค่า = ส่งต่อ child ทั้งหมด ไม่ทิ้งแพ็กเก็ตใดจากมาตรการนี้เลย)",
                          PointerValue(),
                          MakePointerAccessor(&MitigationWrapQueueDisc::m_policy),
                          MakePointerChecker<MitigationPolicy>());
    return tid;
}

MitigationWrapQueueDisc::MitigationWrapQueueDisc()
    : QueueDisc(QueueDiscSizePolicy::NO_LIMITS)
{
    NS_LOG_FUNCTION(this);
}

MitigationWrapQueueDisc::~MitigationWrapQueueDisc()
{
    NS_LOG_FUNCTION(this);
}

bool
MitigationWrapQueueDisc::DoEnqueue(Ptr<QueueDiscItem> item)
{
    NS_LOG_FUNCTION(this << item);

    // นโยบายตัดสินที่ด้านหน้า แพ็กเก็ตที่ไม่ใช่ IPv4 ผ่านไปหา child ตามปกติ
    Ptr<Ipv4QueueDiscItem> ipItem = DynamicCast<Ipv4QueueDiscItem>(item);
    if (ipItem && m_policy)
    {
        const char* why = "";
        if (PolicyDrops(m_policy, ipItem, item->GetSize(), &why))
        {
            NS_LOG_LOGIC(why << " " << ipItem->GetHeader().GetSource() << " -- dropping pkt");
            DropBeforeEnqueue(item, MitigationQueueDisc::MITIGATION_DROP);
            return false;
        }
    }

    // ถ้า child ทิ้ง QueueDisc::AddQueueDiscClass ตั้ง drop callback ไว้ให้รายงานมาที่คิวแม่เอง
    return GetQueueDiscClass(0)->GetQueueDisc()->Enqueue(item);
}

Ptr<QueueDiscItem>
MitigationWrapQueueDisc::DoDequeue()
{
    NS_LOG_FUNCTION(this);
    return GetQueueDiscClass(0)->GetQueueDisc()->Dequeue();
}

Ptr<const QueueDiscItem>
MitigationWrapQueueDisc::DoPeek()
{
    NS_LOG_FUNCTION(this);
    return GetQueueDiscClass(0)->GetQueueDisc()->Peek();
}

bool
MitigationWrapQueueDisc::CheckConfig()
{
    NS_LOG_FUNCTION(this);
    if (GetNInternalQueues() > 0)
    {
        NS_LOG_ERROR("MitigationWrapQueueDisc cannot have internal queues");
        return false;
    }

    if (GetNPacketFilters() > 0)
    {
        NS_LOG_ERROR("MitigationWrapQueueDisc needs no packet filter");
        return false;
    }

    if (GetNQueueDiscClasses() != 1)
    {
        NS_LOG_ERROR("MitigationWrapQueueDisc needs exactly 1 class");
        return false;
    }

    return true;
}

void
MitigationWrapQueueDisc::InitializeParams()
{
    NS_LOG_FUNCTION(this);
}

} // namespace lab
} // namespace ns3
