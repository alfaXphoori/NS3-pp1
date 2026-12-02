/*
 * reactive-attacker.cc - อิมพลีเมนต์ EscalationRule, AttackSource และ ReactiveAttacker
 *
 * เอกสารออกแบบ: docs/specs/2026-10-08-feedback-induced-shift-design.md §2.3
 */

#include "reactive-attacker.h"

#include "ns3/abort.h"
#include "ns3/double.h"
#include "ns3/inet-socket-address.h"
#include "ns3/log.h"
#include "ns3/packet.h"
#include "ns3/simulator.h"
#include "ns3/udp-socket-factory.h"

namespace ns3
{
namespace lab
{

NS_LOG_COMPONENT_DEFINE("LabReactiveAttacker");

// ---------------- EscalationRule ----------------

EscalationRule::EscalationRule(uint32_t delayWindows,
                               uint32_t baselineWindows,
                               double delta,
                               uint32_t consecutive,
                               uint32_t maxStage)
    : m_delay(delayWindows),
      m_baselineWindows(baselineWindows),
      m_delta(delta),
      m_consecutive(consecutive),
      m_maxStage(maxStage),
      m_baselineReady(false),
      m_baseline(-1.0),
      m_streak(0),
      m_stage(0),
      m_lastEscalationWindow(-1)
{
    NS_ABORT_MSG_IF(baselineWindows == 0 || consecutive == 0, "EscalationRule: K0 และ K ต้องมากกว่า 0");
    NS_ABORT_MSG_IF(delta <= 0.0 || delta >= 1.0, "EscalationRule: delta ต้องอยู่ใน (0,1)");
}

bool
EscalationRule::OnWindowClosed(double fraction)
{
    const int64_t k = static_cast<int64_t>(m_fractions.size());
    m_fractions.push_back(fraction);
    const int64_t j = k - static_cast<int64_t>(m_delay); // window ที่ผู้โจมตีเพิ่งเห็น
    if (j < 0)
    {
        return false;
    }
    if (!m_baselineReady)
    {
        if (j + 1 < static_cast<int64_t>(m_baselineWindows))
        {
            return false;
        }
        double sum = 0.0;
        uint32_t n = 0;
        for (uint32_t i = 0; i < m_baselineWindows; ++i)
        {
            if (m_fractions[i] >= 0.0)
            {
                sum += m_fractions[i];
                ++n;
            }
        }
        // ไม่มี window ไหนส่งเลยใน baseline = ไม่มีอะไรให้เทียบ ตั้ง 0 แล้วจะไม่มีวันยกระดับ
        m_baseline = (n > 0) ? sum / n : 0.0;
        m_baselineReady = true;
        return false;
    }
    if (m_stage >= m_maxStage || j <= m_lastEscalationWindow)
    {
        return false; // ถึงขั้นสุดท้ายแล้ว หรือยังเป็นผลของขั้นก่อนยกระดับ
    }
    const double f = m_fractions[j];
    if (f < 0.0)
    {
        return false;
    }
    if (f < (1.0 - m_delta) * m_baseline)
    {
        ++m_streak;
    }
    else
    {
        m_streak = 0;
    }
    if (m_streak >= m_consecutive)
    {
        ++m_stage;
        m_streak = 0;
        m_lastEscalationWindow = k;
        return true;
    }
    return false;
}

uint32_t
EscalationRule::GetStage() const
{
    return m_stage;
}

double
EscalationRule::GetBaseline() const
{
    return m_baselineReady ? m_baseline : -1.0;
}

// ---------------- AttackSource ----------------

NS_OBJECT_ENSURE_REGISTERED(AttackSource);

TypeId
AttackSource::GetTypeId()
{
    static TypeId tid = TypeId("ns3::lab::AttackSource")
                            .SetParent<Application>()
                            .SetGroupName("Lab")
                            .AddConstructor<AttackSource>();
    return tid;
}

AttackSource::AttackSource()
    : m_server(Ipv4Address::GetAny()),
      m_rateBps(0),
      m_shaped(false),
      m_running(false),
      m_on(true),
      m_next(0),
      m_txPackets(0),
      m_txBytes(0)
{
    // Pareto ชุดเดียวกับผู้ใช้จริงใน lab7 (Scale=1, Shape=1.5, Bound=0) on และ off แจกแจงเหมือนกัน
    // duty cycle ที่คาดไว้จึงเป็น 0.5 คลาสนี้ถูกสร้างเฉพาะใน --attackerMode=reactive
    // จึงไม่กระทบเลข stream อัตโนมัติของ paper 1
    m_onTime = CreateObject<ParetoRandomVariable>();
    m_onTime->SetAttribute("Scale", DoubleValue(1.0));
    m_onTime->SetAttribute("Shape", DoubleValue(1.5));
    m_onTime->SetAttribute("Bound", DoubleValue(0.0));
    m_offTime = CreateObject<ParetoRandomVariable>();
    m_offTime->SetAttribute("Scale", DoubleValue(1.0));
    m_offTime->SetAttribute("Shape", DoubleValue(1.5));
    m_offTime->SetAttribute("Bound", DoubleValue(0.0));
}

AttackSource::~AttackSource() = default;

void
AttackSource::DoDispose()
{
    m_socket = nullptr;
    Application::DoDispose();
}

void
AttackSource::SetRemote(Ipv4Address server)
{
    m_server = server;
}

void
AttackSource::Configure(uint64_t rateBps,
                        const std::vector<uint16_t>& ports,
                        const std::vector<uint32_t>& sizes,
                        bool shaped)
{
    NS_ABORT_MSG_IF(ports.empty() || ports.size() != sizes.size(),
                    "AttackSource::Configure: ports กับ sizes ต้องไม่ว่างและยาวเท่ากัน");
    m_rateBps = rateBps;
    m_ports = ports;
    m_sizes = sizes;
    m_shaped = shaped;
    m_next = 0;
    if (m_running)
    {
        Restart();
    }
}

uint64_t
AttackSource::GetRateBps() const
{
    return m_rateBps;
}

uint64_t
AttackSource::GetTxPackets() const
{
    return m_txPackets;
}

uint64_t
AttackSource::GetTxBytes() const
{
    return m_txBytes;
}

int64_t
AttackSource::AssignStreams(int64_t stream)
{
    m_onTime->SetStream(stream);
    m_offTime->SetStream(stream + 1);
    return 2;
}

void
AttackSource::StartApplication()
{
    m_socket = Socket::CreateSocket(GetNode(), UdpSocketFactory::GetTypeId());
    m_socket->Bind();
    m_running = true;
    Restart();
}

void
AttackSource::StopApplication()
{
    m_running = false;
    Simulator::Cancel(m_sendEvent);
    Simulator::Cancel(m_toggleEvent);
    if (m_socket)
    {
        m_socket->Close();
    }
}

void
AttackSource::Restart()
{
    Simulator::Cancel(m_sendEvent);
    Simulator::Cancel(m_toggleEvent);
    if (m_rateBps == 0 || m_ports.empty())
    {
        return; // เครื่องนี้ไม่ active ในขั้นนี้
    }
    m_on = true;
    if (m_shaped)
    {
        m_toggleEvent = Simulator::Schedule(Seconds(m_onTime->GetValue()), &AttackSource::Toggle, this);
    }
    SendOne();
}

void
AttackSource::Toggle()
{
    m_on = !m_on;
    if (m_on)
    {
        m_toggleEvent = Simulator::Schedule(Seconds(m_onTime->GetValue()), &AttackSource::Toggle, this);
        SendOne();
    }
    else
    {
        Simulator::Cancel(m_sendEvent);
        m_toggleEvent = Simulator::Schedule(Seconds(m_offTime->GetValue()), &AttackSource::Toggle, this);
    }
}

void
AttackSource::SendOne()
{
    const uint32_t size = m_sizes[m_next];
    const uint16_t port = m_ports[m_next];
    m_next = (m_next + 1) % m_ports.size();
    if (m_socket->SendTo(Create<Packet>(size), 0, InetSocketAddress(m_server, port)) >= 0)
    {
        ++m_txPackets;
        m_txBytes += size;
    }
    // shaped ส่งที่ 2 เท่าของอัตราเฉลี่ยขณะ on เพราะ duty cycle ที่คาดไว้เป็น 0.5
    const double peakBps = m_shaped ? 2.0 * static_cast<double>(m_rateBps) : static_cast<double>(m_rateBps);
    m_sendEvent = Simulator::Schedule(Seconds(size * 8.0 / peakBps), &AttackSource::SendOne, this);
}

// ---------------- ReactiveAttacker ----------------

NS_OBJECT_ENSURE_REGISTERED(ReactiveAttacker);

TypeId
ReactiveAttacker::GetTypeId()
{
    static TypeId tid = TypeId("ns3::lab::ReactiveAttacker")
                            .SetParent<Object>()
                            .SetGroupName("Lab")
                            .AddConstructor<ReactiveAttacker>();
    return tid;
}

ReactiveAttacker::ReactiveAttacker()
    : m_totalBps(0),
      m_rule(1, 2, 0.3, 2, 2),
      m_forceStage(-1),
      m_stage(0),
      m_stopSec(0.0),
      m_lastTxPackets(0),
      m_deliveredThisWindow(0)
{
}

void
ReactiveAttacker::Setup(const std::vector<Ptr<AttackSource>>& sources,
                        uint64_t totalBps,
                        const std::vector<AttackStageSpec>& stages,
                        const EscalationRule& rule,
                        int32_t forceStage)
{
    NS_ABORT_MSG_IF(sources.empty(), "ReactiveAttacker::Setup: pool ว่าง");
    NS_ABORT_MSG_IF(stages.empty(), "ReactiveAttacker::Setup: ไม่มีขั้น");
    for (const auto& s : stages)
    {
        NS_ABORT_MSG_IF(s.activeSources == 0 || s.activeSources > sources.size(),
                        "ReactiveAttacker::Setup: activeSources ต้องอยู่ใน 1..ขนาด pool");
    }
    NS_ABORT_MSG_IF(forceStage >= static_cast<int32_t>(stages.size()),
                    "ReactiveAttacker::Setup: forceStage เกินจำนวนขั้น");
    m_sources = sources;
    m_totalBps = totalBps;
    m_stages = stages;
    m_rule = rule;
    m_forceStage = forceStage;
    m_stageTime.assign(stages.size(), -1.0);
}

void
ReactiveAttacker::Start(double startSec, double stopSec)
{
    m_stopSec = stopSec;
    m_stage = (m_forceStage >= 0) ? static_cast<uint32_t>(m_forceStage) : 0;
    // ตั้งค่าทันที (ไม่ schedule) เพื่อให้ AttackSource ที่เริ่มตอน startSec ใช้ค่าขั้นนี้
    // โดยไม่ขึ้นกับลำดับของ event ที่เวลาเดียวกัน
    ApplyStage(m_stage);
    m_stageTime[m_stage] = startSec;
    Simulator::Schedule(Seconds(startSec + 1.0) - Simulator::Now(), &ReactiveAttacker::CloseWindow, this);
}

void
ReactiveAttacker::NotifyDelivered(uint32_t pkts)
{
    m_deliveredThisWindow += pkts;
}

uint32_t
ReactiveAttacker::GetStage() const
{
    return m_stage;
}

double
ReactiveAttacker::GetStageTime(uint32_t stage) const
{
    return (stage < m_stageTime.size()) ? m_stageTime[stage] : -1.0;
}

uint64_t
ReactiveAttacker::NominalTotalBps(uint32_t stage) const
{
    NS_ABORT_MSG_IF(stage >= m_stages.size(), "ReactiveAttacker::NominalTotalBps: ไม่มีขั้นนี้");
    const uint32_t active = m_stages[stage].activeSources;
    return (m_totalBps / active) * active;
}

uint64_t
ReactiveAttacker::GetTxBytes() const
{
    uint64_t b = 0;
    for (const auto& s : m_sources)
    {
        b += s->GetTxBytes();
    }
    return b;
}

void
ReactiveAttacker::ApplyStage(uint32_t stage)
{
    const AttackStageSpec& spec = m_stages[stage];
    const uint64_t perSource = m_totalBps / spec.activeSources;
    for (uint32_t i = 0; i < m_sources.size(); ++i)
    {
        m_sources[i]->Configure(i < spec.activeSources ? perSource : 0, spec.ports, spec.sizes, spec.shaped);
    }
}

void
ReactiveAttacker::CloseWindow()
{
    uint64_t tx = 0;
    for (const auto& s : m_sources)
    {
        tx += s->GetTxPackets();
    }
    const uint64_t sent = tx - m_lastTxPackets;
    m_lastTxPackets = tx;
    const double fraction = (sent > 0) ? static_cast<double>(m_deliveredThisWindow) / sent : -1.0;
    m_deliveredThisWindow = 0;

    if (m_forceStage < 0 && m_rule.OnWindowClosed(fraction))
    {
        m_stage = m_rule.GetStage();
        ApplyStage(m_stage);
        m_stageTime[m_stage] = Simulator::Now().GetSeconds();
    }
    if (Simulator::Now().GetSeconds() + 1.0 <= m_stopSec + 1e-9)
    {
        Simulator::Schedule(Seconds(1.0), &ReactiveAttacker::CloseWindow, this);
    }
}

} // namespace lab
} // namespace ns3
