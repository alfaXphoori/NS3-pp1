/*
 * Lab 7: Stage B - Closed-Loop ML-IDS
 * แบบจำลอง IDS แบบวงป้อนกลับปิด: ตรวจจับด้วยโมเดล + ตอบโต้ด้วย λ ที่ปรับเองได้
 *
 * โปรแกรมนี้เป็นภาคต่อของ lab6_network_security_ids.cc (Stage A) ห้ามแก้ lab6
 * เพราะเป็นไบนารีที่ผลิตตัวเลขที่เผยแพร่แล้ว Stage B จึงย้ายมาไฟล์ใหม่นี้ และ
 * ยกโครง FlowMonitor + Periodic sampler + CSV + FlowClass ของ lab6 มาใช้ทั้งหมด
 * เพื่อให้ผลของสองสเตจเทียบกันได้ด้วยเครื่องมือชุดเดียวกัน
 *
 * ทั้งสี่เงื่อนไข (--defense=none/threshold/ml/closedloop) และ oracle (ดีบักเท่านั้น)
 * วิ่งบนไบนารีเดียวกัน บนทราฟฟิกโมเดลเดียวกันเป๊ะ ต่างกันแค่ตัวตรวจจับ + นโยบาย λ
 *
 * เอกสารออกแบบ: docs/specs/2026-09-05-stage-b-closed-loop-ids-design.md
 */

#include "ids/flow-feature-extractor.h"
#include "ids/ids-detector.h"
#include "ids/mitigation-actuator.h"
#include "ids/reactive-attacker.h"

#include "ns3/abort.h"
#include "ns3/applications-module.h"
#include "ns3/core-module.h"
#include "ns3/flow-monitor-module.h"
#include "ns3/internet-module.h"
#include "ns3/ipv4-global-routing-helper.h"
#include "ns3/network-module.h"
#include "ns3/point-to-point-module.h"
#include "ns3/traffic-control-module.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <sstream>

using namespace ns3;
using namespace ns3::lab;

NS_LOG_COMPONENT_DEFINE("Lab7_ClosedLoop_IDS");

// --- ตารางบริการที่ Server1 (เหยื่อ) ให้บริการ ---
// ผู้ใช้สุจริตกระจาย 3 บริการแบบ round-robin ต่างกันทั้งขนาดแพ็กเก็ตและอัตรา ON
// (แก้ข้อจำกัด §9 ข้อ 1 ของ lab6 ที่มีบริการเดียว) ผู้โจมตีถล่มเฉพาะพอร์ต 8080
// ซึ่งเป็นพอร์ตที่มีทราฟฟิกสุจริตปนอยู่ด้วย - ตั้งใจให้ยากขึ้น ไม่ใช่แยกกันเบ็ดเสร็จ
struct ServiceSpec
{
    uint16_t port;
    uint32_t packetSize;
    const char* onRate; // อัตราขณะสถานะ ON ของ OnOffApplication
};

// อัตราอ้างอิงที่ตาราง kServices ด้านล่างถูกปรับเทียบไว้ --legitRate ที่ค่านี้ = ตัวคูณ 1.0
// เลือก 2Mbps เพื่อให้ค่าเริ่มต้นตรงกับโหลดสุจริตของ Stage A
static const char* const kNominalLegitRate = "2Mbps";

// ช่วงเวลาที่ผู้โจมตีส่งจริง ใช้สองที่: ตั้งเวลา Application และคิดเฉลย labelAttack
// ต้องเป็นค่าคงที่ตัวเดียวกัน มิฉะนั้นเฉลยกับพฤติกรรมจริงจะเลื่อนออกจากกันอย่างเงียบๆ
// ค่าเริ่มต้น 10/18 คือ paper 1 ส่วน paper 2 ใช้ 10/50 ผ่าน --attackStart/--attackStop (spec §2.3)
// ยังต้องเป็นตัวแปรชุดเดียวที่ทั้งการตั้งเวลา Application และเฉลย labelAttack ใช้
double g_attackStartSec = 10.0;
double g_attackStopSec = 18.0;
bool g_flowspecAnyPort = false; // round 10: FlowSpec rule matches the dominant length on any service port
uint32_t g_flowspecDelayWindows = 0; // round 12: rule takes effect only after the trigger has fired this many earlier windows in a row
uint32_t g_flowspecTrigStreak = 0;   // round 12: consecutive windows in which the trigger fired
uint32_t g_flowspecHold = 0;         // round 13: keep the last FlowSpec rule this many windows after the trigger goes quiet
uint32_t g_flowspecHoldLeft = 0;     // round 13: remaining hold windows
uint32_t g_actDelay = 0;             // round 13: mitigation decision from window k takes effect N windows later
// campaign 21: optional per-ingress views (default off = single router-wide detector/trigger/rule, unchanged)
bool g_ingressViews = false;                      // --ingressViews=1: one detector/trigger/FlowSpec rule per access router
uint32_t g_viewCount = 0;                         // K (only when g_ingressViews)
bool g_viewLog = false;                           // --viewLog=1: one stdout line per window per view
std::map<Ipv4Address, uint32_t> g_srcView;        // host source address -> view index (the access router of the host); unknown -> view 0
std::vector<Ptr<IdsDetector>> g_viewDetectors;    // one detector per view (empty for defense none/fq_host)
std::vector<uint32_t> g_viewTrigStreak;           // per-view consecutive trigger windows (flowspec)
std::vector<uint32_t> g_viewHoldLeft;             // per-view remaining hold windows (flowspec)
uint32_t g_remoteDelay = 0;                       // campaign 27: network-wide copies reach other ingresses N windows late
struct RemoteSnap
{
    uint16_t port;
    uint32_t lo;
    uint32_t hi;
    bool active;
};
std::vector<RemoteSnap> g_viewRuleNow;            // campaign 27: rule fields last installed per view
std::vector<std::deque<RemoteSnap>> g_remoteQueue; // campaign 27: per-view history, front = N windows ago
double g_attackJitterSec = 0.0; // round 8: ผู้โจมตีแต่ละตัวเริ่มช้าแบบสุ่มสม่ำเสมอใน [0, jitter] 0 = เริ่มพร้อมกัน


static const ServiceSpec kServices[3] = {
    {80, 536, "500kb/s"},   // เลียนแบบ HTTP: แพ็กเก็ตเล็ก อัตราปานกลาง
    {443, 1200, "800kb/s"}, // เลียนแบบ HTTPS: แพ็กเก็ตใหญ่กว่า อัตราสูงกว่า
    {8080, 300, "200kb/s"}, // บริการที่ผู้โจมตีจะถล่มพอร์ตเดียวกันนี้ด้วย
};

// พารามิเตอร์ทราฟฟิก background: ไม่ใช่บริการของเหยื่อ ยิงไปเซิร์ฟเวอร์ตัวที่สองผ่าน
// คอขวดเดียวกัน เป็นทราฟฟิกที่ไม่ใช่ทั้งเหยื่อและผู้โจมตี (แก้ข้อจำกัด §9 ข้อ 4)
static const uint16_t kBackgroundPort = 9000;
static const uint32_t kBackgroundPacketSize = 512;
static const char* kBackgroundOnRate = "300kb/s";

// --- ตัวแปรส่วนกลางสำหรับการวัดผล (ยกแนวคิดจาก lab6) ---
Ptr<FlowMonitor> g_monitor;
Ptr<Ipv4FlowClassifier> g_classifier;
std::map<FlowId, uint64_t> g_lastRxBytes;
std::map<FlowId, uint64_t> g_lastRxPackets;
std::map<FlowId, double> g_lastDelaySum;
std::ofstream g_tsFile;
double g_sampleInterval = 0.5;
std::string g_scenario = "default";
uint32_t g_seed = 1;
uint32_t g_attackThreshold = 1000; // ใช้เป็นเกณฑ์ของ ThresholdDetector (B1) ด้วย

// --- ตัวแปรส่วนกลางสำหรับวงป้อนกลับ IDS + Mitigation (Stage B) ---
Ptr<MitigationPolicy> g_policy;
Ptr<IdsDetector> g_detector;
std::string g_defense = "none";
double g_lambdaInit = 0.5;
double g_lambdaStep = 0.25;
uint32_t g_lambdaRelease = 3;
double g_lambdaMax = 1.0;
uint32_t g_noAttackStreak = 0; // จำนวนหน้าต่างติดต่อกันที่ไม่พบผู้ถูกตราหน้า (ใช้คลาย λ)

// --- round 7: ค่าที่ OnWindow ต้องใช้ (ตั้งใน main) และตัวนับสำหรับ --profile / queue drops ---
double g_coreRateBps = 0.0; // อัตราคอขวด ใช้คิดเพดานอัตราของ aggregate_sig
double g_rlRateBps = 0.0;   // --rlRate เป็น bps
uint32_t g_rlBurst = 0;     // --rlBurst
Ipv4Address g_server1Addr;  // victim ใช้เป็น dst ของ signature
bool g_profile = false;
double g_profileSumUs = 0.0; // ผลรวมเวลาให้คะแนนต่อหน้าต่าง (µs)
uint64_t g_profileCount = 0; // จำนวนหน้าต่างที่ไม่ว่าง
size_t g_keysMax = 0;        // จำนวน key สูงสุดต่อหน้าต่าง
uint64_t g_queueDropLegit = 0, g_queueDropBg = 0, g_queueDropAttack = 0;

uint64_t g_tp = 0, g_fp = 0, g_tn = 0, g_fn = 0;
double g_firstDetectTime = -1.0;   // เวลาของหน้าต่างแรกที่มี True Positive อย่างน้อยหนึ่งแถว
double g_firstMitigateTime = -1.0; // เวลาแรกที่ policy มีการทิ้งแพ็กเก็ตจริง (dropCount > 0)
uint32_t g_alertCount = 0;         // จำนวนหน้าต่างที่ตัวตรวจจับตราหน้าอย่างน้อยหนึ่งต้นทาง

std::ofstream g_featureCsv;
bool g_featureCsvEnabled = false;

// --- paper 2 (feedback-induced shift) ค่าเริ่มต้นทุกตัว = พฤติกรรม paper 1 ---
bool g_extendedCsv = false;          // เขียนคอลัมน์ของ paper 2 ลง featureCsv/summary/timeseries
uint64_t g_windowIdx = 0;            // ลำดับของ window ที่ปิดแล้ว (ใช้กับ holdout)
Ptr<ReactiveAttacker> g_reactive;    // null เมื่อ --attackerMode=static หรือไม่มีผู้โจมตี
// ขั้นของผู้โจมตีที่มีผลใน window ถัดไป: ReactiveAttacker::CloseWindow กับ FlowFeatureExtractor::CloseWindow
// ยิงที่เวลาจำนวนเต็มวินาทีเดียวกัน และฝั่งผู้โจมตีรันก่อนเสมอ ถ้าอ่าน GetStage() ตอนปิด window
// แถวของ window (k-1,k] จะถูกติดป้ายขั้นใหม่ทั้งที่ขั้นใหม่มีผลตั้งแต่ k จึงต้องอ่านค่าไว้ท้าย OnWindow
uint32_t g_stageNextWindow = 0;

// สถานะการรักษาของ source ที่มีผล "ระหว่าง" window ที่เพิ่งปิด ต้องอ่านก่อน ClearFlags
struct RowTreatment
{
    bool flagged = false;
    bool exempt = false;
    double propensity = 1.0;
};

static const char* const kFeatureHeader =
    "scenario,seed,t_end,src_ip,dst_port,pkt_rate,byte_rate,mean_pkt_size,"
    "std_pkt_size,iat_mean,iat_cv,burstiness,dst_port_entropy,share_of_total,label";
static const char* const kFeatureHeaderExt = ",treated,exempt,propensity,lambda_now,attacker_stage,score";

// จำแนกแหล่งที่มาของ Flow ด้วย prefix เดียวกับ lab6: 1 = Legitimate (10.2.0.0/16),
// 2 = Attacker (10.3.0.0/16), 0 = อื่นๆ (รวม background 10.4.0.0/16 ซึ่งไม่นับในสรุปนี้
// เพราะโจทย์ไม่ได้ขอคอลัมน์แยกสำหรับ background - มันมีไว้แค่แย่งแบนด์วิดท์คอขวด)
int
FlowClass(const Ipv4FlowClassifier::FiveTuple& t)
{
    if (t.sourceAddress.CombineMask(Ipv4Mask("255.255.0.0")) == Ipv4Address("10.2.0.0"))
    {
        return 1;
    }
    if (t.sourceAddress.CombineMask(Ipv4Mask("255.255.0.0")) == Ipv4Address("10.3.0.0"))
    {
        return 2;
    }
    return 0;
}

// round 14: application goodput ของผู้ใช้สุจริต นับไบต์ที่ PacketSink ของเหยื่อรับได้ (trace Rx) เฉพาะ
// แพ็กเก็ตที่ต้นทางอยู่ใน 10.2.0.0/16 (prefix เดียวกับ FlowClass == 1) ไม่รวม retransmission ของ TCP
// เขียนลงไฟล์ผลเฉพาะเมื่อ --round7Csv=1 (คอลัมน์ท้ายสุด) ค่าเริ่มต้นไม่เปลี่ยนไฟล์ผลเดิม
uint64_t g_goodputBytes = 0;     // สะสมทั้งรัน
uint64_t g_goodputLastBytes = 0; // ค่า ณ การสุ่มตัวอย่างก่อนหน้า (ใช้หาผลต่างต่อ bin)
bool g_goodputCols = false;

void
LegitSinkRx(Ptr<const Packet> packet, const Address& from)
{
    if (!InetSocketAddress::IsMatchingType(from))
    {
        return;
    }
    const Ipv4Address src = InetSocketAddress::ConvertFrom(from).GetIpv4();
    if (src.CombineMask(Ipv4Mask("255.255.0.0")) == Ipv4Address("10.2.0.0"))
    {
        g_goodputBytes += packet->GetSize();
    }
}

// สุ่มตัวอย่างเมตริกตามคาบ (เหมือน lab6) บวกสามคอลัมน์ใหม่ของ Stage B:
// lambda_now, flagged_sources, legit_dropped_pkts
void
SampleMetrics()
{
    double now = Simulator::Now().GetSeconds();
    double legitBits = 0.0, attackBits = 0.0;
    double legitDelayDelta = 0.0;
    uint64_t legitPktsDelta = 0;

    FlowMonitor::FlowStatsContainer stats = g_monitor->GetFlowStats();
    for (const auto& i : stats)
    {
        Ipv4FlowClassifier::FiveTuple t = g_classifier->FindFlow(i.first);
        uint64_t prevBytes = g_lastRxBytes[i.first];
        double deltaBits = (i.second.rxBytes - prevBytes) * 8.0;
        g_lastRxBytes[i.first] = i.second.rxBytes;

        int c = FlowClass(t);
        if (c == 1)
        {
            legitBits += deltaBits;
            uint64_t dPkts = i.second.rxPackets - g_lastRxPackets[i.first];
            double dSum = i.second.delaySum.GetSeconds() - g_lastDelaySum[i.first];
            legitPktsDelta += dPkts;
            legitDelayDelta += dSum;
            g_lastRxPackets[i.first] = i.second.rxPackets;
            g_lastDelaySum[i.first] = i.second.delaySum.GetSeconds();
        }
        else if (c == 2)
        {
            attackBits += deltaBits;
        }
    }

    double legitDelayMs = (legitPktsDelta > 0) ? (legitDelayDelta / legitPktsDelta) * 1000.0 : 0.0;

    if (g_tsFile.is_open())
    {
        // legit_dropped_pkts เป็นค่าสะสม (ไม่ใช่ผลต่างต่อคาบ) เหมือน alerts_cum ของ lab6
        // เพื่อให้กราฟสะสมอ่านง่ายและไม่ต้องมีตัวแปร "ค่าก่อนหน้า" เพิ่มอีกตัว
        g_tsFile << g_scenario << "," << g_seed << "," << now << "," << (legitBits / g_sampleInterval / 1e6)
                  << "," << (attackBits / g_sampleInterval / 1e6) << "," << legitDelayMs << "," << g_alertCount
                  << "," << (g_policy ? g_policy->GetLambda() : 0.0) << ","
                  << (g_policy ? g_policy->GetFlaggedCount() : 0) << ","
                  << (g_policy ? g_policy->GetLegitDropCount() : 0);
        if (g_extendedCsv)
        {
            g_tsFile << "," << (g_reactive ? g_reactive->GetStage() : 0) << ","
                     << (g_policy ? g_policy->GetExemptCount() : 0);
        }
        if (g_goodputCols)
        {
            g_tsFile << "," << ((g_goodputBytes - g_goodputLastBytes) * 8.0 / g_sampleInterval / 1e6);
            g_goodputLastBytes = g_goodputBytes;
        }
        g_tsFile << "\n";
    }

    Simulator::Schedule(Seconds(g_sampleInterval), &SampleMetrics);
}

// เขียนหนึ่งแถวของ featureCsv: 15 คอลัมน์แรกต้องเป็นไบต์เดียวกับ paper 1 ทุกตัว
// คอลัมน์ขยายเขียนเฉพาะเมื่อ --extendedCsv=1
void
WriteFeatureRow(const FlowWindow& w,
                const std::map<Ipv4Address, RowTreatment>& treat,
                double lambdaDuring,
                uint32_t stage,
                double score)
{
    g_featureCsv << g_scenario << "," << g_seed << "," << w.tEnd << "," << w.key.src << ","
                 << w.key.dstPort << "," << w.f[0] << "," << w.f[1] << "," << w.f[2] << "," << w.f[3]
                 << "," << w.f[4] << "," << w.f[5] << "," << w.f[6] << "," << w.f[7] << "," << w.f[8]
                 << "," << (w.labelAttack ? 1 : 0);
    if (g_extendedCsv)
    {
        const RowTreatment& r = treat.at(w.key.src);
        const bool treated = r.flagged && !r.exempt && lambdaDuring > 0.0;
        g_featureCsv << "," << (treated ? 1 : 0) << "," << (r.exempt ? 1 : 0) << "," << r.propensity << ","
                     << lambdaDuring << "," << stage << "," << score;
    }
    g_featureCsv << "\n";
}

// paper 2: นับแพ็กเก็ตโจมตีที่ถึงเหยื่อ ให้ผู้โจมตีแบบ reactive รู้ delivered fraction ของตัวเอง
void
OnVictimRx(Ptr<const Packet> p, Ptr<Ipv4> ipv4, uint32_t iface)
{
    (void)ipv4;
    (void)iface;
    static const Ipv4Mask kMask("255.255.0.0");
    static const Ipv4Address kAttackerNet("10.3.0.0");
    Ipv4Header h;
    p->PeekHeader(h);
    if (g_reactive && h.GetSource().CombineMask(kMask) == kAttackerNet)
    {
        g_reactive->NotifyDelivered(1);
    }
}

// round 7: นับแพ็กเก็ตที่คิวคอขวดทิ้งด้วยเหตุผลอื่นที่ไม่ใช่ MitigationDrop (คิวเต็ม, CoDel/FQ drop
// รวม drop ของ child ซึ่ง ns-3 รายงานขึ้นมาที่ root) แยกตามซับเน็ตต้นทาง เชื่อมเฉพาะ root
// เพื่อไม่ให้นับซ้ำ
void
OnQueueDrop(Ptr<const QueueDiscItem> item, const char* reason)
{
    if (reason != nullptr && std::strcmp(reason, MitigationQueueDisc::MITIGATION_DROP) == 0)
    {
        return;
    }
    Ptr<const Ipv4QueueDiscItem> ip = DynamicCast<const Ipv4QueueDiscItem>(item);
    if (!ip)
    {
        return;
    }
    static const Ipv4Mask kMask("255.255.0.0");
    const Ipv4Address net = ip->GetHeader().GetSource().CombineMask(kMask);
    if (net == Ipv4Address("10.2.0.0"))
    {
        ++g_queueDropLegit;
    }
    else if (net == Ipv4Address("10.4.0.0"))
    {
        ++g_queueDropBg;
    }
    else if (net == Ipv4Address("10.3.0.0"))
    {
        ++g_queueDropAttack;
    }
}

// campaign 21: view index of a source address (addresses not in the map belong to view 0)
uint32_t
ViewOf(Ipv4Address a)
{
    auto it = g_srcView.find(a);
    return it == g_srcView.end() ? 0 : it->second;
}

// campaign 21: --viewLog line (calibration output; does not touch any CSV or RNG)
void
PrintViewLine(double t, uint32_t k, double pktsPerSec, bool trig)
{
    std::ostringstream o;
    o << std::fixed << "[view] t=" << std::setprecision(3) << t << " k=" << k
      << " pkts_per_s=" << std::setprecision(3) << pktsPerSec << " trig=" << (trig ? 1 : 0) << '\n';
    std::cout << o.str();
}

// round 8 (moved out of OnWindow in campaign 21, logic unchanged): FlowSpec length rule from a window set.
// Returns false when no rule can be built (no packets on the rule ports).
bool
ComputeFlowspecRule(const std::vector<FlowWindow>& windows, uint16_t& rulePort, uint32_t& ruleLo, uint32_t& ruleHi)
{
    // (a) เลือกพอร์ตที่ byte_rate รวมสูงสุด (tie-break เหมือน aggregate_sig)
    double portSum[3] = {0.0, 0.0, 0.0};
    for (const auto& w : windows)
    {
        for (uint32_t k = 0; k < 3; ++k)
        {
            if (w.key.dstPort == kServices[k].port)
            {
                portSum[k] += w.f[1];
            }
        }
    }
    uint32_t best = 0;
    for (uint32_t k = 1; k < 3; ++k)
    {
        if (portSum[k] > portSum[best] ||
            (portSum[k] == portSum[best] && kServices[k].port < kServices[best].port))
        {
            best = k;
        }
    }
    // (b) แบ่ง mean_pkt_size (f[2]) ของ window บนพอร์ตนั้นเป็น bucket ละ 16 byte
    // เลือก bucket ที่ผลรวม byte_rate สูงสุด (เท่ากัน = bucket เล็กกว่า)
    // round 10: --flowspecAnyPort=1 builds the length signature over all service ports (port 0 = any)
    auto onRulePort = [&](uint16_t p) {
        if (!g_flowspecAnyPort)
        {
            return p == kServices[best].port;
        }
        for (uint32_t k = 0; k < 3; ++k)
        {
            if (p == kServices[k].port)
            {
                return true;
            }
        }
        return false;
    };
    std::map<uint32_t, double> bucketSum;
    for (const auto& w : windows)
    {
        if (onRulePort(w.key.dstPort))
        {
            bucketSum[static_cast<uint32_t>(std::floor(w.f[2] / 16.0))] += w.f[1];
        }
    }
    if (!bucketSum.empty())
    {
        uint32_t bestBucket = bucketSum.begin()->first;
        double bestSum = bucketSum.begin()->second;
        for (const auto& kv : bucketSum)
        {
            if (kv.second > bestSum) // map เรียงจากเล็กไปใหญ่ จึงคง bucket เล็กกว่าเมื่อเท่ากัน
            {
                bestBucket = kv.first;
                bestSum = kv.second;
            }
        }
        // ขนาด signature S = ค่าเฉลี่ยถ่วงน้ำหนักด้วย byte_rate ของ f[2] ใน bucket ที่เลือก
        double num = 0.0;
        double den = 0.0;
        for (const auto& w : windows)
        {
            if (onRulePort(w.key.dstPort) &&
                static_cast<uint32_t>(std::floor(w.f[2] / 16.0)) == bestBucket)
            {
                num += w.f[1] * w.f[2];
                den += w.f[1];
            }
        }
        const double S = (den > 0.0) ? num / den : bestBucket * 16.0;
        // (c) f[2] วัดที่ Ipv4L3Protocol/Rx (p->GetSize() รวม IP header แล้ว) และ size ใน
        // PolicyDrops ก็เป็นความยาวระดับ IP (Ipv4QueueDiscItem::GetSize) จึงไม่ต้องบวก offset
        const double lo = std::max(0.0, std::round(S) - 8.0);
        const double hi = std::round(S) + 8.0;
        rulePort = g_flowspecAnyPort ? uint16_t{0} : kServices[best].port;
        ruleLo = static_cast<uint32_t>(lo);
        ruleHi = static_cast<uint32_t>(hi);
        return true;
    }
    return false;
}

// ตัวควบคุมต่อหน้าต่าง (§5.1 ของเอกสารออกแบบ) เรียกทุกครั้งที่ FlowFeatureExtractor
// ปิดหน้าต่าง แม้ไม่มีแพ็กเก็ตเลยก็ตาม ทำตามลำดับที่เอกสารกำหนดเป๊ะ เพราะลำดับมีผล:
// ต้องล้างป้ายก่อนตราหน้าใหม่ (ข้อ 3) และต้องรู้ผลตราหน้าของหน้าต่างนี้ก่อนจะปรับ λ (ข้อ 4)
void
OnWindow(const std::vector<FlowWindow>& windowsNow)
{
    double now = Simulator::Now().GetSeconds();

    // paper 2: อ่านสถานะที่มีผลระหว่าง window นี้ (flag จากตอนปิด window ก่อน) ก่อน ClearFlags
    std::map<Ipv4Address, RowTreatment> treat;
    const double lambdaDuring = g_policy->GetLambda();
    const uint32_t stageDuring = g_reactive ? g_stageNextWindow : 0;
    if (g_extendedCsv)
    {
        for (const auto& w : windowsNow)
        {
            if (treat.count(w.key.src) == 0)
            {
                RowTreatment r;
                r.flagged = g_policy->IsFlagged(w.key.src);
                r.exempt = g_policy->IsExempt(w.key.src);
                r.propensity = g_policy->Propensity(w.key.src);
                treat[w.key.src] = r;
            }
        }
    }

    // ข้อ 1: ไม่มีตัวตรวจจับ (--defense=none) -> ไม่ให้คะแนน ไม่ตราหน้าใคร λ ไม่ขยับ
    // ยังคง append feature CSV ได้ตามปกติ เพราะการเก็บข้อมูลไว้เทรนโมเดลไม่ขึ้นกับ
    // ว่าเงื่อนไขนี้มีตัวตรวจจับหรือไม่
    if (!g_detector)
    {
        if (g_viewLog)
        {
            // campaign 21: no detector -> no trigger; one line per view (or one for the whole router)
            const uint32_t nv = g_ingressViews ? g_viewCount : 1;
            std::vector<double> rate(nv, 0.0);
            for (const auto& w : windowsNow)
            {
                rate[g_ingressViews ? ViewOf(w.key.src) : 0] += w.f[0];
            }
            for (uint32_t k = 0; k < nv; ++k)
            {
                PrintViewLine(now, k, rate[k], false);
            }
        }
        if (g_featureCsvEnabled)
        {
            for (const auto& w : windowsNow)
            {
                WriteFeatureRow(w, treat, lambdaDuring, stageDuring, -1.0);
            }
        }
        g_stageNextWindow = g_reactive ? g_reactive->GetStage() : 0;
        return;
    }

    // round 13: --actDelay=N shifts only the input of the decision (BeginWindow, scoring, Flag/limiters,
    // FlowSpec, profile) by N windows; the feature-CSV rows/treat above and the writer at the end use windowsNow.
    // Default 0: windows is windowsNow itself (no copy, existing path unchanged).
    static std::deque<std::vector<FlowWindow>> actDelayQueue;
    std::vector<FlowWindow> delayedStore;
    if (g_actDelay > 0)
    {
        actDelayQueue.push_back(windowsNow);
        if (actDelayQueue.size() > g_actDelay)
        {
            delayedStore = actDelayQueue.front();
            actDelayQueue.pop_front();
        }
    }
    const std::vector<FlowWindow>& windows = (g_actDelay > 0) ? delayedStore : windowsNow;

    // ให้ตัวตรวจจับที่ตัดสินจากภาพรวมทั้งหน้าต่าง (เช่น aggregate) ได้เห็นหน้าต่างทั้งบาน
    // ก่อนเริ่มให้คะแนนรายแถว ตัวที่ตัดสินรายแถวจะไม่ทำอะไรกับ hook นี้
    // round 7: --profile จับเวลาตั้งแต่ BeginWindow ถึงจบลูปให้คะแนน (ไม่กระทบ RNG/ผลจำลอง)
    std::chrono::steady_clock::time_point profileT0;
    if (g_profile)
    {
        profileT0 = std::chrono::steady_clock::now();
    }
    // campaign 21: --ingressViews=1 splits the delayed window set by source view; each view has its own detector
    std::vector<std::vector<FlowWindow>> viewWindows;
    std::vector<bool> viewFlagged;
    if (g_ingressViews)
    {
        viewWindows.assign(g_viewCount, std::vector<FlowWindow>());
        viewFlagged.assign(g_viewCount, false);
        for (const auto& w : windows)
        {
            viewWindows[ViewOf(w.key.src)].push_back(w);
        }
        for (uint32_t k = 0; k < g_viewCount; ++k)
        {
            g_viewDetectors[k]->BeginWindow(viewWindows[k]);
        }
    }
    else
    {
        g_detector->BeginWindow(windows);
    }

    // ข้อ 2: ให้คะแนนทุกแถว นับ tp/fp/tn/fn ที่ระดับ (คีย์, หน้าต่าง)
    bool anyFlaggedThisWindow = false;
    bool anyTruePositiveThisWindow = false;
    g_policy->ClearFlags(); // ข้อ 3 (ทำก่อนเริ่มตราหน้าใหม่)
    std::vector<double> scores;
    if (g_ingressViews)
    {
        // campaign 21: same scoring/flagging/counting as the single-detector loop below, per view; extended-CSV
        // scores keep the original row order (one score per row of `windows`, from the row's own view detector)
        if (g_extendedCsv)
        {
            for (const auto& w : windows)
            {
                scores.push_back(g_viewDetectors[ViewOf(w.key.src)]->Score(w));
            }
        }
        for (uint32_t k = 0; k < g_viewCount; ++k)
        {
            for (const auto& w : viewWindows[k])
            {
                bool judgedAttack = g_viewDetectors[k]->IsAttack(w);
                if (judgedAttack && w.labelAttack)
                {
                    ++g_tp;
                    anyTruePositiveThisWindow = true;
                }
                else if (judgedAttack && !w.labelAttack)
                {
                    ++g_fp;
                }
                else if (!judgedAttack && w.labelAttack)
                {
                    ++g_fn;
                }
                else
                {
                    ++g_tn;
                }
                if (judgedAttack)
                {
                    if (g_defense != "flowspec") // flowspec flags no sources (rule only)
                    {
                        g_policy->Flag(w.key.src);
                    }
                    viewFlagged[k] = true;
                    anyFlaggedThisWindow = true;
                }
            }
        }
    }
    else
    {
        for (const auto& w : windows)
        {
            if (g_extendedCsv)
            {
                scores.push_back(g_detector->Score(w));
            }
            bool judgedAttack = g_detector->IsAttack(w);
            if (judgedAttack && w.labelAttack)
            {
                ++g_tp;
                anyTruePositiveThisWindow = true;
            }
            else if (judgedAttack && !w.labelAttack)
            {
                ++g_fp;
            }
            else if (!judgedAttack && w.labelAttack)
            {
                ++g_fn;
            }
            else
            {
                ++g_tn;
            }

            if (judgedAttack)
            {
                // aggregate_rl (round 3): ไม่ชี้ตัวต้นทาง ใช้ตัวจำกัดอัตรารวมแทนด้านล่าง
                // round 7: aggregate_sig และ hashlimit ก็ไม่ Flag รายต้นทางเช่นกัน (ใช้ limiter ของตัวเอง)
                if (g_defense != "aggregate_rl" && g_defense != "aggregate_sig" && g_defense != "hashlimit" &&
                    g_defense != "flowspec")
                {
                    g_policy->Flag(w.key.src); // ข้อ 3
                }
                anyFlaggedThisWindow = true;
            }
        }
    }
    if (g_profile && !windows.empty())
    {
        const auto profileT1 = std::chrono::steady_clock::now();
        g_profileSumUs +=
            std::chrono::duration_cast<std::chrono::duration<double, std::micro>>(profileT1 - profileT0)
                .count();
        ++g_profileCount;
        g_keysMax = std::max(g_keysMax, windows.size());
    }
    if (g_defense == "aggregate_rl")
    {
        g_policy->SetAggregateLimitActive(anyFlaggedThisWindow);
    }
    else if (g_defense == "hashlimit")
    {
        // round 7: แบบ triggered (มี detector) เปิด limiter รายต้นทางเฉพาะหน้าต่างที่ trigger รวมยิง
        // แบบ always-on ไม่มี detector จึงไม่มาถึงตรงนี้
        g_policy->SetPerSourceLimitActive(anyFlaggedThisWindow);
    }
    else if (g_defense == "aggregate_sig")
    {
        // round 7: ACC-style signature = (dst = victim, dst port ที่ byte_rate รวมสูงสุดในหน้าต่างนี้)
        // อัตรา = max(0.1 x coreRate, rlRate - byte rate ของทราฟฟิกอื่นทั้งหมด) เสมอ >= 10% ของคอขวด
        if (anyFlaggedThisWindow)
        {
            double portSum[3] = {0.0, 0.0, 0.0};
            double totalBytesPerSec = 0.0;
            for (const auto& w : windows)
            {
                totalBytesPerSec += w.f[1];
                for (uint32_t k = 0; k < 3; ++k)
                {
                    if (w.key.dstPort == kServices[k].port)
                    {
                        portSum[k] += w.f[1];
                    }
                }
            }
            uint32_t best = 0;
            for (uint32_t k = 1; k < 3; ++k)
            {
                if (portSum[k] > portSum[best] ||
                    (portSum[k] == portSum[best] && kServices[k].port < kServices[best].port))
                {
                    best = k;
                }
            }
            const double otherBps = 8.0 * (totalBytesPerSec - portSum[best]);
            const double rate = std::max(0.1 * g_coreRateBps, g_rlRateBps - otherBps);
            g_policy->SetSignatureLimiter(g_server1Addr, kServices[best].port, rate, g_rlBurst);
            g_policy->SetSignatureLimitActive(true);
        }
        else
        {
            g_policy->SetSignatureLimitActive(false);
        }
    }

    else if (g_defense == "flowspec" && g_ingressViews)
    {
        // campaign 21: one trigger streak, hold counter and FlowSpec rule per view, each from its own windows
        for (uint32_t k = 0; k < g_viewCount; ++k)
        {
            bool ruleSet = false;
            g_viewTrigStreak[k] = viewFlagged[k] ? g_viewTrigStreak[k] + 1 : 0;
            if (viewFlagged[k] && g_viewTrigStreak[k] > g_flowspecDelayWindows)
            {
                uint16_t rulePort = 0;
                uint32_t ruleLo = 0;
                uint32_t ruleHi = 0;
                if (ComputeFlowspecRule(viewWindows[k], rulePort, ruleLo, ruleHi))
                {
                    g_policy->SetFlowspecRuleView(k, g_server1Addr, rulePort, ruleLo, ruleHi);
                    if (g_remoteDelay > 0)
                    {
                        g_viewRuleNow[k] = RemoteSnap{rulePort, ruleLo, ruleHi, true};
                    }
                    ruleSet = true;
                }
            }
            if (g_flowspecHold > 0)
            {
                if (ruleSet)
                {
                    g_viewHoldLeft[k] = g_flowspecHold;
                }
                else if (g_viewHoldLeft[k] > 0)
                {
                    --g_viewHoldLeft[k];
                    ruleSet = true; // rule stays as last installed; not recomputed
                }
            }
            g_policy->SetFlowspecActiveView(k, ruleSet);
            if (g_remoteDelay > 0)
            {
                // campaign 27: the other ingresses see this view's rule as it was N decisions ago
                RemoteSnap s = g_viewRuleNow[k];
                s.active = ruleSet;
                g_remoteQueue[k].push_back(s);
                RemoteSnap r{0, 0, 0, false};
                if (g_remoteQueue[k].size() > g_remoteDelay)
                {
                    r = g_remoteQueue[k].front();
                    g_remoteQueue[k].pop_front();
                }
                g_policy->SetFlowspecRemoteView(k, g_server1Addr, r.port, r.lo, r.hi, r.active);
            }
        }
    }
    else if (g_defense == "flowspec")
    {
        // round 8: baseline แบบ operator (FlowSpec) กฎ = dst victim + UDP + dst port + ช่วงความยาว IP
        // คำนวณใหม่ทุก window ที่ trigger ยิง และปิดใน window ที่ไม่ยิง
        bool ruleSet = false;
        // round 12: install latency. Default 0 = the rule acts in the first window the trigger fires (unchanged).
        g_flowspecTrigStreak = anyFlaggedThisWindow ? g_flowspecTrigStreak + 1 : 0;
        if (anyFlaggedThisWindow && g_flowspecTrigStreak > g_flowspecDelayWindows)
        {
            uint16_t rulePort = 0;
            uint32_t ruleLo = 0;
            uint32_t ruleHi = 0;
            if (ComputeFlowspecRule(windows, rulePort, ruleLo, ruleHi))
            {
                g_policy->SetFlowspecRule(g_server1Addr, rulePort, ruleLo, ruleHi);
                ruleSet = true;
            }
        }
        // round 13: --flowspecHold=H keeps the last installed rule for H windows after the trigger stops
        // (default 0 = unchanged; the counter is never touched)
        if (g_flowspecHold > 0)
        {
            if (ruleSet)
            {
                g_flowspecHoldLeft = g_flowspecHold;
            }
            else if (g_flowspecHoldLeft > 0)
            {
                --g_flowspecHoldLeft;
                ruleSet = true; // rule stays as last installed; not recomputed
            }
        }
        g_policy->SetFlowspecActive(ruleSet);
    }

    if (g_viewLog)
    {
        // campaign 21: calibration line per view (packet rate of the undelayed windows, trigger of this decision)
        const uint32_t nv = g_ingressViews ? g_viewCount : 1;
        std::vector<double> rate(nv, 0.0);
        for (const auto& w : windowsNow)
        {
            rate[g_ingressViews ? ViewOf(w.key.src) : 0] += w.f[0];
        }
        for (uint32_t k = 0; k < nv; ++k)
        {
            PrintViewLine(now, k, rate[k], g_ingressViews ? static_cast<bool>(viewFlagged[k]) : anyFlaggedThisWindow);
        }
    }

    if (anyFlaggedThisWindow)
    {
        ++g_alertCount;
    }

    // paper 2: สุ่ม exemption ให้ spell ใหม่ (holdout ปิด = ไม่ทำอะไร ไม่ใช้ RNG)
    g_policy->CommitWindow(g_windowIdx);
    ++g_windowIdx;

    // ข้อ 4: ปรับ λ เฉพาะ closedloop เท่านั้น เงื่อนไขอื่น λ คงที่ตลอดการรัน
    // วงป้อนกลับทำงานกับ closedloop และ twolevel_cl (วิธีที่เสนอฉบับเต็ม)
    // ส่วน twolevel เฉยๆ ตั้งใจให้ λ คงที่ เพื่อเป็น Ablation ที่แยกผลของ
    // "ตัวตรวจจับสองระดับ" ออกจากผลของ "วงป้อนกลับ" ให้เห็นทีละตัว
    if (g_defense == "closedloop" || g_defense == "twolevel_cl" || g_defense == "twolevel_thr")
    {
        if (anyFlaggedThisWindow)
        {
            double newLambda = std::min(g_lambdaMax, g_policy->GetLambda() + g_lambdaStep);
            g_policy->SetLambda(newLambda);
            g_noAttackStreak = 0;
        }
        else
        {
            ++g_noAttackStreak;
            if (g_noAttackStreak >= g_lambdaRelease)
            {
                double newLambda = std::max(0.0, g_policy->GetLambda() - g_lambdaStep);
                g_policy->SetLambda(newLambda);
                g_noAttackStreak = 0; // รีเซ็ตตัวนับหลังคลาย λ หนึ่งขั้น (กลไก "หายเอง" ของ False Positive)
            }
        }
    }

    // ข้อ 5: บันทึกเวลาตรวจพบครั้งแรก / ทิ้งแพ็กเก็ตจริงครั้งแรก (ค่าเริ่มต้น -1 ถ้าไม่เคยเกิด)
    if (g_firstDetectTime < 0.0 && anyTruePositiveThisWindow)
    {
        g_firstDetectTime = now;
    }
    if (g_firstMitigateTime < 0.0 && g_policy->GetDropCount() > 0)
    {
        g_firstMitigateTime = now;
    }

    // ข้อ 6: append ทุกแถวลง feature CSV (สัญญากับ tools/train_ids_model.py ดู §5.2)
    if (g_featureCsvEnabled)
    {
        // round 13: with --actDelay>0 the scores belong to the delayed vector, so the (undelayed) rows get -1
        for (size_t i = 0; i < windowsNow.size(); ++i)
        {
            WriteFeatureRow(windowsNow[i],
                            treat,
                            lambdaDuring,
                            stageDuring,
                            (g_extendedCsv && g_actDelay == 0) ? scores[i] : -1.0);
        }
    }
    g_stageNextWindow = g_reactive ? g_reactive->GetStage() : 0;
}

// paper 2: ห้ามต่อท้ายแถวแบบขยายลงไฟล์แบบเดิม หรือกลับกัน ตรวจตั้งแต่ก่อนจำลองเพื่อไม่ให้
// เสียรันทั้งรัน เทียบเฉพาะ "ความเป็นแบบขยาย" ของ header ไม่เทียบทั้งบรรทัด เพราะ summary
// ของ Stage B ที่ commit ไว้มี header รุ่นก่อนคอลัมน์ evade_* ซึ่งพฤติกรรมเดิมยอมให้ต่อท้าย
bool
HeaderModeMatches(const std::string& path, const std::string& extMarker)
{
    std::ifstream in(path.c_str());
    if (!in.good())
    {
        return true; // ไฟล์ใหม่
    }
    std::string first;
    std::getline(in, first);
    const bool fileIsExt = first.find(extMarker) != std::string::npos;
    if (fileIsExt != g_extendedCsv)
    {
        std::cerr << "lab7_closed_loop_ids: " << path << " มี header แบบ"
                  << (fileIsExt ? "ขยาย (paper 2)" : "เดิม (paper 1)") << " แต่รันนี้ --extendedCsv="
                  << (g_extendedCsv ? 1 : 0) << " ใช้ไฟล์ใหม่แทน" << std::endl;
        return false;
    }
    return true;
}

// round 7: summary แบบ round7Csv มีคอลัมน์ท้ายเพิ่ม ห้ามต่อท้ายไฟล์ที่ไม่มีคอลัมน์เหล่านี้ หรือกลับกัน
// (เช็กแบบเดียวกับ HeaderModeMatches แต่เทียบ marker ของ round 7 กับ --round7Csv)
bool
Round7HeaderMatches(const std::string& path, bool round7Csv)
{
    std::ifstream in(path.c_str());
    if (!in.good())
    {
        return true; // ไฟล์ใหม่
    }
    std::string first;
    std::getline(in, first);
    // round 7 (R7-6): คอลัมน์ server_qdisc ต่อท้ายสุด ไฟล์ round 7 ที่เขียนก่อนเพิ่มคอลัมน์นี้ (มี marker เดิม
    // แต่ไม่มี server_qdisc) ต้องถูกปฏิเสธเสมอ ไม่ว่ารันนี้จะเปิด --round7Csv หรือไม่ ไม่งั้นแถวใหม่จะยาวกว่า header
    const bool hasR7Marker = first.find(",legit_drops_by_queue,") != std::string::npos;
    const bool hasServerQdisc = first.find(",server_qdisc") != std::string::npos;
    if (hasR7Marker && !hasServerQdisc)
    {
        std::cerr << "lab7_closed_loop_ids: " << path
                  << " เป็นไฟล์ round 7 รุ่นเก่า (ไม่มีคอลัมน์ server_qdisc) ใช้ไฟล์ใหม่แทน" << std::endl;
        return false;
    }
    const bool fileIsR7 = hasR7Marker;
    if (fileIsR7 != round7Csv)
    {
        std::cerr << "lab7_closed_loop_ids: " << path << " "
                  << (fileIsR7 ? "มีคอลัมน์ round 7" : "ไม่มีคอลัมน์ round 7") << " แต่รันนี้ --round7Csv="
                  << (round7Csv ? 1 : 0) << " ใช้ไฟล์ใหม่แทน" << std::endl;
        return false;
    }
    return true;
}

int
main(int argc, char* argv[])
{
    uint32_t numAttackers = 3;
    uint32_t numClients = 3;
    uint32_t numBackground = 4;
    std::string attackRate = "10Mbps";
    std::string coreRate = "20Mbps";
    // legitRate = โหลดต่อผู้ใช้สุจริตหนึ่งคน ใช้เป็นตัวคูณสเกลบนอัตราในตาราง kServices
    // (ดูจุดที่สร้าง OnOffApplication) ค่าเริ่มต้นเท่ากับ kNominalLegitRate จึงได้ตัวคูณ 1.0
    std::string legitRate = "2Mbps";
    double simTime = 40.0; // ค่าเริ่มต้นใหม่: การโจมตีหยุดที่ 18s แต่คิวคอขวดต้องใช้เวลาระบายอีกหลายวินาที
                            // 20s (ค่าเดิมของ lab6) วัดการฟื้นตัวไม่ได้เลย
    bool enablePcap = false;
    std::string csvPrefix = "";
    double startJitter = 0.5;

    std::string defense = "none";
    double lambda = 0.5;
    double lambdaStep = 0.25;
    uint32_t lambdaRelease = 3;
    double lambdaMax = 1.0;
    std::string modelFile = "";
    std::string featureCsvPath = "";
    double idsWindow = 1.0;
    uint32_t subWindows = 10;

    // เทคนิคหลบของผู้โจมตี (Stage C Round 2) ค่าเริ่มต้นปิดทั้งหมด = พฤติกรรมเดิมของ Stage B
    bool evadeSize = false;
    bool evadePort = false;
    bool evadeShape = false;
    bool legitSizeMix = false;  // round 13
    bool attackSizeMix = false; // round 13

    // paper 2 (spec §2, §4) ค่าเริ่มต้นทุกตัว = paper 1
    std::string legitTransport = "udp";
    uint32_t tcpSegmentSize = 1200;
    double tcpMinRto = 1.0;
    std::string attackerMode = "static";
    uint32_t attackerPool = 2;
    uint32_t reactDelay = 1;
    // K0 = 1: window ฐานต้องมาก่อนการทิ้งใดๆ เพราะตรวจพบที่ t=11 แล้ว flag มีผลระหว่าง (11,12]
    // ถ้า K0 = 2 window ที่ 2 ของฐานจะปนช่วงที่เริ่มโดนทิ้งแล้ว ทำให้ baseline ต่ำเกินจริง
    uint32_t reactBaseline = 1;
    double reactDelta = 0.3;
    uint32_t reactK = 2;
    int32_t attackerForceStage = -1;
    double holdoutEps = 0.0;
    uint32_t holdoutSpell = 5;
    uint32_t holdoutMaxConcurrent = 1;

    // round 3 (รีวิวเวอร์ขอ baseline รวมที่สมจริงขึ้น) ค่าเริ่มต้น = พฤติกรรมเดิม
    std::string decisionKey = "srcport";
    std::string rlRate = "18Mbps";
    uint32_t rlBurst = 15000;
    double ppsLevel2 = 1000.0;
    double ppsLevel2Low = 515.0;
    bool round3Csv = false;
    double tauLow = -1.0;                  // < 0 = ใช้ threshold_low จากไฟล์โมเดล
    double pulseOn = 0.0;                  // 0 = ผู้โจมตีอัตราคงที่เดิม
    double pulseOff = 0.0;
    std::string queueMaxSize = "1000p";    // ขนาดคิวคอขวดเดิม

    // round 7 (panel รอบ 6) ค่าเริ่มต้นทุกตัว = พฤติกรรมเดิมทุกไบต์
    std::string innerQdisc = "fifo";
    std::string fqMaxSize = ""; // round 15: FqCoDel MaxSize (e.g. 250p); "" = ns-3 default
    std::string hlRate = "1Mbps";
    uint32_t hlBurst = 15000;
    bool hlTriggered = false;
    std::string level2Feature = "pkt_rate";
    double bpsLevel2 = 876054.0;
    double bpsLevel2Low = 451168.0;
    std::string portSplit = "equal";
    std::string serverRate = "100Mbps";
    bool profile = false;
    bool round7Csv = false;
    uint32_t fqFlows = 1024; // round 9: จำนวน bucket ของ FqCoDel (fq, fq_host); 1024 = ค่า default ของ ns-3
    std::string serverQdisc = "none"; // round 7 (R7-6): none = ไม่แตะ qdisc ของลิงก์ Server1 เลย
    uint32_t accessRouters = 0;       // round 20: 0 = dumbbell เดิม (ไม่สร้างโหนดเพิ่ม)
    std::string accessRate = "100Mbps";
    std::string accessDelays = "2,10,25,50";
    bool ingressViews = false;        // campaign 21: per-ingress views (detector/trigger/rule per access router)
    double viewThreshold = -1.0;      // campaign 21: -1 = use --threshold
    uint32_t telemetrySample = 1;     // campaign 22: 1:N packet sampling for the IDS (1 = off)
    std::string flowspecAction = "discard"; // campaign 22: discard|rate
    std::string flowspecScope = "view";     // campaign 23: view|global
    std::string flowspecRate = "0bps";      // campaign 22: rate of the FlowSpec rate action
    std::string accessWeights;        // campaign 22: weights of users/background over the access routers
    std::string attackAccessWeights;  // campaign 22: weights of attackers over the access routers
    std::string viewThresholds;       // campaign 22: per-view trigger levels (pps)

    CommandLine cmd;
    cmd.AddValue("numAttackers", "Number of Attacker Nodes (จำนวนโหนดโจมตี)", numAttackers);
    cmd.AddValue("numClients", "Number of Legitimate Clients (จำนวนโหนดปกติ)", numClients);
    cmd.AddValue("numBackground", "Number of background-traffic nodes (จำนวนโหนดทราฟฟิกพื้นหลัง)",
                 numBackground);
    cmd.AddValue("attackRate", "Traffic rate for attackers (อัตราการส่งข้อมูลการโจมตี)", attackRate);
    cmd.AddValue("coreRate", "Bandwidth of the Router->SiteRouter bottleneck link (แบนด์วิดท์คอขวด)",
                 coreRate);
    cmd.AddValue("legitRate",
                 "Load per legitimate user; scales the kServices rates by this value over "
                 "kNominalLegitRate, so the default is a 1.0 multiplier (โหลดต่อผู้ใช้สุจริตหนึ่งคน "
                 "ใช้เป็นตัวคูณสเกลบนอัตราในตาราง kServices ค่าเริ่มต้นได้ตัวคูณ 1.0)",
                 legitRate);
    cmd.AddValue("simTime", "Simulation time in seconds (เวลาในการจำลอง)", simTime);
    cmd.AddValue("enablePcap", "Enable PCAP tracing (เปิดใช้งานการดักจับแพ็กเก็ต)", enablePcap);
    cmd.AddValue("threshold", "IDS/ThresholdDetector threshold in packets/sec (เกณฑ์แจ้งเตือนของ IDS)",
                 g_attackThreshold);
    cmd.AddValue("scenario", "Scenario label written into the CSV (ชื่อสถานการณ์ในไฟล์ผล)", g_scenario);
    cmd.AddValue("csvPrefix", "Prefix for result CSV files; empty = no CSV (คำนำหน้าไฟล์ผลลัพธ์)",
                 csvPrefix);
    cmd.AddValue("sampleInterval", "Time-series sampling period in seconds (คาบการสุ่มตัวอย่าง)",
                 g_sampleInterval);
    cmd.AddValue("startJitter",
                 "Random spread of legitimate/background start times in seconds (การกระจายเวลาเริ่ม)",
                 startJitter);
    cmd.AddValue("defense",
                 "Defense condition: none|threshold|aggregate|ml|closedloop|twolevel|twolevel_cl|oracle|"
                 "aggregate_rl|fq|twolevel_thr|aggregate_sig|hashlimit|flowspec|fq_host|codel|fq_noaqm|portacl "
                 "(เงื่อนไขการป้องกัน; aggregate = B1 แบบ Stage A นับ pps รวมทั้งเราเตอร์; "
                 "twolevel = ตรวจจับสองระดับ + λ คงที่ (Ablation); "
                 "twolevel_cl = วิธีที่เสนอฉบับเต็ม = ตรวจจับสองระดับ + วงป้อนกลับ λ)",
                 defense);
    cmd.AddValue("lambda", "Initial mitigation aggressiveness lambda in [0,1] (ค่าเริ่มต้นของ λ)", lambda);
    cmd.AddValue("lambdaStep", "Lambda step size for closedloop (ขนาดก้าวของ λ)", lambdaStep);
    cmd.AddValue("lambdaRelease",
                 "Consecutive clean windows before lambda decays one step (จำนวนหน้าต่างก่อนคลาย λ)",
                 lambdaRelease);
    cmd.AddValue("lambdaMax", "Upper bound of lambda (ค่าสูงสุดของ λ)", lambdaMax);
    cmd.AddValue("modelFile", "Path to the tree-ensemble model spec file (พาธไฟล์สเปกโมเดล)", modelFile);
    cmd.AddValue("featureCsv", "Path to append per-window feature rows; empty = disabled (ไฟล์ feature CSV)",
                 featureCsvPath);
    cmd.AddValue("idsWindow", "IDS feature window length in seconds (ความยาวหน้าต่างของ IDS)", idsWindow);
    cmd.AddValue("evadeSize",
                 "Attacker samples packet size from the real service mix instead of a fixed 1024 "
                 "(หลบด้วยการปลอมขนาดแพ็กเก็ต -> โจมตี feature mean_pkt_size)",
                 evadeSize);
    cmd.AddValue("evadePort",
                 "Attacker spreads across all three service ports instead of only 8080 "
                 "(หลบด้วยการกระจายพอร์ต -> โจมตี feature dst_port_entropy)",
                 evadePort);
    cmd.AddValue("evadeShape",
                 "Attacker uses Pareto on/off like a real user instead of a constant rate "
                 "(หลบด้วยการปั้นรูปทราฟฟิก -> โจมตี iat_cv/burstiness; เป็นเทคนิคเดียวที่มีราคา)",
                 evadeShape);
    cmd.AddValue("legitSizeMix",
                 "round 13: each legitimate client draws its own packet size, uniform integer in [200,1400] B "
                 "(stream 7101); default 0 = per-service size",
                 legitSizeMix);
    cmd.AddValue("attackSizeMix",
                 "round 13: each attacker host draws one packet size, uniform integer in [200,1400] B "
                 "(stream 7102); an evasion flag, rejected with --evadeSize",
                 attackSizeMix);
    cmd.AddValue("actDelay",
                 "round 13: the mitigation decision made from IDS window k takes effect N windows later; 0 = off",
                 g_actDelay);
    cmd.AddValue("remoteDelay",
                 "campaign 27: with --flowspecScope=global, each per-router rule acts at its own ingress at once and at "
                 "the other ingresses N windows later; 0 = off",
                 g_remoteDelay);
    cmd.AddValue("flowspecHold",
                 "round 13: --defense=flowspec keeps its last rule this many windows after the trigger stops; 0 = off",
                 g_flowspecHold);
    cmd.AddValue("subWindows", "Number of sub-windows per IDS window, used for burstiness (จำนวนหน้าต่างย่อย)",
                 subWindows);
    cmd.AddValue("legitTransport", "paper 2: udp|tcp for the port 80/443 users (ทรานสปอร์ตของผู้ใช้จริง)",
                 legitTransport);
    cmd.AddValue("tcpSegmentSize", "paper 2: ns3::TcpSocket::SegmentSize when tcp", tcpSegmentSize);
    cmd.AddValue("tcpMinRto", "paper 2: ns3::TcpSocketBase::MinRto in seconds when tcp", tcpMinRto);
    cmd.AddValue("attackerMode", "paper 2: static|reactive (ผู้โจมตีที่ปรับตัว)", attackerMode);
    cmd.AddValue("attackerPool", "paper 2: attacker pool = numAttackers x this", attackerPool);
    cmd.AddValue("reactDelay", "paper 2: perception delay D in windows", reactDelay);
    cmd.AddValue("reactBaseline",
                 "paper 2: baseline windows K0 (default 1: baseline ต้องมาก่อน flag ตัวแรกมีผลที่ (11,12])",
                 reactBaseline);
    cmd.AddValue("reactDelta", "paper 2: escalate when fraction < (1-delta) x baseline", reactDelta);
    cmd.AddValue("reactK", "paper 2: consecutive low windows K before escalating", reactK);
    cmd.AddValue("attackerForceStage", "paper 2: >=0 pins the reactive attacker to this stage", attackerForceStage);
    cmd.AddValue("attackStart", "Attack start time in seconds (เวลาเริ่มโจมตี)", g_attackStartSec);
    cmd.AddValue("attackStop", "Attack stop time in seconds (เวลาหยุดโจมตี)", g_attackStopSec);
    cmd.AddValue("attackJitter",
                 "Per-attacker start jitter, uniform in [0, jitter] seconds added to attackStart; 0 = all start "
                 "together (ผู้โจมตีแต่ละตัวเริ่มช้าแบบสุ่มสม่ำเสมอ 0 = เริ่มพร้อมกัน)",
                 g_attackJitterSec);
    cmd.AddValue("holdoutEps", "paper 2: exploration holdout probability per flag spell (0 = off)", holdoutEps);
    cmd.AddValue("holdoutSpell", "paper 2: windows a source stays exempt (H)", holdoutSpell);
    cmd.AddValue("holdoutMaxConcurrent", "paper 2: max sources exempt at once", holdoutMaxConcurrent);
    cmd.AddValue("extendedCsv", "paper 2: write the extra CSV columns", g_extendedCsv);
    cmd.AddValue("decisionKey",
                 "round 3: srcport|srcip decision key of the extractor (คีย์ตัดสินใจ: srcport = ค่าเดิม, "
                 "srcip = รวมทุกพอร์ตของ IP ต้นทางเดียวกัน)",
                 decisionKey);
    cmd.AddValue("rlRate", "round 3: aggregate_rl token-bucket rate (อัตราของตัวจำกัดอัตรารวม)", rlRate);
    cmd.AddValue("rlBurst", "round 3: aggregate_rl token-bucket burst in bytes (ขนาด burst เป็นไบต์)", rlBurst);
    cmd.AddValue("ppsLevel2", "round 3: twolevel_thr per-source pkt_rate threshold normally (เกณฑ์ปกติ)",
                 ppsLevel2);
    cmd.AddValue("ppsLevel2Low",
                 "round 3: twolevel_thr per-source pkt_rate threshold while the trigger fires (เกณฑ์ที่ลดลง)",
                 ppsLevel2Low);
    cmd.AddValue("round3Csv",
                 "round 3: append summary columns bg_drops_by_mitigation,decision_key (คอลัมน์ท้าย summary)",
                 round3Csv);
    cmd.AddValue("tauLow",
                 "round 3: override tau_low of the model file for twolevel|twolevel_cl; <0 = use the file value "
                 "(แทนที่ threshold_low ของโมเดล)",
                 tauLow);
    cmd.AddValue("pulseOn",
                 "round 3: pulse-wave attacker ON seconds; pulse mode needs both --pulseOn>0 and --pulseOff>0 "
                 "(ผู้โจมตีแบบเปิด/ปิดเป็นจังหวะ)",
                 pulseOn);
    cmd.AddValue("pulseOff", "round 3: pulse-wave attacker OFF seconds (see --pulseOn)", pulseOff);
    cmd.AddValue("queueMaxSize",
                 "round 3: MaxSize of the bottleneck MitigationQueueDisc, e.g. 1000p; ignored for --defense=fq "
                 "(ขนาดคิวคอขวด)",
                 queueMaxSize);
    cmd.AddValue("fqMaxSize",
                 "round 15: MaxSize of every FqCoDel (--defense=fq|fq_host|fq_noaqm, or the child of "
                 "--innerQdisc=fqcodel|fqhost) in packets, e.g. 250p; empty = ns-3 default",
                 fqMaxSize);
    cmd.AddValue("innerQdisc",
                 "round 7: fifo|fqcodel|fqhost; fqcodel = detector policy then an FqCoDel child, for ml|closedloop|"
                 "twolevel|twolevel_cl|twolevel_thr|flowspec; fqhost = same child hashing on source host "
                 "(คิวภายในหลัง policy ของ detector)",
                 innerQdisc);
    cmd.AddValue("hlRate", "round 7: hashlimit per-source token-bucket rate (อัตราต่อ source IP)", hlRate);
    cmd.AddValue("hlBurst", "round 7: hashlimit per-source burst in bytes (burst ต่อ source IP)", hlBurst);
    cmd.AddValue("hlTriggered",
                 "round 7: hashlimit only active while the aggregate trigger fires; 0 = always on "
                 "(เปิดเฉพาะเมื่อ trigger รวมยิง)",
                 hlTriggered);
    cmd.AddValue("level2Feature",
                 "round 7: pkt_rate|byte_rate level-2 feature of twolevel_thr (feature ระดับ 2)",
                 level2Feature);
    cmd.AddValue("bpsLevel2", "round 7: twolevel_thr byte_rate threshold normally, bytes/s (เกณฑ์ปกติ)",
                 bpsLevel2);
    cmd.AddValue("bpsLevel2Low",
                 "round 7: twolevel_thr byte_rate threshold while the trigger fires, bytes/s (เกณฑ์ที่ลดลง)",
                 bpsLevel2Low);
    cmd.AddValue("portSplit",
                 "round 7: equal|proportional split of the attacker rate across ports with --evadePort "
                 "(การแบ่งอัตราข้ามพอร์ต; proportional = ตามอัตรา ON ของ kServices)",
                 portSplit);
    cmd.AddValue("serverRate", "round 7: SiteRouter->Server1 link rate, the victim capacity (ความจุเหยื่อ)",
                 serverRate);
    cmd.AddValue("profile",
                 "round 7: measure keys per window and scoring time (วัดจำนวน key และเวลาให้คะแนน)",
                 profile);
    cmd.AddValue("round7Csv",
                 "round 7: force round-3 columns and append the round-7 summary columns "
                 "(คอลัมน์ท้าย summary ของ round 7)",
                 round7Csv);
    cmd.AddValue("serverQdisc",
                 "round 7 (R7-6): none|fq|fqhost queue disc on the SiteRouter->Server1 link; none leaves the "
                 "default untouched (คิวบนลิงก์ไป Server1 ซึ่งเป็นคอขวดจริงเมื่อ --serverRate ต่ำ)",
                 serverQdisc);
    cmd.AddValue("accessRouters",
                 "round 20: K > 0 puts K access routers between the hosts and the edge router (host i of each class "
                 "attaches to access router i mod K); 0 = the original dumbbell, output byte-identical "
                 "(จำนวน access router)",
                 accessRouters);
    cmd.AddValue("accessRate", "round 20: DataRate of each access router -> edge router link", accessRate);
    cmd.AddValue("accessDelays",
                 "round 20: comma list of one-way delays in ms of the access -> edge links, one per access router "
                 "(needed only when --accessRouters > 0)",
                 accessDelays);
    cmd.AddValue("ingressViews",
                 "campaign 21: 1 = one detector, aggregate trigger and FlowSpec rule per access router, each seeing only "
                 "its own hosts (needs --accessRouters >= 1; --defense none|fq_host|flowspec|twolevel_thr); 0 = off, unchanged",
                 ingressViews);
    cmd.AddValue("viewThreshold",
                 "campaign 21: aggregate pkt/s trigger threshold of each view; -1 = use --threshold",
                 viewThreshold);
    cmd.AddValue("telemetrySample",
                 "campaign 22: IDS sees 1 packet in N (random, as sFlow) and scales counts and bytes by N; 1 = off, unchanged "
                 "(the mitigation data plane is not sampled)",
                 telemetrySample);
    cmd.AddValue("flowspecAction",
                 "campaign 22: discard|rate; rate = matched packets are admitted at --flowspecRate (token bucket) "
                 "instead of dropped (needs --defense=flowspec)",
                 flowspecAction);
    cmd.AddValue("flowspecScope",
                 "campaign 23: view|global; global = with --ingressViews=1 each view's rule is installed at every "
                 "access router (network-wide FlowSpec), view = only at its own (unchanged)",
                 flowspecScope);
    cmd.AddValue("flowspecRate",
                 "campaign 22: DataRate of --flowspecAction=rate (0bps = discard everything matched)",
                 flowspecRate);
    cmd.AddValue("accessWeights",
                 "campaign 22: comma list of K positive integer weights; users and background hosts attach to the "
                 "access routers by smooth weighted round-robin (needs --accessRouters=K); empty = i mod K",
                 accessWeights);
    cmd.AddValue("attackAccessWeights",
                 "campaign 22: like --accessWeights but for the attacker nodes",
                 attackAccessWeights);
    cmd.AddValue("viewThresholds",
                 "campaign 22: comma list of K per-view trigger levels (pkt/s), overrides --viewThreshold per view "
                 "(needs --ingressViews=1)",
                 viewThresholds);
    cmd.AddValue("viewLog",
                 "campaign 21: print one '[view] t= k= pkts_per_s= trig=' stdout line per window per view "
                 "(with --ingressViews=0 one line for the whole router)",
                 g_viewLog);
    cmd.AddValue("flowspecDelay",
                 "round 12: --defense=flowspec installs its rule only after the trigger has fired this many windows in a row",
                 g_flowspecDelayWindows);
    cmd.AddValue("flowspecAnyPort",
                 "round 10: --defense=flowspec builds its length rule over all service ports and matches any port",
                 g_flowspecAnyPort);
    cmd.AddValue("fqFlows",
                 "round 9: ns3::FqCoDelQueueDisc::Flows for --defense=fq|fq_host and (round 16) the child FqCoDel of --innerQdisc=fqcodel|fqhost; 1024 = ns-3 default (จำนวน bucket)",
                 fqFlows);
    cmd.Parse(argc, argv);

    g_seed = static_cast<uint32_t>(RngSeedManager::GetRun());
    g_defense = defense;

    // B0 ไม่มีตัวตรวจจับ จึงไม่มีใครถูกตราหน้าและ lambda ไม่มีผลใดๆ แต่ถ้าปล่อยให้บันทึก
    // ค่าเริ่มต้น 0.5 ลงคอลัมน์ lambda_init การจัดกลุ่มด้วย --group-by scenario,defense,lambda_init
    // จะเห็น B0 ไปกองอยู่ที่ lambda=0.5 ราวกับว่ามีมาตรการตอบโต้ระดับนั้น ซึ่งอ่านผิดได้ง่าย
    // บังคับเป็น 0 เพื่อให้ไฟล์ผลสะท้อนความจริงว่าเงื่อนไขนี้ไม่มีมาตรการเลย
    // round 7: hashlimit/fq_host/codel/fq_noaqm ก็ไม่มี λ (limiter/คิวทำงานเอง)
    if (defense == "none" || defense == "fq" || defense == "hashlimit" || defense == "fq_host" ||
        defense == "codel" || defense == "fq_noaqm" || defense == "portacl") // fq = ไม่มีตัวตรวจจับเช่นเดียวกับ none
    {
        lambda = 0.0;
    }
    g_lambdaInit = lambda;
    g_lambdaStep = lambdaStep;
    g_lambdaRelease = lambdaRelease;
    g_lambdaMax = lambdaMax;

    // ตรวจความถูกต้องของ --defense ก่อนสร้างโหนดใดๆ: ค่าไม่รู้จัก หรือ ml/closedloop
    // ที่ไม่มี modelFile อ่านได้ ต้องพิมพ์ข้อความชัดเจนแล้ว exit ไม่ใช่รันเงียบๆ โดยไม่มี
    // ตัวตรวจจับ ซึ่งจะทำให้ผลการทดลองผิดแบบไม่มีอาการ
    if (defense != "none" && defense != "threshold" && defense != "aggregate" && defense != "ml" &&
        defense != "closedloop" && defense != "twolevel" && defense != "twolevel_cl" &&
        defense != "oracle" && defense != "aggregate_rl" && defense != "fq" &&
        defense != "twolevel_thr" && defense != "aggregate_sig" && defense != "hashlimit" &&
        defense != "flowspec" && defense != "fq_host" && defense != "codel" && defense != "fq_noaqm" &&
        defense != "portacl")
    {
        std::cerr << "lab7_closed_loop_ids: --defense ไม่รู้จัก: \"" << defense << "\" "
                  << "(ต้องเป็นหนึ่งใน none|threshold|aggregate|ml|closedloop|twolevel|twolevel_cl|oracle|"
                     "aggregate_rl|fq|twolevel_thr|aggregate_sig|hashlimit|flowspec|fq_host|codel|fq_noaqm|portacl)"
                  << std::endl;
        return 1;
    }
    // round 3: ตรวจ flag ใหม่ (ค่าเริ่มต้นไม่กระทบเส้นทางเดิม)
    if (decisionKey != "srcport" && decisionKey != "srcip")
    {
        std::cerr << "lab7_closed_loop_ids: --decisionKey ต้องเป็น srcport|srcip (ได้ \"" << decisionKey
                  << "\")" << std::endl;
        return 1;
    }
    if (defense == "aggregate_rl" && (rlBurst == 0 || DataRate(rlRate).GetBitRate() == 0))
    {
        std::cerr << "lab7_closed_loop_ids: --defense=aggregate_rl ต้องมี --rlRate > 0 และ --rlBurst > 0"
                  << std::endl;
        return 1;
    }
    if (defense == "twolevel_thr" && (ppsLevel2Low <= 0.0 || ppsLevel2Low > ppsLevel2))
    {
        std::cerr << "lab7_closed_loop_ids: --defense=twolevel_thr ต้องได้ 0 < --ppsLevel2Low <= --ppsLevel2"
                  << std::endl;
        return 1;
    }
    if ((defense == "ml" || defense == "closedloop" || defense == "twolevel" ||
         defense == "twolevel_cl") && modelFile.empty())
    {
        std::cerr << "lab7_closed_loop_ids: --defense=" << defense
                  << " ต้องระบุ --modelFile ด้วย (Model file is required for ml/closedloop)" << std::endl;
        return 1;
    }
    // --legitRate เป็นตัวตั้งของตัวคูณสเกลโหลดสุจริต (ดูจุดที่สร้าง OnOffApplication)
    // ถ้าเป็นศูนย์ ทุก client จะได้ DataRate 0 แล้ว OnOffApplication คิด nextTime = bits/0
    // ได้ +inf ซึ่งกลายเป็น Time 0 จึงวนส่งที่เวลาเดิมไม่รู้จบโดยเวลาจำลองไม่เดินเลย
    // จากภายนอกเห็นเป็นโปรแกรมค้างกิน CPU เต็มโดยไม่มีข้อความใดๆ ต้องจับตั้งแต่ตรงนี้
    if (DataRate(legitRate).GetBitRate() == 0)
    {
        std::cerr << "lab7_closed_loop_ids: --legitRate ต้องมากกว่าศูนย์ (ได้ \"" << legitRate
                  << "\") มิฉะนั้นการจำลองจะวนไม่รู้จบโดยเวลาจำลองไม่เดิน "
                  << "(--legitRate must be greater than zero)" << std::endl;
        return 1;
    }

    // ---- paper 2: ตรวจค่าของ flag ใหม่ (Review Focus 3) ----
    auto reject = [](const std::string& msg) {
        std::cerr << "lab7_closed_loop_ids: " << msg << std::endl;
        return 1;
    };
    if (legitTransport != "udp" && legitTransport != "tcp")
    {
        return reject("--legitTransport ต้องเป็น udp|tcp");
    }
    if (attackerMode != "static" && attackerMode != "reactive")
    {
        return reject("--attackerMode ต้องเป็น static|reactive");
    }
    const bool reactive = (attackerMode == "reactive");
    if (reactive && (evadeSize || evadePort || evadeShape || attackSizeMix))
    {
        return reject("--attackerMode=reactive มีบันไดกลยุทธ์ของตัวเอง ใช้ร่วมกับ --evade* หรือ --attackSizeMix ไม่ได้");
    }
    if (attackSizeMix && evadeSize)
    {
        return reject("--attackSizeMix และ --evadeSize กำหนดขนาดแพ็กเก็ตทั้งคู่ ใช้ร่วมกันไม่ได้");
    }
    if (g_actDelay > 0 && reactive)
    {
        return reject("--actDelay>0 ใช้ร่วมกับ --attackerMode=reactive ไม่ได้");
    }
    // เช็ก attackStart < simTime เฉพาะเมื่อผู้ใช้ส่ง --attackStart เอง เพราะ paper 1 รัน
    // --simTime สั้นกว่าค่า default 10 s ได้ (การโจมตีแค่ไม่เริ่ม) เช่น test_legit_rate_scaling.sh
    // ที่ simTime=8 ถ้าปฏิเสธด้วยค่า default จะเปลี่ยนพฤติกรรมของ paper 1
    bool attackStartGiven = false;
    for (int i = 1; i < argc; ++i)
    {
        const std::string a(argv[i]);
        attackStartGiven = attackStartGiven || a.rfind("--attackStart=", 0) == 0;
    }
    if (!(g_attackStartSec >= 0.0 && g_attackStartSec < g_attackStopSec &&
          (!attackStartGiven || g_attackStartSec < simTime)))
    {
        return reject("ต้องได้ 0 <= --attackStart < --attackStop และ --attackStart < --simTime");
    }
    if (holdoutEps < 0.0 || holdoutEps > 1.0)
    {
        return reject("--holdoutEps ต้องอยู่ใน [0,1]");
    }
    if (holdoutEps > 0.0 && (holdoutSpell == 0 || holdoutMaxConcurrent == 0))
    {
        return reject("--holdoutSpell และ --holdoutMaxConcurrent ต้องมากกว่า 0 เมื่อเปิด holdout");
    }
    // round 7: จำกัด 250 ที่จำนวนโหนดผู้โจมตีจริง (static = numAttackers เอง) เพื่อให้ 200 ผู้โจมตี (ood8) รันได้
    // ส่วน reactive ยังคิด numAttackers x attackerPool เหมือนเดิม จึงไม่ปฏิเสธรันที่เคยผ่านมาก่อน
    // round 15: static attackers may exceed 250 (up to 2000); above 250 each host gets a /30 inside 10.3.0.0/16
    if (attackerPool == 0 || (reactive ? numAttackers * attackerPool > 250 : numAttackers > 2000))
    {
        return reject("--attackerPool ต้อง >= 1, reactive: numAttackers x attackerPool <= 250, static: numAttackers <= 2000");
    }
    if (attackerForceStage < -1 || attackerForceStage > 2)
    {
        return reject("--attackerForceStage ต้องอยู่ใน -1..2");
    }
    if (reactDelta <= 0.0 || reactDelta >= 1.0 || reactK == 0 || reactBaseline == 0)
    {
        return reject("ต้องได้ 0 < --reactDelta < 1, --reactK >= 1 และ --reactBaseline >= 1");
    }
    // round 3: ตรวจ --tauLow / --pulseOn / --pulseOff / --queueMaxSize (ค่าเริ่มต้นไม่กระทบเส้นทางเดิม)
    if (tauLow >= 0.0 && defense != "twolevel" && defense != "twolevel_cl")
    {
        return reject("--tauLow ใช้ได้เฉพาะ --defense=twolevel|twolevel_cl");
    }
    if (pulseOn < 0.0 || pulseOff < 0.0 || ((pulseOn > 0.0) != (pulseOff > 0.0)))
    {
        return reject("--pulseOn และ --pulseOff ต้องไม่ติดลบ และต้องมากกว่า 0 พร้อมกันทั้งคู่ (หรือเป็น 0 ทั้งคู่)");
    }
    const bool pulseMode = (pulseOn > 0.0 && pulseOff > 0.0);
    if (pulseMode && (evadeSize || evadePort || evadeShape || attackSizeMix || reactive))
    {
        return reject("--pulseOn/--pulseOff ใช้ร่วมกับ --evade* หรือ --attackerMode=reactive ไม่ได้");
    }
    if (queueMaxSize != "1000p")
    {
        QueueSize parsedQueueSize;
        try
        {
            parsedQueueSize = QueueSize(queueMaxSize);
        }
        catch (...)
        {
            return reject("--queueMaxSize ไม่ถูกต้อง: \"" + queueMaxSize + "\" (ตัวอย่าง 200p)");
        }
        if (parsedQueueSize.GetUnit() != QueueSizeUnit::PACKETS || parsedQueueSize.GetValue() == 0)
        {
            return reject("--queueMaxSize ต้องเป็นหน่วยแพ็กเก็ตและมากกว่า 0 เช่น 200p (ได้ \"" + queueMaxSize +
                          "\")");
        }
    }
    if (!fqMaxSize.empty())
    {
        QueueSize parsedFqSize;
        try
        {
            parsedFqSize = QueueSize(fqMaxSize);
        }
        catch (...)
        {
            return reject("--fqMaxSize invalid: \"" + fqMaxSize + "\" (example 250p)");
        }
        if (parsedFqSize.GetUnit() != QueueSizeUnit::PACKETS || parsedFqSize.GetValue() == 0)
        {
            return reject("--fqMaxSize must be in packets and > 0, e.g. 250p (got \"" + fqMaxSize + "\")");
        }
    }
    // round 7: ตรวจ flag ใหม่ (ค่าเริ่มต้นไม่กระทบเส้นทางเดิม)
    if (innerQdisc != "fifo" && innerQdisc != "fqcodel" && innerQdisc != "fqhost")
    {
        return reject("--innerQdisc ต้องเป็น fifo|fqcodel|fqhost");
    }
    if ((innerQdisc == "fqcodel" || innerQdisc == "fqhost") && defense != "ml" && defense != "closedloop" &&
        defense != "twolevel" && defense != "twolevel_cl" && defense != "twolevel_thr" && defense != "flowspec" &&
        defense != "portacl")
    {
        return reject("--innerQdisc=fqcodel|fqhost ใช้ได้เฉพาะ "
                      "--defense=ml|closedloop|twolevel|twolevel_cl|twolevel_thr|flowspec|portacl");
    }
    if (portSplit != "equal" && portSplit != "proportional")
    {
        return reject("--portSplit ต้องเป็น equal|proportional");
    }
    if (level2Feature != "pkt_rate" && level2Feature != "byte_rate")
    {
        return reject("--level2Feature ต้องเป็น pkt_rate|byte_rate");
    }
    if (level2Feature == "byte_rate")
    {
        if (defense != "twolevel_thr")
        {
            return reject("--level2Feature=byte_rate ใช้ได้เฉพาะ --defense=twolevel_thr");
        }
        if (bpsLevel2Low <= 0.0 || bpsLevel2Low > bpsLevel2)
        {
            return reject("--level2Feature=byte_rate ต้องได้ 0 < --bpsLevel2Low <= --bpsLevel2");
        }
    }
    if (defense == "aggregate_sig" &&
        (decisionKey != "srcport" || DataRate(rlRate).GetBitRate() == 0 || rlBurst == 0))
    {
        return reject("--defense=aggregate_sig ต้องใช้ --decisionKey=srcport และ --rlRate > 0, --rlBurst > 0");
    }
    if (defense == "flowspec" && decisionKey != "srcport")
    {
        return reject("--defense=flowspec ต้องใช้ --decisionKey=srcport");
    }
    if (g_attackJitterSec < 0.0)
    {
        return reject("--attackJitter ต้อง >= 0");
    }
    if (g_attackJitterSec > 0.0 && attackerMode == "reactive")
    {
        return reject("--attackJitter > 0 ใช้ร่วมกับ --attackerMode=reactive ไม่ได้");
    }
    if (defense == "hashlimit" && (DataRate(hlRate).GetBitRate() == 0 || hlBurst == 0))
    {
        return reject("--defense=hashlimit ต้องมี --hlRate > 0 และ --hlBurst > 0");
    }
    if (DataRate(serverRate).GetBitRate() == 0)
    {
        return reject("--serverRate ต้องมากกว่าศูนย์ (ได้ \"" + serverRate + "\")");
    }
    if (fqFlows == 0)
    {
        return reject("--fqFlows ต้อง > 0");
    }
    if (serverQdisc != "none" && serverQdisc != "fq" && serverQdisc != "fqhost")
    {
        return reject("--serverQdisc ต้องเป็น none|fq|fqhost (ได้ \"" + serverQdisc + "\")");
    }
    std::vector<std::string> accessDelayMs; // round 20: เฉพาะ K > 0
    if (accessRouters > 0)
    {
        if (DataRate(accessRate).GetBitRate() == 0)
        {
            return reject("--accessRate ต้องมากกว่าศูนย์ (ได้ \"" + accessRate + "\")");
        }
        std::istringstream delayStream(accessDelays);
        std::string tok;
        while (std::getline(delayStream, tok, ','))
        {
            char* endp = nullptr;
            const double v = std::strtod(tok.c_str(), &endp);
            if (tok.empty() || endp == tok.c_str() || *endp != '\0' || v < 0.0)
            {
                return reject("--accessDelays ต้องเป็นรายการเลข ms >= 0 คั่นด้วยจุลภาค (ได้ \"" + accessDelays + "\")");
            }
            accessDelayMs.push_back(tok);
        }
        if (accessDelayMs.size() != accessRouters)
        {
            return reject("--accessDelays ต้องมี " + std::to_string(accessRouters) + " ค่า (ได้ " +
                          std::to_string(accessDelayMs.size()) + ")");
        }
    }
    if (ingressViews)
    {
        if (accessRouters == 0)
        {
            return reject("--ingressViews=1 ต้องใช้ร่วมกับ --accessRouters >= 1 (requires --accessRouters >= 1)");
        }
        if (defense != "none" && defense != "fq_host" && defense != "flowspec" && defense != "twolevel_thr")
        {
            return reject("--ingressViews=1 รองรับเฉพาะ --defense=none|fq_host|flowspec|twolevel_thr (ได้ \"" +
                          defense + "\")");
        }
        g_ingressViews = true;
        g_viewCount = accessRouters;
        const double viewT = viewThreshold >= 0.0 ? viewThreshold : static_cast<double>(g_attackThreshold);
        std::cout << "[views] K=" << g_viewCount << " threshold=" << viewT << std::endl;
    }
    // ---- campaign 22 flags ----
    if (telemetrySample < 1)
    {
        return reject("--telemetrySample ต้อง >= 1 (ได้ 0)");
    }
    if (flowspecAction != "discard" && flowspecAction != "rate")
    {
        return reject("--flowspecAction ต้องเป็น discard|rate (ได้ \"" + flowspecAction + "\")");
    }
    if (flowspecScope != "view" && flowspecScope != "global")
    {
        return reject("--flowspecScope must be view|global (got \"" + flowspecScope + "\")");
    }
    if (flowspecScope == "global" && (!ingressViews || defense != "flowspec"))
    {
        return reject("--flowspecScope=global needs --ingressViews=1 and --defense=flowspec");
    }
    if (g_remoteDelay > 0 && flowspecScope != "global")
    {
        return reject("--remoteDelay needs --flowspecScope=global");
    }
    if (flowspecAction == "rate" && defense != "flowspec")
    {
        return reject("--flowspecAction=rate ต้องใช้ร่วมกับ --defense=flowspec (ได้ \"" + defense + "\")");
    }
    const uint64_t flowspecRateBps = DataRate(flowspecRate).GetBitRate();
    auto parseList = [&](const std::string& flag, const std::string& text, bool integers, std::vector<double>& out) {
        std::istringstream st(text);
        std::string tok;
        while (std::getline(st, tok, ','))
        {
            char* endp = nullptr;
            const double v = std::strtod(tok.c_str(), &endp);
            if (tok.empty() || endp == tok.c_str() || *endp != '\0' || v < 0.0 ||
                (integers && (v < 1.0 || v != std::floor(v))))
            {
                return reject(flag + (integers ? " ต้องเป็นรายการจำนวนเต็มบวกคั่นด้วยจุลภาค" : " ต้องเป็นรายการเลข >= 0 คั่นด้วยจุลภาค") +
                              " (ได้ \"" + text + "\")");
            }
            out.push_back(v);
        }
        const uint32_t want = integers ? accessRouters : g_viewCount;
        if (out.size() != want)
        {
            return reject(flag + " ต้องมี " + std::to_string(want) + " ค่า (ได้ " + std::to_string(out.size()) + ")");
        }
        return 0;
    };
    std::vector<double> userWeights;
    std::vector<double> attackWeights;
    std::vector<double> viewThresholdList;
    if (!accessWeights.empty() || !attackAccessWeights.empty())
    {
        if (accessRouters == 0)
        {
            return reject("--accessWeights/--attackAccessWeights ต้องใช้ร่วมกับ --accessRouters >= 1");
        }
        if (!accessWeights.empty())
        {
            if (const int rc = parseList("--accessWeights", accessWeights, true, userWeights))
            {
                return rc;
            }
        }
        if (!attackAccessWeights.empty())
        {
            if (const int rc = parseList("--attackAccessWeights", attackAccessWeights, true, attackWeights))
            {
                return rc;
            }
        }
    }
    if (!viewThresholds.empty())
    {
        if (!ingressViews)
        {
            return reject("--viewThresholds ต้องใช้ร่วมกับ --ingressViews=1");
        }
        if (const int rc = parseList("--viewThresholds", viewThresholds, false, viewThresholdList))
        {
            return rc;
        }
        std::cout << "[views] per-view thresholds=" << viewThresholds << std::endl;
    }
    if (round7Csv)
    {
        round3Csv = true; // round7Csv บังคับคอลัมน์ round 3 ก่อนคอลัมน์ของ round 7
    }
    g_goodputCols = round7Csv; // round 14: คอลัมน์ legit_goodput_mbps เฉพาะแบบ round7Csv
    g_profile = profile;
    const uint32_t numAttackerNodes = reactive ? numAttackers * attackerPool : numAttackers;
    const bool legitTcp = (legitTransport == "tcp");

    if (!featureCsvPath.empty() && !HeaderModeMatches(featureCsvPath, ",treated,"))
    {
        return 1;
    }
    if (!csvPrefix.empty() && (!HeaderModeMatches(csvPrefix + "_summary.csv", ",exempt_attack_pkts,") ||
                               !HeaderModeMatches(csvPrefix + "_timeseries.csv", ",attacker_stage") ||
                               !Round7HeaderMatches(csvPrefix + "_summary.csv", round7Csv)))
    {
        return 1;
    }

    Time::SetResolution(Time::NS);

    NS_LOG_INFO("สร้างโหนด (Creating nodes...)");
    NodeContainer attackerNodes;
    attackerNodes.Create(numAttackerNodes);

    NodeContainer clientNodes;
    clientNodes.Create(numClients);

    NodeContainer backgroundNodes;
    backgroundNodes.Create(numBackground);

    NodeContainer routerNode; // เราเตอร์ขอบ ทำหน้าที่รัน IDS ด้วย
    routerNode.Create(1);

    NodeContainer siteRouterNode; // เราเตอร์อีกฝั่งของคอขวด แยกไปสองเซิร์ฟเวอร์
    siteRouterNode.Create(1);

    NodeContainer serverNodes; // [0] = server1 (เหยื่อ), [1] = server2 (background sink)
    serverNodes.Create(2);

    // round 20: access router สร้างหลังโหนดเดิมทั้งหมด เพื่อให้ node ID เดิมไม่เปลี่ยนแม้ K > 0
    // (accessRouters = 0 ไม่สร้างโหนดใดเลย)
    NodeContainer accessNodes;
    if (accessRouters > 0)
    {
        accessNodes.Create(accessRouters);
    }
    // โหนดที่โฮสต์ลำดับ i ต่อเข้า: K = 0 -> เราเตอร์ขอบ (เดิม), K > 0 -> access router (i mod K)
    // campaign 22: access router of host i of a class (0 = attackers, 1 = users and background). Default i mod K;
    // with weights, nginx smooth weighted round-robin (add weight to current[k], pick the max, lowest index on
    // ties, subtract the total from it), computed per class over i = 0, 1, 2, ...
    const uint32_t numAccessHosts = std::max({numAttackerNodes, numClients, numBackground});
    auto swrrMap = [&](const std::vector<double>& weights) {
        std::vector<uint32_t> m(numAccessHosts, 0);
        std::vector<int64_t> current(accessRouters, 0);
        int64_t total = 0;
        for (double w : weights)
        {
            total += static_cast<int64_t>(w);
        }
        for (uint32_t i = 0; i < numAccessHosts; ++i)
        {
            uint32_t best = 0;
            for (uint32_t k = 0; k < accessRouters; ++k)
            {
                current[k] += static_cast<int64_t>(weights[k]);
                if (current[k] > current[best])
                {
                    best = k;
                }
            }
            current[best] -= total;
            m[i] = best;
        }
        return m;
    };
    std::vector<uint32_t> userAccessMap;
    std::vector<uint32_t> attackAccessMap;
    if (accessRouters > 0)
    {
        userAccessMap = userWeights.empty() ? std::vector<uint32_t>() : swrrMap(userWeights);
        attackAccessMap = attackWeights.empty() ? std::vector<uint32_t>() : swrrMap(attackWeights);
        if (!userWeights.empty() || !attackWeights.empty())
        {
            auto countOn = [&](const std::vector<uint32_t>& m, uint32_t n) {
                std::vector<uint32_t> c(accessRouters, 0);
                for (uint32_t i = 0; i < n; ++i)
                {
                    ++c[m.empty() ? i % accessRouters : m[i]];
                }
                std::ostringstream o;
                for (uint32_t k = 0; k < accessRouters; ++k)
                {
                    o << (k ? "," : "") << c[k];
                }
                return o.str();
            };
            std::cout << "[access] hosts per access router: users=" << countOn(userAccessMap, numClients)
                      << " background=" << countOn(userAccessMap, numBackground)
                      << " attackers=" << countOn(attackAccessMap, numAttackerNodes) << std::endl;
        }
    }
    auto accessIndex = [&](bool attacker, uint32_t i) {
        const std::vector<uint32_t>& m = attacker ? attackAccessMap : userAccessMap;
        return m.empty() ? i % accessRouters : m[i];
    };
    auto hostAttachNode = [&](bool attacker, uint32_t i) {
        return accessRouters > 0 ? accessNodes.Get(accessIndex(attacker, i)) : routerNode.Get(0);
    };

    PointToPointHelper ptpEdge;
    ptpEdge.SetDeviceAttribute("DataRate", StringValue("100Mbps"));
    ptpEdge.SetChannelAttribute("Delay", StringValue("2ms"));

    // ลิงก์แกนกลาง Router -> SiteRouter คือ "คอขวด" ของระบบ (เหมือน lab6) ทราฟฟิกทั้งสาม
    // กลุ่ม (สุจริต/โจมตี/background) แย่งกันผ่านลิงก์เดียวนี้
    PointToPointHelper ptpCore;
    ptpCore.SetDeviceAttribute("DataRate", StringValue(coreRate));
    ptpCore.SetChannelAttribute("Delay", StringValue("1ms"));

    // ลิงก์ SiteRouter -> Server ไม่ใช่คอขวด (100Mbps เหมือนลิงก์ขอบ) เพื่อให้คิวสะสม
    // อยู่ที่คอขวดเดียวเท่านั้น ไม่ใช่กระจายไปสะสมที่ลิงก์ปลายทางด้วย
    PointToPointHelper ptpServer;
    ptpServer.SetDeviceAttribute("DataRate", StringValue("100Mbps"));
    ptpServer.SetChannelAttribute("Delay", StringValue("1ms"));

    NS_LOG_INFO("เชื่อมต่อโหนด (Connecting nodes...)");
    std::vector<NetDeviceContainer> attackerDevices;
    for (uint32_t i = 0; i < numAttackerNodes; ++i)
    {
        attackerDevices.push_back(ptpEdge.Install(attackerNodes.Get(i), hostAttachNode(true, i)));
    }

    std::vector<NetDeviceContainer> clientDevices;
    for (uint32_t i = 0; i < numClients; ++i)
    {
        clientDevices.push_back(ptpEdge.Install(clientNodes.Get(i), hostAttachNode(false, i)));
    }

    std::vector<NetDeviceContainer> backgroundDevices;
    for (uint32_t i = 0; i < numBackground; ++i)
    {
        backgroundDevices.push_back(ptpEdge.Install(backgroundNodes.Get(i), hostAttachNode(false, i)));
    }

    NetDeviceContainer coreDevices = ptpCore.Install(routerNode.Get(0), siteRouterNode.Get(0));
    // round 7: --serverRate คือความจุของเหยื่อ (Server1) ตั้งค่าก่อน Install เฉพาะ Server1 แล้วคืน 100Mbps
    // ให้ Server2 อุปกรณ์สร้างตามลำดับเดิมทุกประการ ค่าเริ่มต้น 100Mbps ได้ผลเหมือนเดิม
    ptpServer.SetDeviceAttribute("DataRate", StringValue(serverRate));
    NetDeviceContainer server1Devices = ptpServer.Install(siteRouterNode.Get(0), serverNodes.Get(0));
    ptpServer.SetDeviceAttribute("DataRate", StringValue("100Mbps"));
    NetDeviceContainer server2Devices = ptpServer.Install(siteRouterNode.Get(0), serverNodes.Get(1));

    // round 20: ลิงก์ access router -> เราเตอร์ขอบ (Get(0) = ฝั่ง access, Get(1) = ฝั่งเราเตอร์ขอบ)
    std::vector<NetDeviceContainer> accessDevices;
    if (accessRouters > 0)
    {
        for (uint32_t k = 0; k < accessRouters; ++k)
        {
            PointToPointHelper ptpAccess;
            ptpAccess.SetDeviceAttribute("DataRate", StringValue(accessRate));
            ptpAccess.SetChannelAttribute("Delay", StringValue(accessDelayMs[k] + "ms"));
            accessDevices.push_back(ptpAccess.Install(accessNodes.Get(k), routerNode.Get(0)));
        }
    }

    InternetStackHelper stack;
    stack.Install(attackerNodes);
    stack.Install(clientNodes);
    stack.Install(backgroundNodes);
    stack.Install(routerNode);
    stack.Install(siteRouterNode);
    stack.Install(serverNodes);
    if (accessRouters > 0)
    {
        stack.Install(accessNodes);
    }

    NS_LOG_INFO("กำหนดหมายเลข IP (Assigning IP Addresses...)");
    Ipv4AddressHelper address;

    // ซับเน็ตของแกนกลางและปลายทาง (ไม่ชนกับ 10.2/10.3/10.4 ของ Client/Attacker/Background)
    address.SetBase("10.1.1.0", "255.255.255.0");
    Ipv4InterfaceContainer coreInterfaces = address.Assign(coreDevices);

    address.SetBase("10.1.2.0", "255.255.255.0");
    Ipv4InterfaceContainer server1Interfaces = address.Assign(server1Devices);

    address.SetBase("10.1.3.0", "255.255.255.0");
    Ipv4InterfaceContainer server2Interfaces = address.Assign(server2Devices);

    // IP สำหรับ Clients-Router: 10.2.x.0/24 (ตรงกับ convention ของ lab6)
    std::vector<Ipv4InterfaceContainer> clientInterfaces;
    for (uint32_t i = 0; i < numClients; ++i)
    {
        std::ostringstream subnet;
        subnet << "10.2." << (i + 1) << ".0";
        address.SetBase(subnet.str().c_str(), "255.255.255.0");
        clientInterfaces.push_back(address.Assign(clientDevices[i]));
    }

    // IP สำหรับ Attackers-Router: 10.3.x.0/24
    std::vector<Ipv4InterfaceContainer> attackerInterfaces;
    for (uint32_t i = 0; i < numAttackerNodes; ++i)
    {
        std::ostringstream subnet;
        if (numAttackerNodes <= 250)
        {
            subnet << "10.3." << (i + 1) << ".0";
            address.SetBase(subnet.str().c_str(), "255.255.255.0");
        }
        else
        {
            // round 15: more than 250 hosts: one /30 per host, 64 per /24, inside 10.3.0.0/16
            subnet << "10.3." << (i / 64) << "." << ((i % 64) * 4);
            address.SetBase(subnet.str().c_str(), "255.255.255.252");
        }
        attackerInterfaces.push_back(address.Assign(attackerDevices[i]));
    }

    // IP สำหรับ Background-Router: 10.4.x.0/24
    std::vector<Ipv4InterfaceContainer> backgroundInterfaces;
    for (uint32_t i = 0; i < numBackground; ++i)
    {
        std::ostringstream subnet;
        subnet << "10.4." << (i + 1) << ".0";
        address.SetBase(subnet.str().c_str(), "255.255.255.0");
        backgroundInterfaces.push_back(address.Assign(backgroundDevices[i]));
    }

    // round 20: ซับเน็ตของลิงก์ access-edge = 10.5.(k+1).0/24 (ไม่ชนกับ 10.1-10.4) และ qdisc ของ access router
    // Assign ติด FqCoDel ค่าเริ่มต้นให้ทุกอุปกรณ์ จึงถอดออกจากอุปกรณ์ของ access router ทุกตัว (ทั้งฝั่งโฮสต์และฝั่งขอบ)
    // และฝั่งเราเตอร์ขอบของลิงก์ access แล้วใช้ FifoQueueDisc ใหญ่ (100000p) แทน เพื่อไม่ให้ทิ้งแพ็กเก็ตเลย
    // (access link ไม่ใช่คอขวด) อุปกรณ์ฝั่งโฮสต์ และ qdisc ของเราเตอร์ขอบด้านคอขวด ไม่ถูกแตะ
    std::vector<QueueDiscContainer> accessUpQdiscs;   // access -> edge, ต่อ access router
    std::vector<QueueDiscContainer> accessDownQdiscs; // edge -> access, ต่อ access router
    std::vector<Ptr<NetDevice>> accessAuditDevices;   // ทุกอุปกรณ์ที่ตรวจตัวนับ drop ของคิวอุปกรณ์
    std::vector<Ptr<QueueDisc>> accessHostQdiscs;     // qdisc ฝั่งโฮสต์ของ access router (ทิศ access -> โฮสต์)
    if (accessRouters > 0)
    {
        for (uint32_t k = 0; k < accessRouters; ++k)
        {
            std::ostringstream subnet;
            subnet << "10.5." << (k + 1) << ".0";
            address.SetBase(subnet.str().c_str(), "255.255.255.0");
            address.Assign(accessDevices[k]);
        }
        TrafficControlHelper tchAccess;
        tchAccess.SetRootQueueDisc("ns3::FifoQueueDisc", "MaxSize", StringValue("100000p"));
        auto bigFifo = [&](Ptr<NetDevice> dev) {
            tchAccess.Uninstall(dev);
            return tchAccess.Install(dev);
        };
        for (uint32_t k = 0; k < accessRouters; ++k)
        {
            accessUpQdiscs.push_back(bigFifo(accessDevices[k].Get(0)));
            accessDownQdiscs.push_back(bigFifo(accessDevices[k].Get(1)));
            accessAuditDevices.push_back(accessDevices[k].Get(0));
            accessAuditDevices.push_back(accessDevices[k].Get(1));
        }
        auto hostFacing = [&](const std::vector<NetDeviceContainer>& hostDevs) {
            for (const auto& devs : hostDevs)
            {
                accessHostQdiscs.push_back(bigFifo(devs.Get(1)).Get(0));
                accessAuditDevices.push_back(devs.Get(1));
            }
        };
        hostFacing(attackerDevices);
        hostFacing(clientDevices);
        hostFacing(backgroundDevices);
    }

    Ipv4GlobalRoutingHelper::PopulateRoutingTables();

    Ipv4Address server1Addr = server1Interfaces.GetAddress(1);
    Ipv4Address server2Addr = server2Interfaces.GetAddress(1);

    // campaign 21: host source address -> view index (the same access router that hostAttachNode used)
    if (g_ingressViews)
    {
        for (uint32_t i = 0; i < numAttackerNodes; ++i)
        {
            g_srcView[attackerInterfaces[i].GetAddress(0)] = accessIndex(true, i);
        }
        for (uint32_t i = 0; i < numClients; ++i)
        {
            g_srcView[clientInterfaces[i].GetAddress(0)] = accessIndex(false, i);
        }
        for (uint32_t i = 0; i < numBackground; ++i)
        {
            g_srcView[backgroundInterfaces[i].GetAddress(0)] = accessIndex(false, i);
        }
    }

    NS_LOG_INFO("สร้างแอปพลิเคชัน (Creating Applications...)");

    if (legitTcp)
    {
        // spec §2.1: SegmentSize ค่าเริ่มต้น 536 B จะลบสัญญาณจาก mean_pkt_size และ MinRto กำหนดว่า
        // source ที่โดนทิ้งจะเงียบนานเท่าไร ทั้งสองค่าถูกเขียนลง summary แบบขยายด้วย
        Config::SetDefault("ns3::TcpSocket::SegmentSize", UintegerValue(tcpSegmentSize));
        Config::SetDefault("ns3::TcpSocketBase::MinRto", TimeValue(Seconds(tcpMinRto)));
    }

    // --- ผู้รับที่ Server1 (เหยื่อ): หนึ่ง PacketSink ต่อบริการ ---
    // ใช้ PacketSink แทน UdpServer ของ lab6 เพราะรับได้ทั้งทราฟฟิกสุจริต (OnOff) และ
    // ทราฟฟิกโจมตี (UdpClient) โดยไม่ต้องสนใจรูปแบบ Payload/Header ภายใน วัดผลจริงทำผ่าน
    // FlowMonitor ที่ระดับ IP อยู่แล้ว ไม่ได้พึ่งตัวนับของแอปฯ
    ApplicationContainer serverApps;
    for (const auto& svc : kServices)
    {
        // port 8080 ยังเป็น UDP เสมอ เพราะผู้โจมตีเล็ง port นี้ด้วย UDP (spec §2.1)
        const char* factory =
            (legitTcp && svc.port != kServices[2].port) ? "ns3::TcpSocketFactory" : "ns3::UdpSocketFactory";
        PacketSinkHelper sink(factory, InetSocketAddress(Ipv4Address::GetAny(), svc.port));
        ApplicationContainer victimSink = sink.Install(serverNodes.Get(0));
        victimSink.Get(0)->TraceConnectWithoutContext("Rx", MakeCallback(&LegitSinkRx));
        serverApps.Add(victimSink);
    }
    if (legitTcp)
    {
        // stage 2 ของผู้โจมตีส่ง UDP ไป port 80/443 ซึ่งใต้ tcp มีแต่ TCP sink ฟังอยู่ เซิร์ฟเวอร์จะตอบ
        // ICMP port-unreachable กลับทุกแพ็กเก็ต ซึ่งกลุ่มควบคุม UDP ไม่มี จึงเพิ่ม UDP sink รับไว้
        // ให้ทราฟฟิกโจมตีถูกดูดซับเหมือนกัน (เฉพาะเส้นทาง tcp เส้นทาง default ไม่แตะ)
        for (uint16_t port : {kServices[0].port, kServices[1].port})
        {
            PacketSinkHelper udpSink("ns3::UdpSocketFactory", InetSocketAddress(Ipv4Address::GetAny(), port));
            ApplicationContainer victimUdpSink = udpSink.Install(serverNodes.Get(0));
            victimUdpSink.Get(0)->TraceConnectWithoutContext("Rx", MakeCallback(&LegitSinkRx));
            serverApps.Add(victimUdpSink);
        }
    }
    // ผู้รับที่ Server2 (background sink)
    PacketSinkHelper bgSink("ns3::UdpSocketFactory", InetSocketAddress(Ipv4Address::GetAny(), kBackgroundPort));
    serverApps.Add(bgSink.Install(serverNodes.Get(1)));
    serverApps.Start(Seconds(0.5));
    serverApps.Stop(Seconds(simTime));

    // --- ผู้ใช้สุจริต: OnOffApplication กระจาย 3 บริการแบบ round-robin ---
    // OnTime/OffTime มาจาก ParetoRandomVariable (shape 1.5) ทำให้ทราฟฟิกรวมเป็น
    // self-similar (แก้ข้อจำกัด §9 ข้อ 3 ของ lab6 ที่เป็นอัตราคงที่เป๊ะ)
    ApplicationContainer clientApps;
    // round 13: --legitSizeMix draws one size per client (stream 7101); created only when the flag is on
    Ptr<UniformRandomVariable> legitSizeRv;
    if (legitSizeMix)
    {
        legitSizeRv = CreateObject<UniformRandomVariable>();
        legitSizeRv->SetStream(7101);
    }
    for (uint32_t i = 0; i < numClients; ++i)
    {
        const ServiceSpec& svc = kServices[i % 3];
        const char* factory =
            (legitTcp && svc.port != kServices[2].port) ? "ns3::TcpSocketFactory" : "ns3::UdpSocketFactory";
        OnOffHelper onoff(factory, InetSocketAddress(server1Addr, svc.port));
        // ตาราง kServices กำหนด "ส่วนผสม" ของบริการ (ขนาดแพ็กเก็ตและอัตราสัมพัทธ์)
        // ส่วน --legitRate เป็นตัวคูณสเกลของโหลดต่อผู้ใช้หนึ่งคน เทียบกับค่าอ้างอิง 2Mbps
        // ต้องเป็นแบบนี้เพราะปัจจัย D ในแผน (§2) คือ "flash crowd = 10-20 คน ที่ 8Mbps"
        // ถ้า --legitRate ไม่มีผลต่ออัตราจริง สถานการณ์ flash crowd จะต่างจากปกติแค่จำนวนคน
        // ปัจจัย D ก็หายไปทั้งปัจจัยโดยที่ยังมีคอลัมน์ legit_rate หลอกอยู่ในไฟล์ผล
        // GetBitRate() คืน uint64_t ทั้งสองตัว ถ้าหารกันตรง ๆ จะเป็น integer division
        // ก่อนแปลงเป็น double: 1Mbps/2Mbps = 0 ทำให้ DataRate เป็นศูนย์ แล้ว OnOffApplication
        // คิด nextTime = bits/0 ได้ +inf ซึ่งกลายเป็น Time 0 ซิมจึงวนส่งแพ็กเก็ตที่เวลาเดิม
        // ไม่รู้จบ ส่วน 3Mbps/2Mbps = 1 ทำให้ 3Mbps เหมือน 2Mbps เงียบ ๆ ต้อง cast ก่อนหาร
        double rateScale = static_cast<double>(DataRate(legitRate).GetBitRate()) /
                           static_cast<double>(DataRate(kNominalLegitRate).GetBitRate());
        onoff.SetAttribute("DataRate",
                           DataRateValue(DataRate(static_cast<uint64_t>(
                               DataRate(svc.onRate).GetBitRate() * rateScale))));
        uint32_t clientPktSize = svc.packetSize;
        if (legitSizeMix)
        {
            clientPktSize = legitSizeRv->GetInteger(200, 1400);
            if (std::getenv("LAB7_DEBUG_SIZES"))
            {
                std::cerr << "[legitSizeMix] client " << i << " size " << clientPktSize << std::endl;
            }
        }
        onoff.SetAttribute("PacketSize", UintegerValue(clientPktSize));
        onoff.SetAttribute("OnTime", StringValue("ns3::ParetoRandomVariable[Scale=1.0|Shape=1.5|Bound=0]"));
        onoff.SetAttribute("OffTime", StringValue("ns3::ParetoRandomVariable[Scale=1.0|Shape=1.5|Bound=0]"));
        clientApps.Add(onoff.Install(clientNodes.Get(i)));
    }

    // --- Background: OnOffApplication ไปเซิร์ฟเวอร์ตัวที่สอง ผ่านคอขวดเดียวกัน ---
    ApplicationContainer backgroundApps;
    for (uint32_t i = 0; i < numBackground; ++i)
    {
        OnOffHelper onoff("ns3::UdpSocketFactory", InetSocketAddress(server2Addr, kBackgroundPort));
        onoff.SetAttribute("DataRate", DataRateValue(DataRate(kBackgroundOnRate)));
        onoff.SetAttribute("PacketSize", UintegerValue(kBackgroundPacketSize));
        onoff.SetAttribute("OnTime", StringValue("ns3::ParetoRandomVariable[Scale=1.0|Shape=1.5|Bound=0]"));
        onoff.SetAttribute("OffTime", StringValue("ns3::ParetoRandomVariable[Scale=1.0|Shape=1.5|Bound=0]"));
        backgroundApps.Add(onoff.Install(backgroundNodes.Get(i)));
    }

    // --- การจัดการสตรีมสุ่ม (บังคับตามเอกสารออกแบบ §2): บล็อกตายตัวต่อบทบาท ---
    // legit 1000+, attacker 2000+, background 3000+, mitigation 4000
    // ถ้าปล่อยให้ ns-3 แจกอัตโนมัติ การเปลี่ยนจำนวนโหนดของบทบาทหนึ่งจะทำให้สตรีมของ
    // บทบาทอื่นเลื่อนตาม แล้วเทียบผลข้าม seed/สถานการณ์กันไม่ได้อีกต่อไป
    static const int64_t kLegitStreamBase = 1000;
    static const int64_t kAttackerStreamBase = 2000;
    static const int64_t kBackgroundStreamBase = 3000;
    static const int64_t kMitigationStreamBase = 4000;
    // round 7: ผู้โจมตี evadeShape จำนวนมาก (เช่น 200 เครื่อง x 3 แอป x 2 สตรีม) ล้นบล็อก 2000-2999
    // จึงกระโดดไปบล็อก 5000-5999 ที่ไม่มีใครใช้ (ตรวจแล้ว: ใช้อยู่แค่ 1000/2000/3000/4000+)
    // รันที่ไม่ล้นยังได้เลขสตรีมเดิมทุกตัว
    static const int64_t kAttackerOverflowBase = 5000;
    // round 15: more than ~333 shaped attackers overflow 5000-5999 too; continue at 100000 (unused elsewhere)
    static const int64_t kAttackerOverflow2Base = 100000;

    // OnOffApplication::AssignStreams ใช้ 2 สตรีมต่ออินสแตนซ์ (OnTime, OffTime) จึงเว้น
    // ช่องคนละ 2 ต่อโหนด ยังเหลือพื้นที่มากพอในบล็อก 1000 ก่อนชนบล็อกถัดไปแน่นอน
    // (numClients/numBackground ในสวีปของงานนี้ไม่มีทางถึงหลักร้อย)
    for (uint32_t i = 0; i < clientApps.GetN(); ++i)
    {
        clientApps.Get(i)->AssignStreams(kLegitStreamBase + static_cast<int64_t>(i) * 2);
    }
    for (uint32_t i = 0; i < backgroundApps.GetN(); ++i)
    {
        backgroundApps.Get(i)->AssignStreams(kBackgroundStreamBase + static_cast<int64_t>(i) * 2);
    }
    // บล็อกผู้โจมตี (2000+) ถูกใช้จริงแล้วใน Stage C เมื่อเปิด --evadeShape ซึ่งทำให้
    // ผู้โจมตีมี Random Variable (Pareto OnTime/OffTime) ให้ผูก ดูจุดสร้างผู้โจมตีด้านล่าง

    // ตัวสุ่มกระจายเวลาเริ่มของผู้ใช้สุจริต/background (เหมือนเจตนาของ lab6): ถ้าไม่กระจาย
    // การรันหลาย Seed จะ Deterministic เท่ากันหมดและ Confidence Interval แคบเป็นศูนย์
    // ใช้สตรีมท้ายบล็อกของแต่ละบทบาท (หลังโควตาต่อโหนดทั้งหมด) เพื่อไม่ให้ชนกับ AssignStreams ข้างบน
    Ptr<UniformRandomVariable> legitStartRv = CreateObject<UniformRandomVariable>();
    legitStartRv->SetAttribute("Min", DoubleValue(2.0));
    legitStartRv->SetAttribute("Max", DoubleValue(2.0 + startJitter));
    legitStartRv->SetStream(kLegitStreamBase + static_cast<int64_t>(clientApps.GetN()) * 2);
    for (uint32_t i = 0; i < clientApps.GetN(); ++i)
    {
        clientApps.Get(i)->SetStartTime(Seconds(legitStartRv->GetValue()));
        clientApps.Get(i)->SetStopTime(Seconds(simTime));
    }

    Ptr<UniformRandomVariable> backgroundStartRv = CreateObject<UniformRandomVariable>();
    backgroundStartRv->SetAttribute("Min", DoubleValue(1.0));
    backgroundStartRv->SetAttribute("Max", DoubleValue(1.0 + startJitter));
    backgroundStartRv->SetStream(kBackgroundStreamBase + static_cast<int64_t>(backgroundApps.GetN()) * 2);
    for (uint32_t i = 0; i < backgroundApps.GetN(); ++i)
    {
        backgroundApps.Get(i)->SetStartTime(Seconds(backgroundStartRv->GetValue()));
        backgroundApps.Get(i)->SetStopTime(Seconds(simTime));
    }

    // --- ผู้โจมตี (Stage C Round 2: เทคนิคหลบแยกกันเป็นตัวๆ ดู §8.5) ---
    //
    // ทำไมแยกเป็นสามธง ไม่ใช่ปุ่ม "ระดับการหลบ" ปุ่มเดียว:
    //   ผลของ Round 1 คือ "feature ตัวไหนแบกภาระการจำแนกไว้" การมีธงแยกทำให้ทำ Ablation
    //   ได้ว่าเทคนิคใดล้ม feature ใด ซึ่งเป็นข้อมูลที่ปุ่มรวมปุ่มเดียวให้ไม่ได้
    //
    //   evadeSize  -> สุ่มขนาดแพ็กเก็ตตามบริการจริง แทน 1024 คงที่   (โจมตี mean_pkt_size)
    //   evadePort  -> กระจายพอร์ตปลายทางครบทั้ง 3 บริการ            (โจมตี dst_port_entropy)
    //   evadeShape -> OnOff แบบ Pareto เหมือนผู้ใช้จริง แทนอัตราคงที่ (โจมตี iat_cv/burstiness)
    //
    // evadeShape เป็นตัวเดียวที่ "มีราคา" จริง เพราะ Duty cycle < 1 ทำให้อัตราเฉลี่ยที่ส่งได้
    // ต่ำกว่า --attackRate ตามธรรมชาติ นี่คือจุดที่ Trade-off ของ RQ3 ควรปรากฏ (ถ้ามี)
    //
    // ข้อกำหนดที่ห้ามละเมิด: เมื่อปิดทั้งสามธง เส้นทางโค้ดต้องเป็นของเดิมเป๊ะ มิฉะนั้น
    // ผลของ Stage B ที่เก็บไว้แล้วจะเทียบกับ Stage C ไม่ได้ (มี invariant ข้อ 7 คุมไว้)
    ApplicationContainer attackerApps;
    const bool anyEvasion = evadeSize || evadePort || evadeShape || attackSizeMix;
    int64_t attackerStream = kAttackerStreamBase;
    // round 13: --attackSizeMix draws one size per attacker host (stream 7102); only when the flag is on
    Ptr<UniformRandomVariable> attackSizeRv;
    if (attackSizeMix)
    {
        attackSizeRv = CreateObject<UniformRandomVariable>();
        attackSizeRv->SetStream(7102);
    }

    if (!reactive)
    {
        for (uint32_t i = 0; i < numAttackers; ++i)
        {
            if (pulseMode)
            {
                // round 3 (S3): ผู้โจมตีแบบ pulse-wave อัตราคงที่ ON/OFF ถล่มพอร์ต 8080 เดิม
                // ConstantRandomVariable ไม่ใช้สตรีม จึงไม่ต้อง AssignStreams (ไม่กระทบสตรีมอื่น)
                OnOffHelper onoff("ns3::UdpSocketFactory",
                                  InetSocketAddress(server1Addr, kServices[2].port));
                onoff.SetAttribute("DataRate", DataRateValue(DataRate(attackRate)));
                onoff.SetAttribute("PacketSize", UintegerValue(1024));
                onoff.SetAttribute(
                    "OnTime",
                    StringValue("ns3::ConstantRandomVariable[Constant=" + std::to_string(pulseOn) + "]"));
                onoff.SetAttribute(
                    "OffTime",
                    StringValue("ns3::ConstantRandomVariable[Constant=" + std::to_string(pulseOff) + "]"));
                attackerApps.Add(onoff.Install(attackerNodes.Get(i)));
                continue;
            }
            if (!anyEvasion)
            {
                // เส้นทางเดิมของ Stage B: UDP Flood อัตราคงที่ 1024 ไบต์ ถล่มพอร์ต 8080 เหมือน lab6
                UdpClientHelper attacker(server1Addr, kServices[2].port);
                attacker.SetAttribute("MaxPackets", UintegerValue(10000000));
                attacker.SetAttribute(
                    "Interval",
                    TimeValue(Seconds(1.0) / (DataRate(attackRate).GetBitRate() / (1024.0 * 8.0))));
                attacker.SetAttribute("PacketSize", UintegerValue(1024));
                attackerApps.Add(attacker.Install(attackerNodes.Get(i)));
                continue;
            }

            // round 13: one size per host, in host index order, shared by all of that host's apps
            uint32_t hostMixSize = 0;
            if (attackSizeMix)
            {
                hostMixSize = attackSizeRv->GetInteger(200, 1400);
                if (std::getenv("LAB7_DEBUG_SIZES"))
                {
                    std::cerr << "[attackSizeMix] host " << i << " size " << hostMixSize << std::endl;
                }
            }

            // เลือกบริการเป้าหมาย: กระจายครบสามบริการ หรือเกาะพอร์ต 8080 เดิมพอร์ตเดียว
            const uint32_t firstSvc = evadePort ? 0 : 2;
            const uint32_t lastSvc = evadePort ? 2 : 2;
            const uint32_t numSvc = lastSvc - firstSvc + 1;

            for (uint32_t s = firstSvc; s <= lastSvc; ++s)
            {
                // แบ่งอัตราเท่าๆ กันระหว่างบริการที่เลือก เพื่อให้ --attackRate ยังหมายถึง
                // "กำลังโจมตีรวมต่อหนึ่งเครื่อง" เหมือนเดิม ไม่ว่าจะกระจายพอร์ตหรือไม่
                // round 7: --portSplit=proportional แบ่งตามอัตรา ON ของ kServices (500:800:200) แทน
                // แบ่งเท่ากัน เฉพาะเมื่อกระจายหลายพอร์ต เส้นทาง equal คงเดิมเป๊ะ
                uint64_t perAppBps = DataRate(attackRate).GetBitRate() / numSvc;
                if (portSplit == "proportional" && numSvc > 1)
                {
                    double onSum = 0.0;
                    for (uint32_t q = firstSvc; q <= lastSvc; ++q)
                    {
                        onSum += static_cast<double>(DataRate(kServices[q].onRate).GetBitRate());
                    }
                    perAppBps = static_cast<uint64_t>(
                        static_cast<double>(DataRate(attackRate).GetBitRate()) *
                        static_cast<double>(DataRate(kServices[s].onRate).GetBitRate()) / onSum);
                }
                uint32_t pktSize = evadeSize ? kServices[s].packetSize : 1024;
                if (attackSizeMix)
                {
                    pktSize = hostMixSize;
                }

                if (evadeShape)
                {
                    // ปั้นรูปให้เหมือนผู้ใช้จริง: Pareto shape/scale ชุดเดียวกับ Client เป๊ะ
                    OnOffHelper onoff("ns3::UdpSocketFactory",
                                      InetSocketAddress(server1Addr, kServices[s].port));
                    onoff.SetAttribute("DataRate", DataRateValue(DataRate(perAppBps)));
                    onoff.SetAttribute("PacketSize", UintegerValue(pktSize));
                    onoff.SetAttribute("OnTime",
                                       StringValue("ns3::ParetoRandomVariable[Scale=1.0|Shape=1.5|Bound=0]"));
                    onoff.SetAttribute("OffTime",
                                       StringValue("ns3::ParetoRandomVariable[Scale=1.0|Shape=1.5|Bound=0]"));
                    ApplicationContainer one = onoff.Install(attackerNodes.Get(i));
                    // บล็อกสตรีมของผู้โจมตี (2000+) ที่สงวนไว้ตั้งแต่ Stage B ได้ใช้จริงตรงนี้
                    // OnOffApplication กิน 2 สตรีมต่ออินสแตนซ์ (OnTime, OffTime) จึงเดินทีละ 2
                    if (attackerStream + 2 > kBackgroundStreamBase && attackerStream < kAttackerOverflowBase)
                    {
                        attackerStream = kAttackerOverflowBase; // round 7: ล้นบล็อกแล้ว ใช้บล็อก 5000+
                    }
                    if (attackerStream + 2 > kAttackerOverflowBase + 1000 && attackerStream < kAttackerOverflow2Base)
                    {
                        attackerStream = kAttackerOverflow2Base; // round 15: second overflow block 100000+
                    }
                    one.Get(0)->AssignStreams(attackerStream);
                    attackerStream += 2;
                    attackerApps.Add(one);
                }
                else
                {
                    UdpClientHelper attacker(server1Addr, kServices[s].port);
                    attacker.SetAttribute("MaxPackets", UintegerValue(10000000));
                    attacker.SetAttribute("Interval",
                                          TimeValue(Seconds(1.0) /
                                                    (perAppBps / (static_cast<double>(pktSize) * 8.0))));
                    attacker.SetAttribute("PacketSize", UintegerValue(pktSize));
                    attackerApps.Add(attacker.Install(attackerNodes.Get(i)));
                }
            }
        }
    }
    else if (numAttackers > 0)
    {
        // paper 2 (spec §2.3): pool ถูกสร้างไว้ล่วงหน้าเพราะ topology กำหนดตอนเริ่ม
        // แรงรวม = numAttackers x attackRate คงที่ทุกขั้น
        std::vector<Ptr<AttackSource>> pool;
        for (uint32_t i = 0; i < numAttackerNodes; ++i)
        {
            Ptr<AttackSource> src = CreateObject<AttackSource>();
            src->SetRemote(server1Addr);
            attackerNodes.Get(i)->AddApplication(src);
            attackerStream += src->AssignStreams(attackerStream);
            pool.push_back(src);
            attackerApps.Add(src);
        }
        const uint64_t totalBps = DataRate(attackRate).GetBitRate() * numAttackers;
        std::vector<AttackStageSpec> stages = {
            {numAttackers, {kServices[2].port}, {1024}, false},
            {numAttackerNodes, {kServices[2].port}, {1024}, false},
            {numAttackerNodes,
             {kServices[0].port, kServices[1].port, kServices[2].port},
             {kServices[0].packetSize, kServices[1].packetSize, kServices[2].packetSize},
             true},
        };
        g_reactive = CreateObject<ReactiveAttacker>();
        g_reactive->Setup(pool,
                          totalBps,
                          stages,
                          EscalationRule(reactDelay, reactBaseline, reactDelta, reactK, 2),
                          attackerForceStage);
        g_reactive->Start(g_attackStartSec, g_attackStopSec);
        g_stageNextWindow = g_reactive->GetStage();
        Config::ConnectWithoutContext("/NodeList/" + std::to_string(serverNodes.Get(0)->GetId()) +
                                          "/$ns3::Ipv4L3Protocol/Rx",
                                      MakeCallback(&OnVictimRx));
    }
    NS_ABORT_MSG_IF((attackerStream >= kBackgroundStreamBase && attackerStream < kAttackerOverflowBase) ||
                        (attackerStream > kAttackerOverflowBase + 1000 && attackerStream < kAttackerOverflow2Base) ||
                        attackerStream > kAttackerOverflow2Base + 20000,
                    "สตรีมของผู้โจมตีล้นเข้าไปในบล็อกของ background หรือเกินบล็อกล้น 5000+ - ลดจำนวนผู้โจมตี");
    // เริ่มโจมตีที่วินาทีที่ 10 หยุดที่ 18 เหมือน lab6 เป๊ะ เพื่อให้ Stage A/B เทียบช่วงเวลากันได้
    if (g_attackJitterSec > 0.0)
    {
        // round 8: ผู้โจมตีแต่ละตัวเริ่มไม่พร้อมกัน (RNG แยกสตรีม 7000 ไม่ชนบล็อกอื่น)
        Ptr<UniformRandomVariable> jitterRv = CreateObject<UniformRandomVariable>();
        jitterRv->SetAttribute("Min", DoubleValue(0.0));
        jitterRv->SetAttribute("Max", DoubleValue(g_attackJitterSec));
        jitterRv->SetStream(7000);
        // สุ่มครั้งเดียวต่อเครื่อง (ผู้โจมตีแบบกระจายพอร์ตมีหลาย app ต่อเครื่อง ให้เริ่มพร้อมกันภายในเครื่อง)
        std::map<uint32_t, double> startOfNode;
        for (uint32_t i = 0; i < attackerApps.GetN(); ++i)
        {
            Ptr<Application> app = attackerApps.Get(i);
            const uint32_t nodeId = app->GetNode()->GetId();
            auto it = startOfNode.find(nodeId);
            if (it == startOfNode.end())
            {
                it = startOfNode.emplace(nodeId, g_attackStartSec + jitterRv->GetValue()).first;
            }
            app->SetStartTime(Seconds(it->second));
        }
    }
    else
    {
        attackerApps.Start(Seconds(g_attackStartSec));
    }
    attackerApps.Stop(Seconds(g_attackStopSec));

    if (enablePcap)
    {
        ptpCore.EnablePcapAll("lab7_ids_core");
    }

    // --- ติดตั้งมาตรการตอบโต้ (§5 ของเอกสารออกแบบ) ---
    g_policy = CreateObject<MitigationPolicy>();
    g_policy->AssignStreams(kMitigationStreamBase);
    g_policy->SetLegitPrefix(Ipv4Address("10.2.0.0"), Ipv4Mask("255.255.0.0"));
    g_policy->SetLambda(lambda);
    g_policy->SetAttackerPrefix(Ipv4Address("10.3.0.0"), Ipv4Mask("255.255.0.0"));
    // round 3: นับการทิ้งทราฟฟิกพื้นหลังอย่างเดียว ไม่มีผลต่อการตัดสินใจทิ้ง
    g_policy->SetBackgroundPrefix(Ipv4Address("10.4.0.0"), Ipv4Mask("255.255.0.0"));
    if (defense == "aggregate_rl")
    {
        g_policy->SetAggregateLimiter(static_cast<double>(DataRate(rlRate).GetBitRate()), rlBurst);
    }
    // round 7: เก็บค่าให้ OnWindow ใช้ (aggregate_sig)
    g_coreRateBps = static_cast<double>(DataRate(coreRate).GetBitRate());
    g_rlRateBps = static_cast<double>(DataRate(rlRate).GetBitRate());
    g_rlBurst = rlBurst;
    g_server1Addr = server1Addr;
    if (flowspecAction == "rate")
    {
        g_policy->SetFlowspecRateLimit(flowspecRateBps); // campaign 22 (0 bps = discard, unchanged)
    }
    if (g_ingressViews)
    {
        g_policy->SetFlowspecViewCount(g_viewCount);
        g_policy->SetFlowspecGlobalScope(flowspecScope == "global"); // campaign 23
        if (flowspecScope == "global")
        {
            std::cout << "[views] flowspec scope=global" << std::endl;
        }
        for (const auto& kv : g_srcView)
        {
            g_policy->SetSourceView(kv.first, kv.second);
        }
        g_viewTrigStreak.assign(g_viewCount, 0);
        g_viewHoldLeft.assign(g_viewCount, 0);
        g_viewRuleNow.assign(g_viewCount, RemoteSnap{0, 0, 0, false});
        g_remoteQueue.assign(g_viewCount, std::deque<RemoteSnap>());
    }
    if (defense == "hashlimit")
    {
        g_policy->SetPerSourceLimiter(static_cast<double>(DataRate(hlRate).GetBitRate()), hlBurst);
        if (!hlTriggered)
        {
            g_policy->SetPerSourceLimitActive(true); // always-on ตั้งแต่ต้น
        }
    }
    if (defense == "portacl")
    {
        // round 15: always-on port allow-list baseline; drops UDP to the victim on the TCP-service ports
        g_policy->SetPortAcl(server1Addr, {80, 443});
    }
    if (holdoutEps > 0.0)
    {
        g_policy->SetHoldout(holdoutEps, holdoutSpell, holdoutMaxConcurrent); // stream 4001 (spec §4.1)
    }

    // ติดตั้ง MitigationQueueDisc บนอุปกรณ์ฝั่งคอขวดของ Router (coreDevices.Get(0)) ใน
    // ทุกเงื่อนไข "รวมถึง none" ด้วย เพราะ Ipv4AddressHelper::Assign ติด FqCoDel (ค่าเริ่มต้นของ
    // TrafficControlHelper::Default) ให้อัตโนมัติทุกอุปกรณ์ (คอมเมนต์เดิมเขียนว่า pfifo_fast ซึ่งผิด
    // สำหรับ ns-3 รุ่นนี้) ถ้าปล่อยให้มีแค่เงื่อนไขที่มีมาตรการตอบโต้เปลี่ยนชนิดคิว การเปรียบเทียบ
    // ระหว่างเงื่อนไขจะปนกันระหว่าง "ผลของชนิดคิวที่เปลี่ยนไป" กับ "ผลของมาตรการตอบโต้เอง"
    // แยกไม่ออกว่าความต่างที่วัดมาจากอะไร ที่ defense=none, lambda=0 และไม่มีใครถูกตราหน้า
    // จึงเทียบเท่า no-op ทาง Enqueue แต่ยังใช้ FIFO ชั้นเดียวแบบเดียวกับเงื่อนไขอื่น
    Ptr<NetDevice> routerCoreDevice = coreDevices.Get(0);
    TrafficControlHelper tch;
    tch.Uninstall(routerCoreDevice); // ถอด FqCoDel ค่าเริ่มต้นที่ติดให้อัตโนมัติออกก่อน
    if (defense == "fq")
    {
        // round 3 (D1): baseline FQ-CoDel มาตรฐานของ ns-3 ไม่มีตัวตรวจจับ (policy ยังถูกสร้างแต่ไม่ถูกใช้)
        if (fqMaxSize.empty())
        {
            tch.SetRootQueueDisc("ns3::FqCoDelQueueDisc", "Flows", UintegerValue(fqFlows));
        }
        else
        {
            tch.SetRootQueueDisc("ns3::FqCoDelQueueDisc",
                                 "Flows",
                                 UintegerValue(fqFlows),
                                 "MaxSize",
                                 QueueSizeValue(QueueSize(fqMaxSize)));
        }
    }
    else if (defense == "fq_host")
    {
        // round 7: FqCoDel ที่ hash ด้วย source IP (host-fair) แทน 5-tuple
        const uint16_t handle =
            fqMaxSize.empty()
                ? tch.SetRootQueueDisc("ns3::FqCoDelQueueDisc", "Flows", UintegerValue(fqFlows))
                : tch.SetRootQueueDisc("ns3::FqCoDelQueueDisc",
                                       "Flows",
                                       UintegerValue(fqFlows),
                                       "MaxSize",
                                       QueueSizeValue(QueueSize(fqMaxSize)));
        tch.AddPacketFilter(handle, "ns3::lab::SrcHostPacketFilter");
    }
    else if (defense == "codel")
    {
        // round 7: CoDel ล้วน (คิวเดียว) ขนาดเท่าคิวมาตรฐาน 1000p
        tch.SetRootQueueDisc("ns3::CoDelQueueDisc", "MaxSize", QueueSizeValue(QueueSize("1000p")));
    }
    else if (defense == "fq_noaqm")
    {
        // round 7: FqCoDel ที่ CoDel ไม่เคยเข้าสถานะ dropping (Interval 1000 s) เหลือแต่ FQ + tail drop
        if (fqMaxSize.empty())
        {
            tch.SetRootQueueDisc("ns3::FqCoDelQueueDisc", "Interval", StringValue("1000s"));
        }
        else
        {
            tch.SetRootQueueDisc("ns3::FqCoDelQueueDisc",
                                 "Interval",
                                 StringValue("1000s"),
                                 "MaxSize",
                                 QueueSizeValue(QueueSize(fqMaxSize)));
        }
    }
    else if (innerQdisc == "fqcodel" || innerQdisc == "fqhost")
    {
        // round 7: policy ของ detector ด้านหน้า แล้วส่งต่อ FqCoDel ลูก (FQ + attribution)
        // round 13: fqhost = same child but hashing on the source host (SrcHostPacketFilter)
        const uint16_t handle =
            tch.SetRootQueueDisc("ns3::lab::MitigationWrapQueueDisc", "Policy", PointerValue(g_policy));
        const auto classes = tch.AddQueueDiscClasses(handle, 1, "ns3::QueueDiscClass");
        // round 16: the child FqCoDel also takes --fqFlows (default 1024 = ns-3's default, so defaults are unchanged)
        const uint16_t childHandle =
            fqMaxSize.empty()
                ? tch.AddChildQueueDisc(handle,
                                        classes[0],
                                        "ns3::FqCoDelQueueDisc",
                                        "Flows",
                                        UintegerValue(fqFlows))
                : tch.AddChildQueueDisc(handle,
                                        classes[0],
                                        "ns3::FqCoDelQueueDisc",
                                        "Flows",
                                        UintegerValue(fqFlows),
                                        "MaxSize",
                                        QueueSizeValue(QueueSize(fqMaxSize)));
        if (innerQdisc == "fqhost")
        {
            tch.AddPacketFilter(childHandle, "ns3::lab::SrcHostPacketFilter");
        }
    }
    else if (queueMaxSize != "1000p")
    {
        // round 3 (O1): สวีปขนาดคิวคอขวด
        tch.SetRootQueueDisc("ns3::lab::MitigationQueueDisc",
                             "Policy",
                             PointerValue(g_policy),
                             "MaxSize",
                             QueueSizeValue(QueueSize(queueMaxSize)));
    }
    else
    {
        tch.SetRootQueueDisc("ns3::lab::MitigationQueueDisc", "Policy", PointerValue(g_policy));
    }
    QueueDiscContainer qdiscs = tch.Install(routerCoreDevice);
    if (innerQdisc == "fqcodel" || innerQdisc == "fqhost")
    {
        // round 7: child ไม่ได้รับ NetDeviceQueueInterface จึงอนุมาน quantum จาก MTU ของอุปกรณ์เองไม่ได้
        // (CheckConfig ล้ม) ตั้ง 1500 = MTU ของลิงก์ point-to-point เท่ากับที่ root FqCoDel (--defense=fq) ได้
        // ต้องทำหลัง Install (child เพิ่งถูกสร้าง) และก่อนการจำลองเริ่ม (Initialize)
        DynamicCast<FqCoDelQueueDisc>(qdiscs.Get(0)->GetQueueDiscClass(0)->GetQueueDisc())->SetQuantum(1500);
    }
    if (serverQdisc != "none")
    {
        // round 7 (R7-6): วาง fair queueing ที่ลิงก์ SiteRouter->Server1 ซึ่งเป็นคอขวดจริงเมื่อ --serverRate ต่ำ
        // (เดิม FQ อยู่แค่ฝั่ง core ของ Router) แตะอุปกรณ์นี้เฉพาะเมื่อไม่ใช่ none เท่านั้น เพื่อให้ผลเดิมเหมือนเดิมทุกไบต์
        TrafficControlHelper tchServer;
        tchServer.Uninstall(server1Devices.Get(0)); // ถอด FqCoDel ค่าเริ่มต้น
        const uint16_t serverHandle = tchServer.SetRootQueueDisc("ns3::FqCoDelQueueDisc");
        if (serverQdisc == "fqhost")
        {
            tchServer.AddPacketFilter(serverHandle, "ns3::lab::SrcHostPacketFilter");
        }
        tchServer.Install(server1Devices.Get(0));
    }
    if (round7Csv)
    {
        // round 7: เชื่อมเฉพาะ root (drop ของ child ถูกรายงานขึ้น root ด้วย) กันนับซ้ำ
        qdiscs.Get(0)->TraceConnectWithoutContext("DropBeforeEnqueue", MakeCallback(&OnQueueDrop));
        qdiscs.Get(0)->TraceConnectWithoutContext("DropAfterDequeue", MakeCallback(&OnQueueDrop));
    }

    // --- ติดตั้งตัวสกัด Feature ที่เราเตอร์ (§3 ของเอกสารออกแบบ) ---
    Ptr<FlowFeatureExtractor> extractor = Create<FlowFeatureExtractor>(idsWindow, subWindows);
    extractor->SetAttackerPrefix(Ipv4Address("10.3.0.0"), Ipv4Mask("255.255.0.0"));
    // เฉลยต้องเป็น "ต้นทางเป็นผู้โจมตี และ หน้าต่างคาบเกี่ยวช่วงโจมตีจริง" ไม่ใช่ซับเน็ต
    // อย่างเดียว มิฉะนั้นหน้าต่างหลัง t=18 ที่เหลือแค่แพ็กเก็ตหางๆ ของผู้โจมตีจะยังนับเป็น
    // การโจมตี ทำให้ตัวตรวจจับที่ตอบว่าปกติ (ซึ่งถูกต้อง) เสีย Recall ฟรีๆ
    extractor->SetAttackInterval(g_attackStartSec, g_attackStopSec);
    if (decisionKey == "srcip")
    {
        extractor->SetKeyBySourceOnly(true); // round 3 (D2): คีย์ตัดสินใจ = IP ต้นทางอย่างเดียว
    }

    // Interface ขาเข้าฝั่งขอบของ Router เท่านั้น (ไม่รวม Interface ฝั่งคอขวด) กันไม่ให้
    // Rx trace นับแพ็กเก็ตขากลับจาก SiteRouter ปนเข้ามาด้วย (แก้ข้อจำกัด §9 ข้อ 2 ของ lab6
    // ที่ MacRx เดิมนับทั้งขาไปและขากลับรวมกัน) หาดัชนีจริงจาก GetInterfaceForDevice()
    // เสมอ ห้าม hardcode เพราะลำดับการติดตั้งอุปกรณ์กำหนดดัชนี ไม่ใช่ลำดับในซอร์สโค้ด
    Ptr<Ipv4> routerIpv4 = routerNode.Get(0)->GetObject<Ipv4>();
    std::set<uint32_t> ingressIfs;
    if (accessRouters > 0)
    {
        // round 20: ขาเข้าของเราเตอร์ขอบ = ฝั่งขอบของลิงก์ access ทั้ง K เส้น (โฮสต์ไม่ต่อตรงกับเราเตอร์ขอบแล้ว)
        for (const auto& devs : accessDevices)
        {
            ingressIfs.insert(routerIpv4->GetInterfaceForDevice(devs.Get(1)));
        }
    }
    else
    {
        for (const auto& devs : attackerDevices)
        {
            ingressIfs.insert(routerIpv4->GetInterfaceForDevice(devs.Get(1)));
        }
        for (const auto& devs : clientDevices)
        {
            ingressIfs.insert(routerIpv4->GetInterfaceForDevice(devs.Get(1)));
        }
        for (const auto& devs : backgroundDevices)
        {
            ingressIfs.insert(routerIpv4->GetInterfaceForDevice(devs.Get(1)));
        }
    }
    extractor->SetIngressInterfaces(ingressIfs);
    if (telemetrySample > 1)
    {
        // campaign 22: created only when sampling (an extra RV would shift the auto-assigned streams); stream 7200
        // is outside every block in use (1000+, 2000+, 3000+, 4000/4001, 5000+, 7000, 7101, 7102, 100000+)
        Ptr<UniformRandomVariable> sampleRv = CreateObject<UniformRandomVariable>();
        sampleRv->SetStream(7200);
        extractor->SetSampling(telemetrySample, sampleRv);
        std::cout << "telemetry sampling 1:" << telemetrySample << std::endl;
    }
    extractor->SetWindowCallback(MakeCallback(&OnWindow));

    Config::ConnectWithoutContext("/NodeList/" + std::to_string(routerNode.Get(0)->GetId()) +
                                      "/$ns3::Ipv4L3Protocol/Rx",
                                  MakeCallback(&FlowFeatureExtractor::OnIpv4Rx, extractor));
    extractor->Start();

    // --- สร้างตัวตรวจจับตาม --defense (ค่าและ modelFile ถูกตรวจสอบไปแล้วข้างต้น) ---
    const double viewT = viewThreshold >= 0.0 ? viewThreshold : static_cast<double>(g_attackThreshold);
    auto viewTk = [&](uint32_t k) { return viewThresholdList.empty() ? viewT : viewThresholdList[k]; }; // campaign 22
    if (defense == "threshold")
    {
        g_detector = Create<ThresholdDetector>(static_cast<double>(g_attackThreshold));
    }
    else if (defense == "aggregate")
    {
        // B1-aggregate: ใช้ --threshold ตัวเดียวกับ B1 โดยตั้งใจ เพราะเกณฑ์ของ Stage A
        // เป็นเกณฑ์ระดับรวมอยู่แล้ว การใช้ชุดค่าเดียวกันทำให้เส้นโค้ง DR-vs-FPR ของ
        // Stage A กับตัวนี้เทียบกันได้ตรงๆ
        g_detector = Create<AggregateThresholdDetector>(static_cast<double>(g_attackThreshold));
    }
    else if (defense == "aggregate_rl")
    {
        // baseline รวมแบบ rate limiter: ตัวจุดชนวนเดียวกับ aggregate เป๊ะ แต่ผลลัพธ์ไม่ใช่การ
        // Flag รายต้นทาง ดู OnWindow ที่เปิด/ปิดตัวจำกัดอัตรารวมแทน
        g_detector = Create<AggregateThresholdDetector>(static_cast<double>(g_attackThreshold));
    }
    else if (defense == "aggregate_sig")
    {
        // round 7: ตัวจุดชนวนเดียวกับ aggregate เป๊ะ ผลลัพธ์คือ signature limiter ดู OnWindow
        g_detector = Create<AggregateThresholdDetector>(static_cast<double>(g_attackThreshold));
    }
    else if (defense == "flowspec")
    {
        // round 8: ตัวจุดชนวนเดียวกับ aggregate เป๊ะ ผลลัพธ์คือกฎทิ้งแบบ FlowSpec ดู OnWindow
        if (g_ingressViews)
        {
            // campaign 21: one trigger per view
            for (uint32_t k = 0; k < g_viewCount; ++k)
            {
                g_viewDetectors.push_back(Create<AggregateThresholdDetector>(viewTk(k)));
            }
            g_detector = g_viewDetectors[0]; // non-null marks "a detector exists"; OnWindow uses g_viewDetectors
        }
        else
        {
            g_detector = Create<AggregateThresholdDetector>(static_cast<double>(g_attackThreshold));
        }
    }
    else if (defense == "hashlimit")
    {
        // round 7: always-on ไม่ต้องมี detector (limiter เปิดตั้งแต่ต้น) แบบ triggered ใช้ trigger รวมเดิม
        if (hlTriggered)
        {
            g_detector = Create<AggregateThresholdDetector>(static_cast<double>(g_attackThreshold));
        }
    }
    else if (defense == "twolevel_thr")
    {
        // สองระดับแบบไม่ใช้ ML: ตัวจุดชนวนรวมเดิม + เกณฑ์ pkt_rate รายต้นทางที่ลดลงขณะจุดชนวนทำงาน
        if (g_ingressViews)
        {
            // campaign 21: one two-level detector per view, same factory as below with the view threshold
            for (uint32_t k = 0; k < g_viewCount; ++k)
            {
                if (level2Feature == "byte_rate")
                {
                    Ptr<TwoLevelThresholdDetector> d = Create<TwoLevelThresholdDetector>(
                        Create<AggregateThresholdDetector>(viewTk(k)),
                        bpsLevel2,
                        bpsLevel2Low);
                    d->SetFeatureIndex(1);
                    g_viewDetectors.push_back(d);
                }
                else
                {
                    g_viewDetectors.push_back(Create<TwoLevelThresholdDetector>(
                        Create<AggregateThresholdDetector>(viewTk(k)),
                        ppsLevel2,
                        ppsLevel2Low));
                }
            }
            g_detector = g_viewDetectors[0];
        }
        else if (level2Feature == "byte_rate")
        {
            // round 7: ระดับ 2 ใช้ byte_rate (เกณฑ์หน่วยไบต์/วินาที)
            Ptr<TwoLevelThresholdDetector> d = Create<TwoLevelThresholdDetector>(
                Create<AggregateThresholdDetector>(static_cast<double>(g_attackThreshold)),
                bpsLevel2,
                bpsLevel2Low);
            d->SetFeatureIndex(1);
            g_detector = d;
        }
        else
        {
            g_detector = Create<TwoLevelThresholdDetector>(
                Create<AggregateThresholdDetector>(static_cast<double>(g_attackThreshold)),
                ppsLevel2,
                ppsLevel2Low);
        }
    }
    else if (defense == "ml" || defense == "closedloop" || defense == "twolevel" ||
             defense == "twolevel_cl")
    {
        try
        {
            Ptr<TreeEnsembleDetector> attributor = TreeEnsembleDetector::LoadFromFile(modelFile);
            if (defense == "twolevel" || defense == "twolevel_cl")
            {
                if (tauLow >= 0.0)
                {
                    attributor->SetThresholdLow(tauLow); // round 3 (S2)
                }
                // วิธีที่เสนอ (Stage D): ระดับ 1 ใช้เกณฑ์รวมจาก --threshold ตัวเดียวกับ
                // --defense=aggregate เพื่อให้เทียบกันได้ตรงๆ ว่า "ตัวจุดชนวนเดียวกัน
                // แต่ต่างกันที่วิธีชี้ตัวผู้กระทำ" ให้ผลต่างกันแค่ไหน
                // ระดับ 2 ใช้โมเดลตัวเดียวกับ --defense=ml เป๊ะ ไม่ได้เทรนใหม่
                g_detector = Create<TwoLevelDetector>(
                    Create<AggregateThresholdDetector>(static_cast<double>(g_attackThreshold)),
                    attributor);
            }
            else
            {
                g_detector = attributor;
            }
        }
        catch (const std::exception& e)
        {
            std::cerr << "lab7_closed_loop_ids: โหลดโมเดลจาก \"" << modelFile << "\" ไม่สำเร็จ: " << e.what()
                      << std::endl;
            return 1;
        }
    }
    else if (defense == "oracle")
    {
        g_detector = Create<OracleDetector>();
    }
    // defense == "none" -> g_detector เป็น nullptr โดยตั้งใจ

    // --- เปิดไฟล์ feature CSV (สัญญากับ tools/train_ids_model.py ดู §5.2) ---
    g_featureCsvEnabled = !featureCsvPath.empty();
    if (g_featureCsvEnabled)
    {
        bool isNew = !std::ifstream(featureCsvPath.c_str()).good();
        g_featureCsv.open(featureCsvPath.c_str(), std::ios::app);
        // ค่าเริ่มต้นของ ostream คือ 6 หลักนัยสำคัญ ซึ่งน้อยเกินไปสำหรับไฟล์ที่ใช้เทรนโมเดล:
        // ตอนเทรนโมเดลเห็นค่าที่ถูกปัดแล้ว แต่ตอน inference ในการจำลองมันเห็น double เต็ม
        // ความละเอียด ถ้าค่าใดตกคร่อมเกณฑ์ของต้นไม้พอดี ผลจะต่างกันระหว่างเทรนกับใช้จริง
        // 17 หลักคือความละเอียดที่ทำให้ double วนกลับมาเท่าเดิมได้เป๊ะ จึงตัดปัญหานี้ทิ้งทั้งชั้น
        g_featureCsv << std::setprecision(17);
        if (isNew)
        {
            g_featureCsv << kFeatureHeader << (g_extendedCsv ? kFeatureHeaderExt : "") << "\n";
        }
    }

    FlowMonitorHelper flowmon;
    Ptr<FlowMonitor> monitor = flowmon.InstallAll();

    g_monitor = monitor;
    g_classifier = DynamicCast<Ipv4FlowClassifier>(flowmon.GetClassifier());
    if (!csvPrefix.empty())
    {
        std::string tsPath = csvPrefix + "_timeseries.csv";
        bool isNew = !std::ifstream(tsPath.c_str()).good();
        g_tsFile.open(tsPath.c_str(), std::ios::app);
        if (isNew)
        {
            g_tsFile << "scenario,seed,time_s,legit_mbps,attack_mbps,legit_delay_ms,alerts_cum,"
                        "lambda_now,flagged_sources,legit_dropped_pkts"
                     << (g_extendedCsv ? ",attacker_stage,exempt_sources" : "")
                     << (g_goodputCols ? ",legit_goodput_mbps" : "") << "\n";
        }
        Simulator::Schedule(Seconds(g_sampleInterval), &SampleMetrics);
    }

    std::cout << "เริ่มการจำลอง... (Starting simulation...) defense=" << defense << std::endl;
    Simulator::Stop(Seconds(simTime + 1.0));
    Simulator::Run();

    monitor->CheckForLostPackets();
    Ptr<Ipv4FlowClassifier> classifier = DynamicCast<Ipv4FlowClassifier>(flowmon.GetClassifier());
    std::map<FlowId, FlowMonitor::FlowStats> stats = monitor->GetFlowStats();

    std::cout << "\n=== ผลการจำลอง Stage B Closed-Loop IDS ===" << std::endl;

    double totalLegitRx = 0, totalAttackRx = 0;
    uint64_t legitTx = 0, legitRx = 0, attackTx = 0, attackRx = 0;
    double legitDelaySumSec = 0.0;

    for (const auto& i : stats)
    {
        Ipv4FlowClassifier::FiveTuple t = classifier->FindFlow(i.first);
        std::string sourceType = "Unknown";
        int fclass = FlowClass(t);
        if (fclass == 1)
        {
            sourceType = "Legitimate Client";
            totalLegitRx += i.second.rxBytes;
            legitTx += i.second.txPackets;
            legitRx += i.second.rxPackets;
            legitDelaySumSec += i.second.delaySum.GetSeconds();
        }
        else if (fclass == 2)
        {
            sourceType = "Attacker";
            totalAttackRx += i.second.rxBytes;
            attackTx += i.second.txPackets;
            attackRx += i.second.rxPackets;
        }

        if (sourceType != "Unknown" && t.destinationAddress == server1Addr)
        {
            std::cout << "Flow ID: " << i.first << " (" << t.sourceAddress << " -> " << t.destinationAddress
                       << ") [" << sourceType << "]" << std::endl;
            std::cout << "  Tx Packets: " << i.second.txPackets << std::endl;
            std::cout << "  Rx Packets: " << i.second.rxPackets << std::endl;
        }
    }

    std::cout << "\nสรุปการรับข้อมูลที่ Server1 (เหยื่อ):" << std::endl;
    std::cout << "  ข้อมูลปกติ (Legitimate Data): " << totalLegitRx / 1024 / 1024 << " MB" << std::endl;
    std::cout << "  ข้อมูลโจมตี (Attack Data): " << totalAttackRx / 1024 / 1024 << " MB" << std::endl;
    std::cout << "  IDS Alerts (windows flagged): " << g_alertCount << std::endl;
    std::cout << "  tp=" << g_tp << " fp=" << g_fp << " tn=" << g_tn << " fn=" << g_fn << std::endl;
    std::cout << "  mitigation_drops=" << g_policy->GetDropCount()
               << " legit_drops_by_mitigation=" << g_policy->GetLegitDropCount() << std::endl;

    if (!csvPrefix.empty())
    {
        double window = simTime - 2.0;
        double legitThroughputMbps = (window > 0) ? (totalLegitRx * 8.0 / window / 1e6) : 0.0;
        double attackThroughputMbps = (window > 0) ? (totalAttackRx * 8.0 / window / 1e6) : 0.0;
        double legitMeanDelayMs = (legitRx > 0) ? (legitDelaySumSec / legitRx) * 1000.0 : 0.0;
        double legitLossPct = (legitTx > 0) ? ((double)(legitTx - legitRx) * 100.0 / legitTx) : 0.0;

        // precision/recall เขียน 0 เมื่อตัวหารเป็นศูนย์ แทนที่จะปล่อยให้เป็น NaN
        // (เช่น --defense=none ที่ tp=fp=tn=fn=0 ตลอด เพราะไม่มีตัวตรวจจับให้คะแนนเลย)
        double precision = (g_tp + g_fp > 0) ? (static_cast<double>(g_tp) / (g_tp + g_fp)) : 0.0;
        double recall = (g_tp + g_fn > 0) ? (static_cast<double>(g_tp) / (g_tp + g_fn)) : 0.0;

        std::ostringstream queueMaxSizeStr;
        if (innerQdisc == "fqcodel" || innerQdisc == "fqhost")
        {
            // round 7: คิวแม่ของ wrapper เป็น NO_LIMITS (GetMaxSize จะ fatal) จึงรายงานขนาดของ child
            queueMaxSizeStr << qdiscs.Get(0)->GetQueueDiscClass(0)->GetQueueDisc()->GetMaxSize();
        }
        else
        {
            queueMaxSizeStr << qdiscs.Get(0)->GetMaxSize();
        }

        std::string sumPath = csvPrefix + "_summary.csv";
        bool isNew = !std::ifstream(sumPath.c_str()).good();
        std::ofstream sum(sumPath.c_str(), std::ios::app);
        if (isNew)
        {
            sum << "scenario,seed,num_attackers,num_clients,attack_rate,legit_rate,threshold,sim_time,"
                << "legit_tx_pkts,legit_rx_pkts,legit_loss_pct,legit_mean_delay_ms,legit_throughput_mbps,"
                << "attack_tx_pkts,attack_rx_pkts,attack_throughput_mbps,ids_alerts,"
                << "defense,lambda_init,lambda_final,tp,fp,tn,fn,precision,recall,mitigation_drops,"
                << "legit_drops_by_mitigation,first_detect_time,first_mitigate_time,queue_max_size,"
                << "evade_size,evade_port,evade_shape";
            if (g_extendedCsv)
            {
                sum << ",legit_transport,attacker_mode,attack_start,attack_stop,holdout_eps,holdout_spell,"
                    << "holdout_max_concurrent,exempt_attack_pkts,exempt_legit_pkts,attacker_final_stage,"
                    << "attacker_stage1_time,attacker_stage2_time,attack_nominal_bps_s0,"
                    << "attack_nominal_bps_s1,attack_nominal_bps_s2,attack_tx_bytes_app,tcp_segment_size,"
                    << "tcp_min_rto";
            }
            if (round3Csv)
            {
                sum << ",bg_drops_by_mitigation,decision_key";
            }
            if (round7Csv)
            {
                sum << ",legit_drops_by_queue,bg_drops_by_queue,attack_drops_by_queue,inner_qdisc,hl_rate,"
                    << "port_split,server_rate,level2_feature,keys_max,score_us_mean,server_qdisc,"
                    << "legit_goodput_mbps";
            }
            sum << "\n";
        }
        sum << g_scenario << "," << g_seed << "," << numAttackers << "," << numClients << "," << attackRate
            << "," << legitRate << "," << g_attackThreshold << "," << simTime << "," << legitTx << ","
            << legitRx << "," << legitLossPct << "," << legitMeanDelayMs << "," << legitThroughputMbps << ","
            << attackTx << "," << attackRx << "," << attackThroughputMbps << "," << g_alertCount << ","
            << g_defense << "," << g_lambdaInit << "," << g_policy->GetLambda() << "," << g_tp << "," << g_fp
            << "," << g_tn << "," << g_fn << "," << precision << "," << recall << ","
            << g_policy->GetDropCount() << "," << g_policy->GetLegitDropCount() << "," << g_firstDetectTime
            << "," << g_firstMitigateTime << "," << queueMaxSizeStr.str() << ","
            << (evadeSize ? 1 : 0) << "," << (evadePort ? 1 : 0) << "," << (evadeShape ? 1 : 0);
        if (g_extendedCsv)
        {
            const bool r = static_cast<bool>(g_reactive);
            sum << "," << legitTransport << "," << attackerMode << "," << g_attackStartSec << ","
                << g_attackStopSec << "," << holdoutEps << "," << holdoutSpell << "," << holdoutMaxConcurrent
                << "," << g_policy->GetExemptAttackPkts() << "," << g_policy->GetExemptLegitPkts() << ","
                << (r ? g_reactive->GetStage() : 0) << "," << (r ? g_reactive->GetStageTime(1) : -1.0) << ","
                << (r ? g_reactive->GetStageTime(2) : -1.0) << "," << (r ? g_reactive->NominalTotalBps(0) : 0)
                << "," << (r ? g_reactive->NominalTotalBps(1) : 0) << ","
                << (r ? g_reactive->NominalTotalBps(2) : 0) << "," << (r ? g_reactive->GetTxBytes() : 0) << ","
                << tcpSegmentSize << "," << tcpMinRto;
        }
        if (round3Csv)
        {
            sum << "," << g_policy->GetBackgroundDropCount() << "," << decisionKey;
        }
        if (round7Csv)
        {
            const double scoreUsMean =
                (g_profile && g_profileCount > 0) ? g_profileSumUs / static_cast<double>(g_profileCount) : 0.0;
            sum << "," << g_queueDropLegit << "," << g_queueDropBg << "," << g_queueDropAttack << ","
                << innerQdisc << "," << hlRate << "," << portSplit << "," << serverRate << "," << level2Feature
                << "," << (g_profile ? g_keysMax : 0) << "," << scoreUsMean
                << "," << serverQdisc << ","
                << ((window > 0) ? (g_goodputBytes * 8.0 / window / 1e6) : 0.0);
        }
        sum << "\n";
        sum.close();
        std::cout << "  [CSV] เขียนผลลงไฟล์: " << sumPath << std::endl;
    }
    if (g_tsFile.is_open())
    {
        g_tsFile.close();
    }
    if (g_featureCsv.is_open())
    {
        g_featureCsv.close();
    }

    if (accessRouters > 0)
    {
        // round 20: ตัวนับสำหรับ gate (stdout เท่านั้น ไม่แตะสคีมา CSV) forwarded = แพ็กเก็ตที่ qdisc ของลิงก์ access -> edge
        // ส่งออกจริง; drops = qdisc ทั้งสองทิศ + qdisc ฝั่งโฮสต์ของ access router + คิวอุปกรณ์ p2p ทุกตัวที่ตรวจ
        uint64_t hostQdiscDrops = 0;
        for (const auto& q : accessHostQdiscs)
        {
            hostQdiscDrops += q->GetStats().nTotalDroppedPackets;
        }
        uint64_t devQueueDrops = 0;
        for (const auto& d : accessAuditDevices)
        {
            Ptr<PointToPointNetDevice> p = DynamicCast<PointToPointNetDevice>(d);
            if (p && p->GetQueue())
            {
                devQueueDrops += p->GetQueue()->GetTotalDroppedPackets();
            }
        }
        uint64_t qdiscDrops = hostQdiscDrops;
        for (uint32_t k = 0; k < accessRouters; ++k)
        {
            const auto up = accessUpQdiscs[k].Get(0)->GetStats();
            const auto down = accessDownQdiscs[k].Get(0)->GetStats();
            qdiscDrops += up.nTotalDroppedPackets + down.nTotalDroppedPackets;
            std::cout << "[access] router=" << k << " delay_ms=" << accessDelayMs[k]
                      << " fwd_to_edge_pkts=" << up.nTotalSentPackets
                      << " fwd_from_edge_pkts=" << down.nTotalSentPackets
                      << " up_qdisc_drops=" << up.nTotalDroppedPackets
                      << " down_qdisc_drops=" << down.nTotalDroppedPackets << std::endl;
        }
        std::cout << "[access] hostfacing_qdisc_drops=" << hostQdiscDrops
                  << " device_queue_drops=" << devQueueDrops << " total_qdisc_drops=" << qdiscDrops << std::endl;
    }

    Simulator::Destroy();
    return 0;
}
