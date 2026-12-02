/*
 * ids_reactive_attacker_test.cc - เทสต์ผู้โจมตีที่ปรับตัวของ paper 2 (spec §2.3)
 *
 * ส่วน 1: EscalationRule แบบ pure logic
 * ส่วน 2: AttackSource ส่งได้อัตราตามที่ตั้ง (แบบคงที่ต้องตรงเป๊ะ ส่วนแบบ shaped ตรงโดยเฉลี่ย)
 * ส่วน 3: ReactiveAttacker ยกระดับตามเวลาที่คาดไว้เมื่อแพ็กเก็ตของเครื่องหลักหายหลังวินาทีที่ 3
 */
#include "ids/reactive-attacker.h"

#include "ns3/applications-module.h"
#include "ns3/core-module.h"
#include "ns3/internet-module.h"
#include "ns3/network-module.h"
#include "ns3/point-to-point-module.h"

#include <cmath>
#include <iostream>
#include <set>

using namespace ns3;
using namespace ns3::lab;

static int g_fail = 0;
#define CHECK(cond, msg)                                                                         \
    do                                                                                           \
    {                                                                                            \
        if (!(cond))                                                                             \
        {                                                                                        \
            std::cerr << "FAIL: " << msg << std::endl;                                           \
            ++g_fail;                                                                            \
        }                                                                                        \
    } while (0)

// ---------- ส่วน 1 ----------
static void
TestRuleNoEscalationWhenStable()
{
    EscalationRule r(1, 2, 0.3, 2, 2);
    for (int k = 0; k < 40; ++k)
    {
        CHECK(!r.OnWindowClosed(0.6), "fraction คงที่ต้องไม่ยกระดับ (k=" << k << ")");
    }
    CHECK(r.GetStage() == 0, "stage ต้องเป็น 0");
    CHECK(std::fabs(r.GetBaseline() - 0.6) < 1e-12, "baseline = 0.6");
}

static void
TestRuleEscalationTiming()
{
    // baseline 0.6 จาก window 0,1 แล้วตกเป็น 0.3 (< 0.7*0.6 = 0.42) ตั้งแต่ window 2
    // D=1: window 2 เห็นตอน k=3 (streak 1), window 3 เห็นตอน k=4 (streak 2 -> ขั้น 1)
    // หลังยกระดับที่ k=4 นับได้ตั้งแต่ window 5: เห็นตอน k=6, 7 -> ขั้น 2 ที่ k=7
    EscalationRule r(1, 2, 0.3, 2, 2);
    std::vector<int> escalatedAt;
    for (int k = 0; k < 20; ++k)
    {
        double f = (k < 2) ? 0.6 : 0.3;
        if (r.OnWindowClosed(f))
        {
            escalatedAt.push_back(k);
        }
    }
    CHECK(escalatedAt.size() == 2, "ต้องยกระดับ 2 ครั้ง ได้ " << escalatedAt.size());
    CHECK(escalatedAt.size() == 2 && escalatedAt[0] == 4 && escalatedAt[1] == 7,
          "ต้องยกระดับที่ k=4 และ k=7");
    CHECK(r.GetStage() == 2, "stage สุดท้าย = 2 (ไม่เกิน maxStage)");
}

static void
TestRuleSingleDipAndSilentWindows()
{
    EscalationRule r(1, 2, 0.3, 2, 2);
    std::vector<double> fs = {0.6, 0.6, 0.3, 0.6, -1.0, 0.3, -1.0, 0.6, 0.6};
    for (double f : fs)
    {
        CHECK(!r.OnWindowClosed(f), "dip เดี่ยวและ window ที่ไม่ได้ส่ง (-1) ต้องไม่ทำให้ยกระดับ");
    }
    CHECK(r.GetStage() == 0, "stage ต้องเป็น 0");
}

// ---------- ส่วน 2 และ 3: topology รูปดาว source ทุกตัวต่อตรงเข้า server ----------
struct Star
{
    NodeContainer sources;
    Ptr<Node> server;
    Ipv4Address serverAddr;
    std::vector<Ipv4Address> sourceAddrs;
};

static Star
BuildStar(uint32_t numSources)
{
    // ตัวแจก address เป็น singleton ที่ Simulator::Destroy ไม่ล้าง ต้อง reset เอง
    // มิฉะนั้น topology ของเทสต์ถัดไปที่ใช้ 10.3.x.0 ซ้ำจะ abort ด้วย address collision
    Ipv4AddressGenerator::Reset();
    Star s;
    s.sources.Create(numSources);
    NodeContainer srv;
    srv.Create(1);
    s.server = srv.Get(0);
    InternetStackHelper stack;
    stack.Install(s.sources);
    stack.Install(srv);
    PointToPointHelper p2p;
    p2p.SetDeviceAttribute("DataRate", StringValue("1Gbps"));
    p2p.SetChannelAttribute("Delay", StringValue("1ms"));
    Ipv4AddressHelper addr;
    for (uint32_t i = 0; i < numSources; ++i)
    {
        NetDeviceContainer d = p2p.Install(s.sources.Get(i), s.server);
        std::ostringstream net;
        net << "10.3." << (i + 1) << ".0";
        addr.SetBase(net.str().c_str(), "255.255.255.0");
        Ipv4InterfaceContainer ic = addr.Assign(d);
        s.sourceAddrs.push_back(ic.GetAddress(0));
        if (i == 0)
        {
            s.serverAddr = ic.GetAddress(1);
        }
    }
    Ipv4GlobalRoutingHelper::PopulateRoutingTables();
    for (uint16_t port : {80, 443, 8080})
    {
        PacketSinkHelper sink("ns3::UdpSocketFactory", InetSocketAddress(Ipv4Address::GetAny(), port));
        sink.Install(s.server).Start(Seconds(0.0));
    }
    return s;
}

static Ptr<AttackSource>
AddSource(Ptr<Node> node, Ipv4Address server, int64_t stream)
{
    Ptr<AttackSource> a = CreateObject<AttackSource>();
    a->SetRemote(server);
    node->AddApplication(a);
    a->AssignStreams(stream);
    return a;
}

static void
TestConstantRate()
{
    Star s = BuildStar(1);
    Ptr<AttackSource> a = AddSource(s.sources.Get(0), s.serverAddr, 2000);
    a->Configure(8000000, {8080}, {1000}, false);
    a->SetStartTime(Seconds(1.0));
    a->SetStopTime(Seconds(11.0));
    Simulator::Stop(Seconds(12.0));
    Simulator::Run();
    // 8 Mbps / (1000 B * 8) = 1000 pps เป็นเวลา 10 วินาที ส่งใบแรกตอนเริ่มทันที
    CHECK(a->GetTxPackets() >= 9999 && a->GetTxPackets() <= 10001,
          "อัตราคงที่: ได้ " << a->GetTxPackets() << " ใบ ควรได้ 10000 +- 1");
    Simulator::Destroy();
}

static void
TestShapedMeanRate()
{
    const uint32_t n = 20;
    Star s = BuildStar(n);
    std::vector<Ptr<AttackSource>> srcs;
    for (uint32_t i = 0; i < n; ++i)
    {
        Ptr<AttackSource> a = AddSource(s.sources.Get(i), s.serverAddr, 2000 + 2 * i);
        a->Configure(1000000, {80, 443, 8080}, {536, 1200, 300}, true);
        a->SetStartTime(Seconds(1.0));
        a->SetStopTime(Seconds(301.0));
        srcs.push_back(a);
    }
    Simulator::Stop(Seconds(302.0));
    Simulator::Run();
    uint64_t bytes = 0;
    for (const auto& a : srcs)
    {
        bytes += a->GetTxBytes();
    }
    double meanBps = bytes * 8.0 / 300.0;
    CHECK(meanBps > 0.8 * 20e6 && meanBps < 1.2 * 20e6,
          "shaped: อัตราเฉลี่ยรวม " << meanBps << " ต้องอยู่ใน 20 Mbps +- 20%");
    Simulator::Destroy();
}

// ส่วน 3: จำลอง mitigation ที่ทิ้งเครื่องหลักทั้งหมดตั้งแต่วินาทีที่ 3
static Ptr<ReactiveAttacker> g_ra;
static std::set<Ipv4Address> g_primary;

static void
OnSinkRx(Ptr<const Packet> p, const Address& from)
{
    Ipv4Address src = InetSocketAddress::ConvertFrom(from).GetIpv4();
    bool dropped = Simulator::Now().GetSeconds() >= 3.0 && g_primary.count(src) > 0;
    if (!dropped)
    {
        g_ra->NotifyDelivered(1);
    }
}

static void
TestLadder()
{
    Star s = BuildStar(4); // pool 4 เครื่อง เครื่องหลัก 2 เครื่อง
    std::vector<Ptr<AttackSource>> pool;
    for (uint32_t i = 0; i < 4; ++i)
    {
        Ptr<AttackSource> a = AddSource(s.sources.Get(i), s.serverAddr, 2000 + 2 * i);
        a->SetStartTime(Seconds(1.0));
        a->SetStopTime(Seconds(20.0));
        pool.push_back(a);
    }
    g_primary = {s.sourceAddrs[0], s.sourceAddrs[1]};
    std::vector<AttackStageSpec> stages = {
        {2, {8080}, {1024}, false},
        {4, {8080}, {1024}, false},
        {4, {80, 443, 8080}, {536, 1200, 300}, true},
    };
    g_ra = CreateObject<ReactiveAttacker>();
    g_ra->Setup(pool, 8000000, stages, EscalationRule(1, 2, 0.3, 2, 2), -1);
    g_ra->Start(1.0, 20.0);
    for (uint32_t i = 0; i < s.server->GetNApplications(); ++i)
    {
        s.server->GetApplication(i)->TraceConnectWithoutContext("Rx", MakeCallback(&OnSinkRx));
    }
    Simulator::Stop(Seconds(21.0));
    Simulator::Run();
    // window k = [1+k, 2+k) baseline จาก window 0,1 = 1.0
    // ขั้น 0: window 2 ([3,4)) เป็นต้นไป fraction = 0 -> ยกระดับตอนปิด k=4 = วินาทีที่ 6
    // ขั้น 1: เครื่องหลักยังโดนทิ้ง fraction = 0.5 < 0.7 -> ยกระดับตอนปิด k=7 = วินาทีที่ 9
    CHECK(std::fabs(g_ra->GetStageTime(1) - 6.0) < 1e-9, "ขั้น 1 ต้องเริ่มที่ 6 s ได้ " << g_ra->GetStageTime(1));
    CHECK(std::fabs(g_ra->GetStageTime(2) - 9.0) < 1e-9, "ขั้น 2 ต้องเริ่มที่ 9 s ได้ " << g_ra->GetStageTime(2));
    CHECK(g_ra->NominalTotalBps(0) == 8000000 && g_ra->NominalTotalBps(1) == 8000000 &&
              g_ra->NominalTotalBps(2) == 8000000,
          "แรงรวมตามที่ตั้งต้องเท่ากันทุกขั้น");
    Simulator::Destroy();
    g_ra = nullptr;
}

int
main(int argc, char* argv[])
{
    CommandLine cmd;
    cmd.Parse(argc, argv);
    RngSeedManager::SetSeed(1);
    RngSeedManager::SetRun(1);

    TestRuleNoEscalationWhenStable();
    TestRuleEscalationTiming();
    TestRuleSingleDipAndSilentWindows();
    TestConstantRate();
    TestShapedMeanRate();
    TestLadder();

    if (g_fail > 0)
    {
        std::cerr << g_fail << " check(s) failed" << std::endl;
        return 1;
    }
    std::cout << "PASS" << std::endl;
    return 0;
}
