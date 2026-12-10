/*
 * ids_policy_test.cc - unit test ของ exploration holdout ใน MitigationPolicy (paper 2 spec §4.1)
 *
 * ไม่ต้องเดินเวลาจำลอง เรียก method ของ policy ตรงๆ แล้วตรวจผล
 * แต่ละข้อแยกเป็นฟังก์ชัน และนับข้อที่ fail แล้ว exit ไม่ศูนย์ถ้ามีข้อใด fail
 */
#include "ids/mitigation-actuator.h"

#include "ns3/core-module.h"
#include "ns3/simulator.h"

#include <cmath>
#include <iostream>
#include <vector>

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

static Ptr<MitigationPolicy>
MakePolicy(double lambda)
{
    Ptr<MitigationPolicy> p = CreateObject<MitigationPolicy>();
    p->AssignStreams(4000);
    p->SetLegitPrefix(Ipv4Address("10.2.0.0"), Ipv4Mask("255.255.0.0"));
    p->SetAttackerPrefix(Ipv4Address("10.3.0.0"), Ipv4Mask("255.255.0.0"));
    p->SetLambda(lambda);
    return p;
}

// ข้อ 1: ε = 0 ต้องได้ลำดับการทิ้งเท่ากับ policy ที่ไม่ได้เรียก SetHoldout เลย
static void
TestEpsZeroIsNoop()
{
    Ptr<MitigationPolicy> a = MakePolicy(0.5);
    Ptr<MitigationPolicy> b = MakePolicy(0.5);
    b->SetHoldout(0.0, 5, 1);
    CHECK(!b->HoldoutEnabled(), "eps=0 ต้องไม่เปิด holdout");
    Ipv4Address s("10.3.1.1");
    a->Flag(s);
    b->Flag(s);
    b->CommitWindow(0);
    for (int i = 0; i < 1000; ++i)
    {
        CHECK(a->ShouldDrop(s) == b->ShouldDrop(s), "eps=0 ลำดับการทิ้งต้องเท่าเดิม (i=" << i << ")");
    }
    CHECK(b->GetExemptCount() == 0, "eps=0 ต้องไม่มี exempt");
    // eps=0 ไม่สุ่ม แต่ source ที่ถูก flag และถูกทิ้งจริงมี propensity 0 (ดู TestEpsZeroPropensity)
    CHECK(b->Propensity(s) == 0.0, "eps=0 source ที่ถูก flag และทิ้ง propensity ต้องเป็น 0");
}

// ข้อ 2: ε = 1 และยกเว้นพร้อมกันได้มาก ทุก spell ใหม่ต้องได้ยกเว้น และไม่มีการทิ้งเลย
static void
TestEpsOneExemptsAll()
{
    Ptr<MitigationPolicy> p = MakePolicy(1.0);
    p->SetHoldout(1.0, 5, 100);
    std::vector<Ipv4Address> srcs = {Ipv4Address("10.3.1.1"), Ipv4Address("10.3.2.1"),
                                     Ipv4Address("10.3.3.1")};
    for (const auto& s : srcs)
    {
        p->Flag(s);
    }
    p->CommitWindow(0);
    CHECK(p->GetExemptCount() == 3, "eps=1 ต้องยกเว้นครบ 3 source");
    for (const auto& s : srcs)
    {
        CHECK(p->IsExempt(s), "source ต้องอยู่ใน exempt");
        CHECK(!p->ShouldDrop(s), "source ที่ได้ยกเว้นต้องไม่ถูกทิ้ง");
        CHECK(p->Propensity(s) == 1.0, "eps=1 propensity = 1");
    }
    CHECK(p->GetDropCount() == 0, "ต้องไม่มีการทิ้ง");
    CHECK(p->GetExemptAttackPkts() == 3, "นับแพ็กเก็ตโจมตีที่ได้ยกเว้น 3 ใบ");
    CHECK(p->GetExemptLegitPkts() == 0, "ไม่มีแพ็กเก็ตผู้ใช้ที่ได้ยกเว้น");
}

// ข้อ 3: maxConcurrent = 1 ต้องยกเว้นได้แค่ source แรกตามลำดับของ std::set
static void
TestMaxConcurrent()
{
    Ptr<MitigationPolicy> p = MakePolicy(1.0);
    p->SetHoldout(1.0, 5, 1);
    p->Flag(Ipv4Address("10.3.2.1"));
    p->Flag(Ipv4Address("10.3.1.1"));
    p->Flag(Ipv4Address("10.3.3.1"));
    p->CommitWindow(0);
    CHECK(p->GetExemptCount() == 1, "ยกเว้นพร้อมกันได้แค่ 1");
    CHECK(p->IsExempt(Ipv4Address("10.3.1.1")), "ตัวแรกตามลำดับ address ต้องได้ยกเว้น");
    CHECK(p->Propensity(Ipv4Address("10.3.2.1")) == 0.0, "ตัวที่ไม่ได้ยกเว้น propensity = 0");
    CHECK(p->ShouldDrop(Ipv4Address("10.3.2.1")), "lambda=1 ตัวที่ไม่ได้ยกเว้นต้องถูกทิ้ง");
}

// ข้อ 4: spell ที่ยังต่อเนื่องไม่สุ่มใหม่ และ exemption หมดอายุหลัง H window พอดี
static void
TestSpellAndExpiry()
{
    Ptr<MitigationPolicy> p = MakePolicy(1.0);
    p->SetHoldout(1.0, 2, 1);
    Ipv4Address a("10.3.1.1");
    p->Flag(a);
    p->CommitWindow(0); // spell ใหม่ ยกเว้นระหว่าง window 1 และ 2
    CHECK(p->IsExempt(a), "window 1: ยกเว้น");
    p->ClearFlags();
    p->Flag(a);
    p->CommitWindow(1);
    CHECK(p->IsExempt(a), "window 2: ยังยกเว้น");
    p->ClearFlags();
    p->Flag(a);
    p->CommitWindow(2); // หมดอายุ และเป็น spell เดิม จึงไม่สุ่มใหม่
    CHECK(!p->IsExempt(a), "window 3: หมดอายุแล้ว");
    CHECK(p->ShouldDrop(a), "window 3: ถูกทิ้งเพราะ spell เดิมยังไม่จบ");
    // หลังหมดอายุ source ถูกทิ้งจริงแล้ว จึงไม่ใช่ "ไม่เคยโดน mitigation" อีกต่อไป propensity ต้องเป็น 0
    CHECK(p->Propensity(a) == 0.0, "ยกเว้นหมดอายุขณะ spell ยังอยู่ propensity ต้องเป็น 0");
}

// ε = 0: ไม่มี RNG แต่ bookkeeping ของ propensity ต้องทำงาน source ที่ถูก flag (ถูกทิ้ง) ได้ 0
static void
TestEpsZeroPropensity()
{
    Ptr<MitigationPolicy> p = MakePolicy(1.0);
    p->SetHoldout(0.0, 5, 1);
    Ipv4Address flagged("10.3.1.1");
    Ipv4Address clean("10.2.1.1");
    p->Flag(flagged);
    p->CommitWindow(0);
    CHECK(p->Propensity(flagged) == 0.0, "eps=0: source ที่ถูก flag และทิ้ง propensity ต้องเป็น 0");
    CHECK(p->Propensity(clean) == 1.0, "eps=0: source ที่ไม่เคยถูก flag propensity ต้องเป็น 1");
}

// ข้อ 5: spell ใหม่หลังช่วงว่างต้องสุ่มใหม่ และ propensity เป็นผลคูณของทุก spell
static void
TestPropensityProduct()
{
    Ptr<MitigationPolicy> p = MakePolicy(1.0);
    p->SetHoldout(0.5, 1, 1);
    Ipv4Address a("10.3.1.1");
    bool e1 = false, e2 = false;
    p->Flag(a);
    p->CommitWindow(0);
    e1 = p->IsExempt(a);
    p->ClearFlags();
    p->CommitWindow(1); // ไม่โดน flag ใน window นี้ spell แรกจบ
    p->ClearFlags();
    p->Flag(a);
    p->CommitWindow(2); // spell ที่สอง
    e2 = p->IsExempt(a);
    double expected = (e1 ? 0.5 : 0.0) * (e2 ? 0.5 : 0.0);
    CHECK(std::fabs(p->Propensity(a) - expected) < 1e-12,
          "propensity ต้องเป็นผลคูณ: ได้ " << p->Propensity(a) << " ควรได้ " << expected);
}

// ข้อ 6: แพ็กเก็ตของผู้ใช้จริงที่ได้ยกเว้นต้องถูกนับแยก
static void
TestLegitExemptCounter()
{
    Ptr<MitigationPolicy> p = MakePolicy(1.0);
    p->SetHoldout(1.0, 5, 1);
    Ipv4Address u("10.2.1.1");
    p->Flag(u);
    p->CommitWindow(0);
    p->ShouldDrop(u);
    p->ShouldDrop(u);
    CHECK(p->GetExemptLegitPkts() == 2, "นับแพ็กเก็ตผู้ใช้ที่ได้ยกเว้น 2 ใบ");
    CHECK(p->GetLegitDropCount() == 0, "ผู้ใช้ที่ได้ยกเว้นต้องไม่ถูกนับเป็น legit drop");
}

// ข้อ 7: สัดส่วนที่ได้ยกเว้นต้องใกล้ ε (2000 spell อิสระ)
static void
TestExemptFrequency()
{
    Ptr<MitigationPolicy> p = MakePolicy(1.0);
    p->SetHoldout(0.1, 1, 100000);
    uint32_t exempt = 0;
    const uint32_t n = 2000;
    for (uint32_t i = 0; i < n; ++i)
    {
        Ipv4Address s(0x0A030000u + i + 1); // 10.3.x.y คนละตัวทุกรอบ
        p->ClearFlags();
        p->Flag(s);
        p->CommitWindow(2 * i);
        exempt += p->IsExempt(s) ? 1 : 0;
        p->ClearFlags();
        p->CommitWindow(2 * i + 1); // ให้ exemption หมดอายุก่อนรอบถัดไป
    }
    double frac = static_cast<double>(exempt) / n;
    CHECK(frac > 0.08 && frac < 0.12, "สัดส่วนที่ได้ยกเว้น " << frac << " ต้องอยู่ใน (0.08, 0.12)");
}

// campaign 21: per-view FlowSpec rule drops a matching packet only from sources of that view
static void
TestFlowspecPerView()
{
    Ptr<MitigationPolicy> p = MakePolicy(0.0);
    const Ipv4Address v0("10.2.0.1");
    const Ipv4Address v1("10.2.0.2");
    const Ipv4Address unknown("10.9.9.9");
    const Ipv4Address victim("10.1.0.1");
    p->SetFlowspecViewCount(2);
    p->SetSourceView(v0, 0);
    p->SetSourceView(v1, 1);
    CHECK(!p->FlowspecActive(), "per-view: no active rule at start");
    p->SetFlowspecRuleView(1, victim, 0, 100, 120);
    p->SetFlowspecActiveView(1, true);
    CHECK(p->FlowspecActive(), "per-view: active when any view is active");
    CHECK(!p->AdmitFlowspec(v1, victim, 17, 5000, 110), "per-view: view-1 source matching the rule must be dropped");
    CHECK(p->AdmitFlowspec(v0, victim, 17, 5000, 110), "per-view: view-0 source must not match the view-1 rule");
    CHECK(p->AdmitFlowspec(unknown, victim, 17, 5000, 110), "per-view: unknown source belongs to view 0");
    CHECK(p->AdmitFlowspec(v1, victim, 17, 5000, 200), "per-view: length outside the rule is admitted");
    CHECK(p->GetDropCount() == 1, "per-view: exactly one drop counted");
    p->SetFlowspecActiveView(1, false);
    CHECK(p->AdmitFlowspec(v1, victim, 17, 5000, 110), "per-view: inactive rule admits");
}

// campaign 22: FlowSpec rate action. 100 B packets, 100 per second for 2 s against 8000 bps (1000 B/s):
// the bucket (depth floor 1500 B, starts full) admits 1500 + 2 * 1000 = 3500 B, i.e. about 35 packets;
// with 0 bps (discard) every matched packet is dropped.
static uint32_t
RunFlowspecRate(uint64_t bps, uint64_t& drops)
{
    Ptr<MitigationPolicy> p = MakePolicy(0.0);
    const Ipv4Address src("10.2.0.1");
    const Ipv4Address victim("10.1.0.1");
    p->SetFlowspecRule(victim, 0, 100, 120);
    p->SetFlowspecRateLimit(bps);
    p->SetFlowspecActive(true);
    uint32_t admitted = 0;
    for (uint32_t i = 0; i < 200; ++i)
    {
        Simulator::Schedule(Seconds(i * 0.01), [&]() {
            if (p->AdmitFlowspec(src, victim, 17, 5000, 100))
            {
                ++admitted;
            }
        });
    }
    Simulator::Run();
    Simulator::Destroy();
    drops = p->GetDropCount();
    return admitted;
}

static void
TestFlowspecRateLimit()
{
    uint64_t drops = 0;
    const uint32_t admitted = RunFlowspecRate(8000, drops);
    std::cout << "flowspec rate 8000 bps: admitted " << admitted << " of 200 (expected about 35), dropped " << drops
              << std::endl;
    CHECK(admitted >= 33 && admitted <= 37, "rate action: admitted " << admitted << " packets, expected 33..37");
    CHECK(admitted + drops == 200, "rate action: admitted + dropped must be 200");
    const uint32_t admitted0 = RunFlowspecRate(0, drops);
    std::cout << "flowspec rate 0 bps: admitted " << admitted0 << " of 200 (expected 0), dropped " << drops << std::endl;
    CHECK(admitted0 == 0, "rate action with 0 bps: every matched packet must be dropped");
    CHECK(drops == 200, "rate action with 0 bps: 200 drops expected");
}

int
main(int argc, char* argv[])
{
    CommandLine cmd;
    cmd.Parse(argc, argv);
    RngSeedManager::SetSeed(1);
    RngSeedManager::SetRun(1);

    TestEpsZeroIsNoop();
    TestEpsOneExemptsAll();
    TestMaxConcurrent();
    TestSpellAndExpiry();
    TestEpsZeroPropensity();
    TestPropensityProduct();
    TestLegitExemptCounter();
    TestExemptFrequency();
    TestFlowspecPerView();
    TestFlowspecRateLimit();

    if (g_fail > 0)
    {
        std::cerr << g_fail << " check(s) failed" << std::endl;
        return 1;
    }
    std::cout << "PASS" << std::endl;
    return 0;
}
