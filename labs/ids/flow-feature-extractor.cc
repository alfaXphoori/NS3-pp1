/*
 * flow-feature-extractor.cc - ตัวสกัด Feature ของ Stage B (ครึ่งขาสังเกตการณ์)
 *
 * เอกสารออกแบบ: docs/specs/2026-09-05-stage-b-closed-loop-ids-design.md §3
 */

#include "flow-feature-extractor.h"

#include "ns3/abort.h"
#include "ns3/ipv4-header.h"
#include "ns3/log.h"
#include "ns3/simulator.h"
#include "ns3/tcp-header.h"
#include "ns3/udp-header.h"

#include <algorithm>
#include <cmath>
#include <limits>

namespace ns3
{
namespace lab
{

NS_LOG_COMPONENT_DEFINE("FlowFeatureExtractor");

FlowFeatureExtractor::FlowFeatureExtractor(double windowSec, uint32_t numSubWindows)
    : m_windowSec(windowSec),
      m_numSubWindows(numSubWindows),
      m_attackerNet(Ipv4Address::GetAny()),
      m_attackerMask(Ipv4Mask::GetZero()),
      m_attackerPrefixSet(false),
      m_attackStart(-std::numeric_limits<double>::infinity()),
      m_attackStop(std::numeric_limits<double>::infinity()),
      m_keyBySourceOnly(false),
      m_sampleN(1),
      m_windowStart(0.0)
{
}

void
FlowFeatureExtractor::SetIngressInterfaces(const std::set<uint32_t>& ifs)
{
    m_ingressIfs = ifs;
}

void
FlowFeatureExtractor::SetAttackerPrefix(Ipv4Address net, Ipv4Mask mask)
{
    m_attackerNet = net;
    m_attackerMask = mask;
    m_attackerPrefixSet = true;
}

void
FlowFeatureExtractor::SetAttackInterval(double startSec, double stopSec)
{
    m_attackStart = startSec;
    m_attackStop = stopSec;
}

void
FlowFeatureExtractor::SetKeyBySourceOnly(bool enable)
{
    m_keyBySourceOnly = enable;
}

void
FlowFeatureExtractor::SetSampling(uint32_t n, Ptr<UniformRandomVariable> rv)
{
    m_sampleN = (n < 1) ? 1 : n;
    m_sampleRv = rv;
}

void
FlowFeatureExtractor::SetWindowCallback(Callback<void, const std::vector<FlowWindow>&> cb)
{
    m_windowCb = cb;
}

void
FlowFeatureExtractor::OnIpv4Rx(Ptr<const Packet> p, Ptr<Ipv4> ipv4, uint32_t iface)
{
    (void)ipv4; // Signature ต้องตรงกับ Trace source เป๊ะ แต่เราไม่ต้องใช้ตัวนี้

    // กรองเฉพาะ Interface ขาเข้าฝั่งขอบ (edge link) นี่คือจุดแก้บั๊กวัดผลของ Stage A
    // ที่เดิมนับ MacRx รวมทั้งขาไปหาเซิร์ฟเวอร์และขากลับจากคอขวดปนกัน ทำให้อัตรานับผิด
    if (m_ingressIfs.find(iface) == m_ingressIfs.end())
    {
        return;
    }

    // campaign 22: 1:N packet sampling (as sFlow). Only when N > 1 a draw is made; a sampled packet is
    // accounted with weight N so that rates are estimates of the true rates. Default N = 1: no draw.
    const uint32_t w = m_sampleN;
    if (w > 1)
    {
        if (m_sampleRv->GetValue(0.0, 1.0) >= 1.0 / w)
        {
            return;
        }
    }

    // ต้องอ่านขนาดก่อนแกะ Header ใดๆ เพราะเราต้องการขนาดที่ระดับ L3 ตามที่ Trace ให้มา
    uint32_t size = p->GetSize();

    // Copy ก่อนแกะ Header เพราะ p เป็น Ptr<const Packet> (ห้ามแก้ตัวจริงที่ Trace ส่งมา)
    Ptr<Packet> copy = p->Copy();
    Ipv4Header ipHeader;
    copy->RemoveHeader(ipHeader);
    Ipv4Address src = ipHeader.GetSource();

    uint16_t dstPort = 0;
    if (ipHeader.GetProtocol() == 17) // UDP
    {
        UdpHeader udpHeader;
        copy->PeekHeader(udpHeader);
        dstPort = udpHeader.GetDestinationPort();
    }
    else if (ipHeader.GetProtocol() == 6) // TCP: ผู้ใช้จริงของ paper 2 (spec §3)
    {
        // ถ้าไม่อ่านตรงนี้ ทุกแพ็กเก็ต TCP จะได้ key (src, 0) แล้ว dst_port_entropy จะผิดทั้งชุด
        // paper 1 ไม่มีแพ็กเก็ต TCP เลย เส้นทางนี้จึงไม่เปลี่ยนผลของ paper 1
        TcpHeader tcpHeader;
        copy->PeekHeader(tcpHeader);
        dstPort = tcpHeader.GetDestinationPort();
    }

    FlowKey key{src, m_keyBySourceOnly ? static_cast<uint16_t>(0) : dstPort};
    FlowAccumulator& acc = m_acc[key];
    if (m_keyBySourceOnly)
    {
        // คีย์ไม่มีพอร์ตแล้ว จึงต้องเก็บจำนวนแพ็กเก็ตต่อพอร์ตไว้คำนวณ dst_port_entropy
        acc.portCounts[dstPort] += w;
    }

    // เก็บเฉพาะผลรวมสะสม ไม่เก็บ Timestamp รายแพ็กเก็ต หน่วยความจำต่อคีย์จึงคงที่
    double now = Simulator::Now().GetSeconds();
    if (acc.n == 0)
    {
        acc.tFirst = now;
        acc.subWindowCounts.assign(m_numSubWindows, 0);
    }
    else
    {
        double iat = now - acc.tPrev;
        acc.sumIat += iat;
        acc.sumSqIat += iat * iat;
    }
    acc.tPrev = now;
    acc.tLast = now;
    acc.n += 1;
    acc.nw += w;
    acc.sumBytes += static_cast<double>(w) * size;
    acc.sumSqBytes += static_cast<double>(w) * (static_cast<double>(size) * size);

    double subWindowLen = m_windowSec / m_numSubWindows;
    uint32_t subIdx = static_cast<uint32_t>((now - m_windowStart) / subWindowLen);
    if (subIdx >= m_numSubWindows)
    {
        // ป้องกันขอบเวลา: แพ็กเก็ตที่มาถึงพอดีขอบหน้าต่างย่อยสุดท้าย (Floating-point rounding)
        subIdx = m_numSubWindows - 1;
    }
    acc.subWindowCounts[subIdx] += w;
}

void
FlowFeatureExtractor::Start()
{
    m_windowStart = Simulator::Now().GetSeconds();
    Simulator::Schedule(Seconds(m_windowSec), &FlowFeatureExtractor::CloseWindow, this);
}

void
FlowFeatureExtractor::CloseWindow()
{
    // ค่าเริ่มต้น 0.0.0.0/0 ทำให้เงื่อนไข labelAttack ด้านล่างเป็นจริงกับทุกต้นทาง
    // ซึ่งทำให้ตัวชี้วัดผิดทั้งหมดโดยไม่มีอาการ จึงล้มทันทีดีกว่าปล่อยผลผิดออกไป
    NS_ABORT_MSG_UNLESS(m_attackerPrefixSet,
                        "FlowFeatureExtractor: ยังไม่ได้เรียก SetAttackerPrefix() "
                        "ก่อนปิดหน้าต่างแรก - เฉลย labelAttack จะเป็นจริงกับทุกต้นทาง");

    double now = Simulator::Now().GetSeconds();
    double windowSec = m_windowSec;

    // รอบแรก: รวมยอดต่อ Source (สำหรับ dst_port_entropy) และยอดรวมทั้งหน้าต่าง (สำหรับ
    // share_of_total) ต้องทำก่อนเพราะ Feature ของคีย์หนึ่งขึ้นกับยอดรวมของคีย์อื่นด้วย
    // โหมดปกติ: FlowKey คือ (source, dstPort) พอดี ดังนั้นการกระจายพอร์ตของ source หนึ่งๆ
    // ก็คือชุดค่า n ของทุกคีย์ที่มี source เดียวกันนี่เอง ไม่ต้องมีโครงสร้างข้อมูลเพิ่ม
    // โหมด source-only: คีย์คือ source อย่างเดียว จึงใช้ portCounts ที่เก็บแยกไว้ในคีย์นั้นแทน
    std::map<uint32_t, std::vector<uint32_t>> portCountsBySrc;
    uint64_t totalPackets = 0;
    for (const auto& kv : m_acc)
    {
        if (m_keyBySourceOnly)
        {
            for (const auto& pc : kv.second.portCounts)
            {
                portCountsBySrc[kv.first.src.Get()].push_back(pc.second);
            }
        }
        else
        {
            portCountsBySrc[kv.first.src.Get()].push_back(kv.second.nw);
        }
        totalPackets += kv.second.nw;
    }

    std::map<uint32_t, double> entropyBySrc;
    for (const auto& srcCounts : portCountsBySrc)
    {
        uint64_t srcTotal = 0;
        for (uint32_t c : srcCounts.second)
        {
            srcTotal += c;
        }

        double entropy = 0.0;
        if (srcTotal > 0)
        {
            for (uint32_t c : srcCounts.second)
            {
                if (c == 0)
                {
                    continue;
                }
                double pi = static_cast<double>(c) / static_cast<double>(srcTotal);
                entropy -= pi * std::log2(pi);
            }
        }
        entropyBySrc[srcCounts.first] = entropy;
    }

    // รอบสอง: คำนวณเวกเตอร์ Feature ของแต่ละคีย์โดยใช้ยอดรวมจากรอบแรก
    std::vector<FlowWindow> windows;
    windows.reserve(m_acc.size());
    for (const auto& kv : m_acc)
    {
        const FlowKey& key = kv.first;
        const FlowAccumulator& acc = kv.second;
        uint32_t n = acc.n;   // sampled packets (timing statistics)
        uint32_t nw = acc.nw; // weighted packets (= n when not sampling; counts, rates, sizes)

        FlowWindow fw;
        fw.key = key;
        fw.tEnd = now;

        double meanSize = acc.sumBytes / nw;
        // max(0, ...) กันความคลาดเคลื่อนจุดทศนิยมที่อาจทำให้ Variance ติดลบเล็กน้อย
        double sizeVariance = std::max(0.0, acc.sumSqBytes / nw - meanSize * meanSize);

        fw.f[0] = nw / windowSec;                                   // pkt_rate
        fw.f[1] = acc.sumBytes / windowSec;                         // byte_rate
        fw.f[2] = meanSize;                                         // mean_pkt_size
        fw.f[3] = (n < 2) ? 0.0 : std::sqrt(sizeVariance);          // std_pkt_size

        double iatMean = (n >= 2) ? (acc.tLast - acc.tFirst) / (n - 1) : windowSec;
        fw.f[4] = iatMean; // iat_mean

        if (n >= 3 && std::isfinite(iatMean) && iatMean != 0.0)
        {
            double iatVariance = std::max(0.0, acc.sumSqIat / (n - 1) - iatMean * iatMean);
            fw.f[5] = std::sqrt(iatVariance) / iatMean; // iat_cv
        }
        else
        {
            fw.f[5] = 0.0;
        }

        uint32_t maxSub =
            *std::max_element(acc.subWindowCounts.begin(), acc.subWindowCounts.end());
        fw.f[6] = static_cast<double>(maxSub) * m_numSubWindows / nw; // burstiness

        fw.f[7] = entropyBySrc[key.src.Get()]; // dst_port_entropy
        fw.f[8] = (totalPackets > 0) ? static_cast<double>(nw) / static_cast<double>(totalPackets)
                                      : 0.0; // share_of_total

        // เฉลย: อยู่นอกเวกเตอร์ f[] โดยตั้งใจ ใช้คำนวณตัวชี้วัดเท่านั้น ห้ามส่งเข้าโมเดล
        //
        // สองเงื่อนไข ไม่ใช่เงื่อนไขเดียว: ต้นทางต้องเป็นผู้โจมตี *และ* หน้าต่างนี้ต้อง
        // คาบเกี่ยวช่วงที่การโจมตีเกิดขึ้นจริง หน้าต่างนี้ครอบช่วง (tEnd - W, tEnd]
        // จึงคาบเกี่ยว [start, stop] เมื่อ tEnd > start และ tEnd - W < stop
        // (ดูเหตุผลเต็มที่ SetAttackInterval ในเฮดเดอร์)
        bool fromAttackerSubnet = (key.src.CombineMask(m_attackerMask) == m_attackerNet);
        bool windowOverlapsAttack = (now > m_attackStart) && ((now - windowSec) < m_attackStop);
        fw.labelAttack = fromAttackerSubnet && windowOverlapsAttack;

        windows.push_back(fw);
    }

    if (!m_windowCb.IsNull())
    {
        // เรียก Callback แม้เวกเตอร์ว่าง เพราะหน้าต่างที่เงียบสนิทก็เป็นข้อมูลที่มีความหมาย
        m_windowCb(windows);
    }

    m_acc.clear();
    m_windowStart = now;
    Simulator::Schedule(Seconds(m_windowSec), &FlowFeatureExtractor::CloseWindow, this);
}

} // namespace lab
} // namespace ns3
