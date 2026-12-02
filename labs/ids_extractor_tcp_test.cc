/*
 * ids_extractor_tcp_test.cc - เทสต์ว่า FlowFeatureExtractor อ่าน dstPort ของ TCP ได้ถูก
 *
 * paper 2 ให้ผู้ใช้จริงส่งผ่าน TCP (spec §2.1) ถ้า extractor อ่าน port เฉพาะ UDP แถวของ TCP
 * ทุกแถวจะได้ key (src, 0) และ dst_port_entropy จะผิดทั้งชุดโดยไม่มีอาการให้เห็น
 * เทสต์นี้ส่ง TCP ไป port 443 ผ่านเราเตอร์ตัวเดียว แล้วตรวจว่าทุกแถวของ client ได้ port 443
 */
#include "ids/flow-feature-extractor.h"

#include "ns3/applications-module.h"
#include "ns3/core-module.h"
#include "ns3/internet-module.h"
#include "ns3/network-module.h"
#include "ns3/point-to-point-module.h"

#include <iostream>

using namespace ns3;
using namespace ns3::lab;

static uint32_t g_clientRows = 0;
static uint32_t g_port443Rows = 0;

static void
OnWin(const std::vector<FlowWindow>& windows)
{
    for (const auto& w : windows)
    {
        if (w.key.src == Ipv4Address("10.9.1.1"))
        {
            ++g_clientRows;
            if (w.key.dstPort == 443)
            {
                ++g_port443Rows;
            }
        }
    }
}

int
main(int argc, char* argv[])
{
    CommandLine cmd;
    cmd.Parse(argc, argv);

    NodeContainer n; // 0 = client, 1 = router (จุดวัด), 2 = server
    n.Create(3);
    PointToPointHelper p2p;
    p2p.SetDeviceAttribute("DataRate", StringValue("100Mbps"));
    p2p.SetChannelAttribute("Delay", StringValue("1ms"));
    NetDeviceContainer d01 = p2p.Install(n.Get(0), n.Get(1));
    NetDeviceContainer d12 = p2p.Install(n.Get(1), n.Get(2));
    InternetStackHelper stack;
    stack.Install(n);
    Ipv4AddressHelper addr;
    addr.SetBase("10.9.1.0", "255.255.255.0");
    addr.Assign(d01);
    addr.SetBase("10.9.2.0", "255.255.255.0");
    Ipv4InterfaceContainer i12 = addr.Assign(d12);
    Ipv4GlobalRoutingHelper::PopulateRoutingTables();

    PacketSinkHelper sink("ns3::TcpSocketFactory", InetSocketAddress(Ipv4Address::GetAny(), 443));
    ApplicationContainer sinkApp = sink.Install(n.Get(2));
    sinkApp.Start(Seconds(0.1));
    sinkApp.Stop(Seconds(5.0));

    OnOffHelper onoff("ns3::TcpSocketFactory", InetSocketAddress(i12.GetAddress(1), 443));
    onoff.SetConstantRate(DataRate("1Mbps"), 1200);
    ApplicationContainer clientApp = onoff.Install(n.Get(0));
    clientApp.Start(Seconds(0.5));
    clientApp.Stop(Seconds(4.0));

    Ptr<FlowFeatureExtractor> ex = Create<FlowFeatureExtractor>(1.0, 10);
    Ptr<Ipv4> routerIpv4 = n.Get(1)->GetObject<Ipv4>();
    std::set<uint32_t> ingress;
    ingress.insert(static_cast<uint32_t>(routerIpv4->GetInterfaceForDevice(d01.Get(1))));
    ex->SetIngressInterfaces(ingress);
    // extractor บังคับให้ตั้ง prefix ผู้โจมตีก่อนปิดหน้าต่างแรก; เทสต์นี้ไม่มีผู้โจมตี จึงใช้ prefix ที่ไม่ตรงกับใคร
    ex->SetAttackerPrefix(Ipv4Address("10.3.0.0"), Ipv4Mask("255.255.0.0"));
    ex->SetWindowCallback(MakeCallback(&OnWin));
    Config::ConnectWithoutContext("/NodeList/1/$ns3::Ipv4L3Protocol/Rx",
                                  MakeCallback(&FlowFeatureExtractor::OnIpv4Rx, ex));
    ex->Start();

    Simulator::Stop(Seconds(5.0));
    Simulator::Run();
    Simulator::Destroy();

    std::cout << "client_rows=" << g_clientRows << " port443_rows=" << g_port443Rows << std::endl;
    if (g_clientRows == 0 || g_port443Rows != g_clientRows)
    {
        std::cerr << "FAIL: แถวของ client TCP ต้องได้ dstPort=443 ทุกแถว" << std::endl;
        return 1;
    }
    std::cout << "PASS" << std::endl;
    return 0;
}
