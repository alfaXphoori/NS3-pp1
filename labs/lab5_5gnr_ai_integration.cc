/*
 * Lab 5: 5G NR with AI/ML-assisted Scheduling Simulation
 * แบบจำลองเครือข่าย 5G NR และการจัดการทรัพยากรด้วย AI/ML
 *
 * ขอบเขต (SCOPE) - โปรดอ่านก่อนนำผลไปใช้:
 *   แล็บนี้เป็นแบบจำลองเชิงแนวคิด (Conceptual Abstraction) เท่านั้น
 *   - ไม่ได้ใช้โมดูล nr (5G-LENA): ลิงก์ gNB->UE จำลองด้วย PointToPointHelper
 *     จึงไม่มี Numerology, Resource Block, BWP, HARQ หรือ Channel Model ของ NR จริง
 *   - ไม่มี RL Agent ที่เรียนรู้: --enableRL เพียงเปิดการคำนวณและแสดงค่า Reward
 *     จากผลที่วัดได้ ไม่ได้ย้อนกลับไปเปลี่ยนการจัดสรรทรัพยากร ผลลัพธ์จึงไม่ต่างจาก
 *     กรณี --enableRL=false
 *   ห้ามนำตัวเลขที่ได้ไปอ้างอิงเป็นผลการวัดประสิทธิภาพ 5G NR
 */

#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/internet-module.h"
#include "ns3/point-to-point-module.h"
#include "ns3/applications-module.h"
#include "ns3/flow-monitor-module.h"
#include "ns3/ipv4-global-routing-helper.h"
#include "ns3/traffic-control-module.h"
#include <iostream>
#include <map>

using namespace ns3;

NS_LOG_COMPONENT_DEFINE ("Lab5_5G_AI");

// ฟังก์ชันสำหรับจำลองการคำนวณ Reward ของ AI (Reinforcement Learning)
// Simulated Reward calculation for AI (Reinforcement Learning)
double CalculateAiReward(double throughput, double delay, double packetLoss) {
    // Reward function: สูงสุดเมื่อ throughput สูง, delay ต่ำ, loss ต่ำ
    // Maximize throughput, minimize delay and loss
    double reward = (throughput / 1000.0) - (delay * 10.0) - (packetLoss * 100.0);
    return reward;
}

int main(int argc, char *argv[])
{
    // กำหนดค่าเริ่มต้นของตัวแปร (Default parameters)
    uint32_t numUes = 5;
    double simTime = 30.0;
    bool enableRL = false;
    std::string bandwidth = "20Mbps"; // Simplified as PointToPoint rate
    bool enablePcap = false;

    // การรับค่าจาก Command Line
    CommandLine cmd;
    cmd.AddValue ("numUes", "Number of UEs (จำนวนผู้ใช้งาน)", numUes);
    cmd.AddValue ("simTime", "Simulation time in seconds (เวลาในการจำลอง)", simTime);
    cmd.AddValue ("enableRL", "Enable AI/ML RL Scheduling (เปิดใช้งาน AI)", enableRL);
    cmd.AddValue ("bandwidth", "Bandwidth for 5G links (แบนด์วิดท์)", bandwidth);
    cmd.AddValue ("enablePcap", "Enable PCAP tracing (เปิดใช้งานการดักจับแพ็กเก็ต)", enablePcap);
    cmd.Parse (argc, argv);

    // กำหนดความละเอียดของเวลา
    Time::SetResolution (Time::NS);

    NS_LOG_INFO ("สร้างโหนดเครือข่าย (Creating nodes...)");
    NodeContainer upfNode; // Core Network Gateway
    upfNode.Create(1);

    NodeContainer gNbNode; // 5G Base Station
    gNbNode.Create(1);

    NodeContainer ueNodes; // User Equipments
    ueNodes.Create(numUes);

    // เชื่อมต่อ UPF กับ gNB (Backhaul)
    PointToPointHelper backhaul;
    backhaul.SetDeviceAttribute ("DataRate", StringValue ("10Gbps"));
    backhaul.SetChannelAttribute ("Delay", StringValue ("1ms"));
    
    NetDeviceContainer backhaulDevices = backhaul.Install (upfNode.Get(0), gNbNode.Get(0));

    // จำลองการเชื่อมต่อ 5G NR ด้วย PointToPoint สำหรับแต่ละ UE
    PointToPointHelper nrLink;
    nrLink.SetDeviceAttribute ("DataRate", StringValue (bandwidth));
    nrLink.SetChannelAttribute ("Delay", StringValue ("2ms"));

    std::vector<NetDeviceContainer> nrDevices;
    for (uint32_t i = 0; i < numUes; ++i) {
        nrDevices.push_back(nrLink.Install(gNbNode.Get(0), ueNodes.Get(i)));
    }

    NS_LOG_INFO ("ติดตั้ง Internet Stack (Installing Internet stack...)");
    InternetStackHelper stack;
    stack.Install(upfNode);
    stack.Install(gNbNode);
    stack.Install(ueNodes);

    NS_LOG_INFO ("กำหนดหมายเลข IP (Assigning IP Addresses...)");
    Ipv4AddressHelper address;
    
    // IP สำหรับ Backhaul
    address.SetBase ("10.1.1.0", "255.255.255.0");
    Ipv4InterfaceContainer backhaulInterfaces = address.Assign (backhaulDevices);

    // IP สำหรับ UE
    std::vector<Ipv4InterfaceContainer> ueInterfaces;
    for (uint32_t i = 0; i < numUes; ++i) {
        std::ostringstream subnet;
        subnet << "10.1." << (i + 2) << ".0";
        address.SetBase (subnet.str().c_str(), "255.255.255.0");
        ueInterfaces.push_back(address.Assign(nrDevices[i]));
    }

    Ipv4GlobalRoutingHelper::PopulateRoutingTables ();

    NS_LOG_INFO ("สร้าง Traffic ของแต่ละ QoS Class (Creating Traffic...)");
    
    uint16_t port = 5000;
    ApplicationContainer clientApps, serverApps;

    for (uint32_t i = 0; i < numUes; ++i) {
        // กำหนด QoS Class แบบจำลอง
        std::string qosClass;
        std::string dataRate;
        if (i % 3 == 0) {
            qosClass = "eMBB";
            dataRate = "15Mbps"; // eMBB ต้องการ Bandwidth สูง
        } else if (i % 3 == 1) {
            qosClass = "URLLC";
            dataRate = "2Mbps";  // URLLC ต้องการ Delay ต่ำ
        } else {
            qosClass = "mMTC";
            dataRate = "100Kbps"; // mMTC ส่งข้อมูลน้อย
        }

        // Server ที่ฝั่ง UPF
        UdpServerHelper server (port + i);
        serverApps.Add(server.Install(upfNode.Get(0)));

        // Client ที่ฝั่ง UE
        UdpClientHelper client (backhaulInterfaces.GetAddress(0), port + i);
        client.SetAttribute ("MaxPackets", UintegerValue (1000000));
        client.SetAttribute ("Interval", TimeValue (Seconds (1.0) / (DataRate (dataRate).GetBitRate () / (1024.0 * 8.0)))); // คำนวณช่วงเวลาการส่ง
        client.SetAttribute ("PacketSize", UintegerValue (1024));

        clientApps.Add(client.Install(ueNodes.Get(i)));
    }

    serverApps.Start (Seconds (1.0));
    serverApps.Stop (Seconds (simTime));
    clientApps.Start (Seconds (2.0));
    clientApps.Stop (Seconds (simTime));

    if (enablePcap) {
        backhaul.EnablePcapAll("lab5_5g_backhaul");
        nrLink.EnablePcapAll("lab5_5g_nr");
    }

    NS_LOG_INFO ("ติดตั้ง FlowMonitor (Setting up FlowMonitor...)");
    FlowMonitorHelper flowmon;
    Ptr<FlowMonitor> monitor = flowmon.InstallAll ();

    NS_LOG_INFO ("เริ่มการจำลอง (Starting simulation...)");
    Simulator::Stop (Seconds (simTime + 1.0));
    Simulator::Run ();

    monitor->CheckForLostPackets ();
    Ptr<Ipv4FlowClassifier> classifier = DynamicCast<Ipv4FlowClassifier> (flowmon.GetClassifier ());
    std::map<FlowId, FlowMonitor::FlowStats> stats = monitor->GetFlowStats ();

    std::cout << "\n=== ผลการจำลองเครือข่าย 5G NR (Simulation Results) ===" << std::endl;
    std::cout << "AI/ML RL Scheduling: " << (enableRL ? "ON (เปิดใช้งาน)" : "OFF (ปิดใช้งาน)") << std::endl;
    
    double totalReward = 0.0;

    for (std::map<FlowId, FlowMonitor::FlowStats>::const_iterator i = stats.begin (); i != stats.end (); ++i) {
        Ipv4FlowClassifier::FiveTuple t = classifier->FindFlow (i->first);
        
        // กรองเฉพาะขาขึ้น (UE to UPF)
        if (t.destinationAddress == backhaulInterfaces.GetAddress(0)) {
            double throughput = i->second.rxBytes * 8.0 / (i->second.timeLastRxPacket.GetSeconds() - i->second.timeFirstTxPacket.GetSeconds()) / 1024 / 1024;
            double delay = i->second.delaySum.GetSeconds() / i->second.rxPackets;
            double loss = ((double)(i->second.txPackets - i->second.rxPackets) / i->second.txPackets) * 100.0;

            std::cout << "Flow ID: " << i->first << " (" << t.sourceAddress << " -> " << t.destinationAddress << ")" << std::endl;
            std::cout << "  Throughput (ทรูพุต): " << throughput << " Mbps" << std::endl;
            std::cout << "  Average Delay (ความหน่วงเฉลี่ย): " << delay * 1000 << " ms" << std::endl;
            std::cout << "  Packet Loss (แพ็กเก็ตสูญหาย): " << loss << " %" << std::endl;

            if (enableRL) {
                double reward = CalculateAiReward(throughput * 1024, delay, loss / 100.0);
                std::cout << "  RL Reward (คะแนนจาก AI): " << reward << std::endl;
                totalReward += reward;
            }
            std::cout << "----------------------------------------" << std::endl;
        }
    }

    if (enableRL) {
         std::cout << "Total AI Reward: " << totalReward << std::endl;
    }

    Simulator::Destroy ();
    NS_LOG_INFO ("จำลองเสร็จสิ้น (Simulation completed.)");
    return 0;
}
