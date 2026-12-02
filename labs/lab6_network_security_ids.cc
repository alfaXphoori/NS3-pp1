/*
 * Lab 6: Network Security & Intrusion Detection Simulation
 * แบบจำลองความปลอดภัยเครือข่ายและการตรวจจับผู้บุกรุก (IDS)
 */

#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/internet-module.h"
#include "ns3/point-to-point-module.h"
#include "ns3/applications-module.h"
#include "ns3/ipv4-global-routing-helper.h"
#include "ns3/flow-monitor-module.h"
#include <iostream>
#include <fstream>
#include <map>

using namespace ns3;

NS_LOG_COMPONENT_DEFINE ("Lab6_NetworkSecurity_IDS");

// ตัวแปรส่วนกลางสำหรับ IDS (Global variables for IDS)
uint32_t g_packetCount = 0;
uint32_t g_attackThreshold = 1000; // แพ็กเก็ตต่อวินาที (Packets per second threshold)
uint32_t g_alertCount = 0;        // จำนวนครั้งที่ IDS แจ้งเตือน (สำหรับเก็บผลการทดลอง)

// --- ตัวแปรสำหรับระบบเก็บค่าผลการทดลอง (Measurement instrumentation) ---
Ptr<FlowMonitor>        g_monitor;
Ptr<Ipv4FlowClassifier> g_classifier;
std::map<FlowId, uint64_t> g_lastRxBytes;    // rxBytes ของรอบสุ่มตัวอย่างก่อนหน้า
std::map<FlowId, uint64_t> g_lastRxPackets;  // rxPackets ของรอบก่อนหน้า
std::map<FlowId, double>   g_lastDelaySum;   // delaySum (วินาที) ของรอบก่อนหน้า
std::ofstream g_tsFile;                    // ไฟล์ Time-series CSV
double        g_sampleInterval = 0.5;      // คาบการสุ่มตัวอย่าง (วินาที)
std::string   g_scenario = "default";      // ชื่อสถานการณ์ทดลอง
uint32_t      g_seed = 1;                  // ค่า RngRun ของการรันนี้

// จำแนกแหล่งที่มาของ Flow: 1 = Legitimate (10.2.0.0/16), 2 = Attacker (10.3.0.0/16), 0 = อื่นๆ
// Classify flow source: legitimate clients vs attackers
int FlowClass (const Ipv4FlowClassifier::FiveTuple &t)
{
    if (t.sourceAddress.CombineMask (Ipv4Mask ("255.255.0.0")) == Ipv4Address ("10.2.0.0")) return 1;
    if (t.sourceAddress.CombineMask (Ipv4Mask ("255.255.0.0")) == Ipv4Address ("10.3.0.0")) return 2;
    return 0;
}

// สุ่มตัวอย่างค่า Throughput ตามคาบเวลา เพื่อให้ได้กราฟ Throughput เทียบเวลา
// (ค่ารวมท้ายการจำลองเพียงอย่างเดียวมองไม่เห็นช่วงก่อน-ระหว่าง-หลังการโจมตี)
// Periodic sampler: needed to see the pre/during/post-attack phases
void SampleMetrics ()
{
    double now = Simulator::Now ().GetSeconds ();
    double legitBits = 0.0, attackBits = 0.0;
    double legitDelayDelta = 0.0;      // ผลรวม Delay ของแพ็กเก็ตที่มาถึงในหน้าต่างนี้เท่านั้น
    uint64_t legitPktsDelta = 0;

    FlowMonitor::FlowStatsContainer stats = g_monitor->GetFlowStats ();
    for (std::map<FlowId, FlowMonitor::FlowStats>::const_iterator i = stats.begin (); i != stats.end (); ++i) {
        Ipv4FlowClassifier::FiveTuple t = g_classifier->FindFlow (i->first);
        uint64_t prevBytes = g_lastRxBytes[i->first];
        double deltaBits = (i->second.rxBytes - prevBytes) * 8.0;
        g_lastRxBytes[i->first] = i->second.rxBytes;

        int c = FlowClass (t);
        if (c == 1) {
            legitBits += deltaBits;
            // Delay เฉลี่ยเฉพาะหน้าต่างนี้ = ส่วนต่างของ delaySum หารส่วนต่างของ rxPackets
            // ถ้าใช้ค่าสะสมหารกันตรงๆ จะได้ค่าเฉลี่ยตั้งแต่ต้นการจำลอง ซึ่งกลบช่วงที่ถูกโจมตี
            uint64_t dPkts = i->second.rxPackets - g_lastRxPackets[i->first];
            double   dSum  = i->second.delaySum.GetSeconds () - g_lastDelaySum[i->first];
            legitPktsDelta  += dPkts;
            legitDelayDelta += dSum;
            g_lastRxPackets[i->first] = i->second.rxPackets;
            g_lastDelaySum[i->first]  = i->second.delaySum.GetSeconds ();
        } else if (c == 2) {
            attackBits += deltaBits;
        }
    }

    double legitDelayMs = (legitPktsDelta > 0) ? (legitDelayDelta / legitPktsDelta) * 1000.0 : 0.0;

    if (g_tsFile.is_open ()) {
        g_tsFile << g_scenario << "," << g_seed << "," << now << ","
                 << (legitBits  / g_sampleInterval / 1e6) << ","
                 << (attackBits / g_sampleInterval / 1e6) << ","
                 << legitDelayMs << ","
                 << g_alertCount << "\n";
    }

    Simulator::Schedule (Seconds (g_sampleInterval), &SampleMetrics);
}

// ฟังก์ชัน Callback สำหรับการตรวจจับแพ็กเก็ตที่ Router/IDS
// Callback function for packet monitoring at the Router/IDS node
void IdsMonitorCallback(Ptr<const Packet> packet) {
    g_packetCount++;
}

// ตัวตัดสินของ IDS: ทำงานทุก 1 วินาทีด้วย Simulator::Schedule
// หมายเหตุเชิงระเบียบวิธี: เดิมโค้ดตรวจเงื่อนไขเวลาไว้ภายใน Callback ซึ่งหน้าต่างเวลาจะถูก
// ปิดก็ต่อเมื่อ "มีแพ็กเก็ตเข้ามา" เท่านั้น ทำให้ช่วงที่เครือข่ายเงียบไม่ถูกนับเป็นหน้าต่าง
// และค่า pps ที่ได้ไม่ใช่อัตราต่อวินาทีจริง จึงย้ายมาเป็นตัวจับเวลาแยกเพื่อให้ตัวชี้วัด
// จำนวน Alert นำไปใช้ในผลการทดลองได้
// IDS decision runs on a fixed 1s timer, not inside the packet callback
void IdsWindowCheck() {
    double currentTime = Simulator::Now().GetSeconds();
    if (g_packetCount > g_attackThreshold) {
        g_alertCount++;
        std::cout << "[IDS ALERT] เวลา (Time) " << currentTime << "s: ตรวจพบความผิดปกติ! อัตราแพ็กเก็ตสูงเกินไป (Anomaly detected! High packet rate): " << g_packetCount << " pps" << std::endl;
    } else {
        std::cout << "[IDS LOG] เวลา (Time) " << currentTime << "s: การจราจรปกติ (Normal traffic): " << g_packetCount << " pps" << std::endl;
    }
    g_packetCount = 0;
    Simulator::Schedule (Seconds (1.0), &IdsWindowCheck);
}

int main(int argc, char *argv[])
{
    uint32_t numAttackers = 3;
    uint32_t numClients = 3;
    std::string attackRate = "10Mbps";
    std::string coreRate = "20Mbps";   // แบนด์วิดท์ลิงก์ Router->Server (จุดคอขวดของระบบ)
    std::string legitRate = "2Mbps";
    double simTime = 20.0;
    bool enablePcap = false;
    std::string csvPrefix = "";   // ว่าง = ไม่เขียนไฟล์ CSV
    double startJitter = 0.5;     // กระจายเวลาเริ่มของ Client เพื่อให้การเปลี่ยน Seed มีผลจริง

    CommandLine cmd;
    cmd.AddValue ("numAttackers", "Number of Attacker Nodes (จำนวนโหนดโจมตี)", numAttackers);
    cmd.AddValue ("numClients", "Number of Legitimate Clients (จำนวนโหนดปกติ)", numClients);
    cmd.AddValue ("attackRate", "Traffic rate for attackers (อัตราการส่งข้อมูลการโจมตี)", attackRate);
    cmd.AddValue ("coreRate", "Bandwidth of the Router->Server bottleneck link (แบนด์วิดท์คอขวด)", coreRate);
    cmd.AddValue ("legitRate", "Traffic rate for legitimate clients (อัตราการส่งข้อมูลปกติ)", legitRate);
    cmd.AddValue ("simTime", "Simulation time in seconds (เวลาในการจำลอง)", simTime);
    cmd.AddValue ("enablePcap", "Enable PCAP tracing (เปิดใช้งานการดักจับแพ็กเก็ต)", enablePcap);
    cmd.AddValue ("threshold", "IDS threshold in packets/sec (เกณฑ์แจ้งเตือนของ IDS)", g_attackThreshold);
    cmd.AddValue ("scenario", "Scenario label written into the CSV (ชื่อสถานการณ์ในไฟล์ผล)", g_scenario);
    cmd.AddValue ("csvPrefix", "Prefix for result CSV files; empty = no CSV (คำนำหน้าไฟล์ผลลัพธ์)", csvPrefix);
    cmd.AddValue ("sampleInterval", "Time-series sampling period in seconds (คาบการสุ่มตัวอย่าง)", g_sampleInterval);
    cmd.AddValue ("startJitter", "Random spread of legitimate client start times in seconds (การกระจายเวลาเริ่มของผู้ใช้สุจริต)", startJitter);
    cmd.Parse (argc, argv);

    g_seed = static_cast<uint32_t> (RngSeedManager::GetRun ());

    Time::SetResolution (Time::NS);

    NS_LOG_INFO ("สร้างโหนด (Creating nodes...)");
    NodeContainer attackerNodes;
    attackerNodes.Create (numAttackers);

    NodeContainer clientNodes;
    clientNodes.Create (numClients);

    NodeContainer routerNode; // ทำหน้าที่เป็น IDS ด้วย
    routerNode.Create (1);

    NodeContainer serverNode;
    serverNode.Create (1);

    PointToPointHelper ptpEdge;
    ptpEdge.SetDeviceAttribute ("DataRate", StringValue ("100Mbps"));
    ptpEdge.SetChannelAttribute ("Delay", StringValue ("2ms"));

    // ลิงก์แกนกลาง Router -> Server ทำหน้าที่เป็น "คอขวด" ของระบบ
    // ถ้าลิงก์นี้กว้างเกินไป (เช่น 1Gbps เดิม) การโจมตีจะไหลผ่านได้หมดโดยไม่กระทบ
    // ผู้ใช้สุจริตเลย ทำให้แล็บวัดผลกระทบของ DoS/DDoS ไม่ได้ตามวัตถุประสงค์
    // The core link must be the bottleneck, otherwise the attack has no measurable effect
    PointToPointHelper ptpCore;
    ptpCore.SetDeviceAttribute ("DataRate", StringValue (coreRate));
    ptpCore.SetChannelAttribute ("Delay", StringValue ("1ms"));

    NS_LOG_INFO ("เชื่อมต่อโหนด (Connecting nodes...)");
    std::vector<NetDeviceContainer> attackerDevices;
    for (uint32_t i = 0; i < numAttackers; ++i) {
        attackerDevices.push_back(ptpEdge.Install(attackerNodes.Get(i), routerNode.Get(0)));
    }

    std::vector<NetDeviceContainer> clientDevices;
    for (uint32_t i = 0; i < numClients; ++i) {
        clientDevices.push_back(ptpEdge.Install(clientNodes.Get(i), routerNode.Get(0)));
    }

    NetDeviceContainer coreDevices = ptpCore.Install(routerNode.Get(0), serverNode.Get(0));

    InternetStackHelper stack;
    stack.Install (attackerNodes);
    stack.Install (clientNodes);
    stack.Install (routerNode);
    stack.Install (serverNode);

    NS_LOG_INFO ("กำหนดหมายเลข IP (Assigning IP Addresses...)");
    Ipv4AddressHelper address;
    
    // IP สำหรับ Server-Router
    address.SetBase ("10.1.1.0", "255.255.255.0");
    Ipv4InterfaceContainer coreInterfaces = address.Assign (coreDevices);

    // IP สำหรับ Clients-Router
    std::vector<Ipv4InterfaceContainer> clientInterfaces;
    for (uint32_t i = 0; i < numClients; ++i) {
        std::ostringstream subnet;
        subnet << "10.2." << (i + 1) << ".0";
        address.SetBase (subnet.str().c_str(), "255.255.255.0");
        clientInterfaces.push_back(address.Assign(clientDevices[i]));
    }

    // IP สำหรับ Attackers-Router
    std::vector<Ipv4InterfaceContainer> attackerInterfaces;
    for (uint32_t i = 0; i < numAttackers; ++i) {
        std::ostringstream subnet;
        subnet << "10.3." << (i + 1) << ".0";
        address.SetBase (subnet.str().c_str(), "255.255.255.0");
        attackerInterfaces.push_back(address.Assign(attackerDevices[i]));
    }

    Ipv4GlobalRoutingHelper::PopulateRoutingTables ();

    NS_LOG_INFO ("สร้างแอปพลิเคชัน (Creating Applications...)");
    uint16_t port = 8080;

    // Server Application (รับข้อมูล)
    UdpServerHelper server (port);
    ApplicationContainer serverApps = server.Install (serverNode.Get(0));
    serverApps.Start (Seconds (1.0));
    serverApps.Stop (Seconds (simTime));

    // Client Applications (การจราจรปกติ - TCP หรือ UDP ปกติ)
    ApplicationContainer clientApps;
    for (uint32_t i = 0; i < numClients; ++i) {
        UdpClientHelper client (coreInterfaces.GetAddress(1), port);
        client.SetAttribute ("MaxPackets", UintegerValue (1000000));
        client.SetAttribute ("Interval", TimeValue (Seconds (1.0) / (DataRate (legitRate).GetBitRate () / (1024.0 * 8.0))));
        client.SetAttribute ("PacketSize", UintegerValue (1024));
        clientApps.Add(client.Install(clientNodes.Get(i)));
    }
    // กระจายเวลาเริ่มของแต่ละ Client แบบสุ่ม เพื่อให้การรันหลาย Seed ให้ผลต่างกันจริง
    // (ถ้าทุกโหนดเริ่มพร้อมกันเป๊ะ การจำลองจะ Deterministic และ Confidence Interval จะกว้างเป็นศูนย์)
    Ptr<UniformRandomVariable> startRv = CreateObject<UniformRandomVariable> ();
    startRv->SetAttribute ("Min", DoubleValue (2.0));
    startRv->SetAttribute ("Max", DoubleValue (2.0 + startJitter));
    for (uint32_t i = 0; i < clientApps.GetN (); ++i) {
        clientApps.Get (i)->SetStartTime (Seconds (startRv->GetValue ()));
        clientApps.Get (i)->SetStopTime  (Seconds (simTime));
    }

    // Attacker Applications (UDP Flood DoS)
    ApplicationContainer attackerApps;
    for (uint32_t i = 0; i < numAttackers; ++i) {
        UdpClientHelper attacker (coreInterfaces.GetAddress(1), port);
        attacker.SetAttribute ("MaxPackets", UintegerValue (10000000));
        attacker.SetAttribute ("Interval", TimeValue (Seconds (1.0) / (DataRate (attackRate).GetBitRate () / (1024.0 * 8.0)))); // อัตราสูงมาก
        attacker.SetAttribute ("PacketSize", UintegerValue (1024));
        attackerApps.Add(attacker.Install(attackerNodes.Get(i)));
    }
    // เริ่มโจมตีที่วินาทีที่ 10
    attackerApps.Start (Seconds (10.0));
    attackerApps.Stop (Seconds (18.0));

    // ติดตั้ง Callback บนโหนด Router เพื่อตรวจจับแพ็กเก็ต (IDS Simulation)
    Config::ConnectWithoutContext ("/NodeList/" + std::to_string(routerNode.Get(0)->GetId()) + "/DeviceList/*/MacRx", MakeCallback(&IdsMonitorCallback));

    if (enablePcap) {
        ptpCore.EnablePcapAll("lab6_ids_core");
    }

    FlowMonitorHelper flowmon;
    Ptr<FlowMonitor> monitor = flowmon.InstallAll ();

    // --- เปิดระบบเก็บค่า: Time-series CSV + ตัวสุ่มตัวอย่างตามคาบ ---
    g_monitor    = monitor;
    g_classifier = DynamicCast<Ipv4FlowClassifier> (flowmon.GetClassifier ());
    if (!csvPrefix.empty ()) {
        std::string tsPath = csvPrefix + "_timeseries.csv";
        bool isNew = !std::ifstream (tsPath.c_str ()).good ();
        g_tsFile.open (tsPath.c_str (), std::ios::app);
        if (isNew) g_tsFile << "scenario,seed,time_s,legit_mbps,attack_mbps,legit_delay_ms,alerts_cum\n";
        Simulator::Schedule (Seconds (g_sampleInterval), &SampleMetrics);
    }

    Simulator::Schedule (Seconds (1.0), &IdsWindowCheck);

    std::cout << "เริ่มการจำลอง... (Starting simulation...)" << std::endl;
    Simulator::Stop (Seconds (simTime + 1.0));
    Simulator::Run ();

    monitor->CheckForLostPackets ();
    Ptr<Ipv4FlowClassifier> classifier = DynamicCast<Ipv4FlowClassifier> (flowmon.GetClassifier ());
    std::map<FlowId, FlowMonitor::FlowStats> stats = monitor->GetFlowStats ();

    std::cout << "\n=== ผลการจำลองระบบ IDS (IDS Simulation Results) ===" << std::endl;
    
    double totalLegitRx = 0;
    double totalAttackRx = 0;

    // ตัวสะสมสำหรับสรุปผลลง CSV (Accumulators for the summary CSV row)
    uint64_t legitTx = 0, legitRx = 0, attackTx = 0, attackRx = 0;
    double   legitDelaySumSec = 0.0;

    for (std::map<FlowId, FlowMonitor::FlowStats>::const_iterator i = stats.begin (); i != stats.end (); ++i) {
        Ipv4FlowClassifier::FiveTuple t = classifier->FindFlow (i->first);
        
        // ตรวจสอบว่ามาจาก Client หรือ Attacker
        std::string sourceType = "Unknown";
        int fclass = FlowClass (t);
        if (fclass == 1) {
            sourceType = "Legitimate Client";
            totalLegitRx += i->second.rxBytes;
            legitTx += i->second.txPackets;
            legitRx += i->second.rxPackets;
            legitDelaySumSec += i->second.delaySum.GetSeconds ();
        } else if (fclass == 2) {
            sourceType = "Attacker";
            totalAttackRx += i->second.rxBytes;
            attackTx += i->second.txPackets;
            attackRx += i->second.rxPackets;
        }

        if (sourceType != "Unknown" && t.destinationAddress == coreInterfaces.GetAddress(1)) {
            std::cout << "Flow ID: " << i->first << " (" << t.sourceAddress << " -> " << t.destinationAddress << ") [" << sourceType << "]" << std::endl;
            std::cout << "  Tx Packets (ส่ง): " << i->second.txPackets << std::endl;
            std::cout << "  Rx Packets (รับ): " << i->second.rxPackets << std::endl;
            std::cout << "  Lost Packets (สูญหาย): " << i->second.txPackets - i->second.rxPackets << std::endl;
        }
    }

    std::cout << "\nสรุปการรับข้อมูลที่ Server (Total Received Data at Server):" << std::endl;
    std::cout << "  ข้อมูลปกติ (Legitimate Data): " << totalLegitRx / 1024 / 1024 << " MB" << std::endl;
    std::cout << "  ข้อมูลโจมตี (Attack Data): " << totalAttackRx / 1024 / 1024 << " MB" << std::endl;

    std::cout << "  IDS Alerts: " << g_alertCount << std::endl;

    // --- เขียนผลสรุป 1 บรรทัดต่อการรัน 1 ครั้ง ลงไฟล์ CSV รวม ---
    if (!csvPrefix.empty ()) {
        double window = simTime - 2.0;   // หน้าต่างวัดผล: ตั้งแต่ Client เริ่มส่งจนจบการจำลอง
        double legitThroughputMbps  = (window > 0) ? (totalLegitRx  * 8.0 / window / 1e6) : 0.0;
        double attackThroughputMbps = (window > 0) ? (totalAttackRx * 8.0 / window / 1e6) : 0.0;
        double legitMeanDelayMs = (legitRx > 0) ? (legitDelaySumSec / legitRx) * 1000.0 : 0.0;
        double legitLossPct     = (legitTx > 0) ? ((double)(legitTx - legitRx) * 100.0 / legitTx) : 0.0;

        std::string sumPath = csvPrefix + "_summary.csv";
        bool isNew = !std::ifstream (sumPath.c_str ()).good ();
        std::ofstream sum (sumPath.c_str (), std::ios::app);
        if (isNew) {
            sum << "scenario,seed,num_attackers,num_clients,attack_rate,legit_rate,threshold,sim_time,"
                << "legit_tx_pkts,legit_rx_pkts,legit_loss_pct,legit_mean_delay_ms,legit_throughput_mbps,"
                << "attack_tx_pkts,attack_rx_pkts,attack_throughput_mbps,ids_alerts\n";
        }
        sum << g_scenario << "," << g_seed << "," << numAttackers << "," << numClients << ","
            << attackRate << "," << legitRate << "," << g_attackThreshold << "," << simTime << ","
            << legitTx << "," << legitRx << "," << legitLossPct << "," << legitMeanDelayMs << ","
            << legitThroughputMbps << "," << attackTx << "," << attackRx << ","
            << attackThroughputMbps << "," << g_alertCount << "\n";
        sum.close ();
        std::cout << "  [CSV] เขียนผลลงไฟล์: " << sumPath << std::endl;
    }
    if (g_tsFile.is_open ()) g_tsFile.close ();

    Simulator::Destroy ();
    return 0;
}
