/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/**
 * ============================================================================
 * LAB 1: Basic Point-to-Point Communication & Packet Analysis
 * ============================================================================
 * วัตถุประสงค์:
 * 1. เรียนรู้การสร้าง Point-to-Point Topology ระหว่าง 2 โหนด
 * 2. ศึกษาผลกระทบของ DataRate, Link Delay, Packet Size ต่อ Throughput & Delay
 * 3. ฝึกการจับและวิเคราะห์แพ็กเก็ตผ่าน PCAP และ Wireshark
 * 4. ใช้งาน FlowMonitor เพื่อสรุปผลสถิติของเครือข่าย
 * 
 * Topology:
 *   [Node 0: Client] (10.1.1.1) <--- PointToPoint ---> [Node 1: Server] (10.1.1.2)
 * ============================================================================
 */

#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/internet-module.h"
#include "ns3/point-to-point-module.h"
#include "ns3/applications-module.h"
#include "ns3/flow-monitor-module.h"

using namespace ns3;

NS_LOG_COMPONENT_DEFINE ("Lab1P2PBasic");

int main (int argc, char *argv[])
{
  // ----------------------------------------------------
  // 1. ตั้งค่า Parameters ที่สามารถปรับเปลี่ยนผ่าน Command Line ได้
  // ----------------------------------------------------
  std::string dataRate = "5Mbps";
  std::string delay = "2ms";
  uint32_t packetSize = 1024;      // bytes
  uint32_t maxPackets = 10;        // จำนวนแพ็กเก็ตที่ส่ง
  double intervalSec = 1.0;        // ระยะห่างระหว่างแพ็กเก็ต (วินาที)
  bool enablePcap = true;

  CommandLine cmd (__FILE__);
  cmd.AddValue ("dataRate", "Data rate ของสายส่งข้อมูล (เช่น 5Mbps, 10Mbps)", dataRate);
  cmd.AddValue ("delay", "Propagation Delay ของสายส่ง (เช่น 2ms, 50ms)", delay);
  cmd.AddValue ("packetSize", "ขนาดของแพ็กเก็ต (Bytes)", packetSize);
  cmd.AddValue ("maxPackets", "จำนวนแพ็กเก็ตที่ต้องการส่ง", maxPackets);
  cmd.AddValue ("interval", "ระยะเวลาห่างระหว่างแพ็กเก็ต (Seconds)", intervalSec);
  cmd.AddValue ("enablePcap", "บันทึกไฟล์ PCAP หรือไม่ (true/false)", enablePcap);
  cmd.Parse (argc, argv);

  Time::SetResolution (Time::NS);

  // เปิดดู Log การทำงานของ Client และ Server
  LogComponentEnable ("UdpEchoClientApplication", LOG_LEVEL_INFO);
  LogComponentEnable ("UdpEchoServerApplication", LOG_LEVEL_INFO);

  std::cout << "\n======================================================\n";
  std::cout << " [LAB 1] Running Point-to-Point Simulation\n";
  std::cout << " Config: DataRate=" << dataRate 
            << ", Delay=" << delay 
            << ", PacketSize=" << packetSize << "B"
            << ", TotalPackets=" << maxPackets << "\n";
  std::cout << "======================================================\n\n";

  // ----------------------------------------------------
  // 2. สร้าง Node Container
  // ----------------------------------------------------
  NodeContainer nodes;
  nodes.Create (2); // Node 0 (Client), Node 1 (Server)

  // ----------------------------------------------------
  // 3. กำหนดคุณสมบัติ Channel และติดตั้ง NetDevice
  // ----------------------------------------------------
  PointToPointHelper p2p;
  p2p.SetDeviceAttribute ("DataRate", StringValue (dataRate));
  p2p.SetChannelAttribute ("Delay", StringValue (delay));

  NetDeviceContainer devices;
  devices = p2p.Install (nodes);

  // ----------------------------------------------------
  // 4. ติดตั้ง Internet Protocol Stack
  // ----------------------------------------------------
  InternetStackHelper stack;
  stack.Install (nodes);

  // ----------------------------------------------------
  // 5. กำหนด IP Address
  // ----------------------------------------------------
  Ipv4AddressHelper address;
  address.SetBase ("10.1.1.0", "255.255.255.0");
  Ipv4InterfaceContainer interfaces = address.Assign (devices);

  // ----------------------------------------------------
  // 6. ติดตั้ง Applications (Server & Client)
  // ----------------------------------------------------
  uint16_t port = 9; // Echo Port มาตรฐาน

  // ติดตั้ง UDP Echo Server บน Node 1
  UdpEchoServerHelper echoServer (port);
  ApplicationContainer serverApps = echoServer.Install (nodes.Get (1));
  serverApps.Start (Seconds (1.0));
  serverApps.Stop (Seconds (20.0));

  // ติดตั้ง UDP Echo Client บน Node 0 เพื่อส่งไปยัง Node 1
  UdpEchoClientHelper echoClient (interfaces.GetAddress (1), port);
  echoClient.SetAttribute ("MaxPackets", UintegerValue (maxPackets));
  echoClient.SetAttribute ("Interval", TimeValue (Seconds (intervalSec)));
  echoClient.SetAttribute ("PacketSize", UintegerValue (packetSize));

  ApplicationContainer clientApps = echoClient.Install (nodes.Get (0));
  clientApps.Start (Seconds (2.0));
  clientApps.Stop (Seconds (20.0));

  // ----------------------------------------------------
  // 7. บันทึก PCAP Traces
  // ----------------------------------------------------
  if (enablePcap)
    {
      p2p.EnablePcapAll ("lab1-p2p");
    }

  // ----------------------------------------------------
  // 8. ติดตั้ง FlowMonitor เพื่อเก็บสถิติ
  // ----------------------------------------------------
  FlowMonitorHelper flowmon;
  Ptr<FlowMonitor> monitor = flowmon.InstallAll ();

  // ----------------------------------------------------
  // 9. รันการจำลอง
  // ----------------------------------------------------
  Simulator::Stop (Seconds (21.0));
  Simulator::Run ();

  // ----------------------------------------------------
  // 10. คำนวณและแสดงผลสถิติ (Throughput, Delay, Packet Loss)
  // ----------------------------------------------------
  monitor->CheckForLostPackets ();
  Ptr<Ipv4FlowClassifier> classifier = DynamicCast<Ipv4FlowClassifier> (flowmon.GetClassifier ());
  std::map<FlowId, FlowMonitor::FlowStats> stats = monitor->GetFlowStats ();

  std::cout << "\n------------------- FlowMonitor Report -------------------\n";
  for (auto const& [flowId, flowStats] : stats)
    {
      Ipv4FlowClassifier::FiveTuple t = classifier->FindFlow (flowId);
      std::cout << "Flow " << flowId << ": " << t.sourceAddress << ":" << t.sourcePort 
                << " ---> " << t.destinationAddress << ":" << t.destinationPort << "\n";
      std::cout << "  Sent Packets (Tx)   : " << flowStats.txPackets << "\n";
      std::cout << "  Received Packets (Rx): " << flowStats.rxPackets << "\n";
      std::cout << "  Lost Packets        : " << flowStats.lostPackets << " (" 
                << (flowStats.txPackets > 0 ? (double)flowStats.lostPackets / flowStats.txPackets * 100.0 : 0) << "%)\n";

      if (flowStats.rxPackets > 0)
        {
          double duration = flowStats.timeLastRxPacket.GetSeconds () - flowStats.timeFirstTxPacket.GetSeconds ();
          double throughput = (duration > 0) ? (flowStats.rxBytes * 8.0 / duration / 1000.0) : 0; // Kbps
          double avgDelayMs = (flowStats.delaySum.GetSeconds () / flowStats.rxPackets) * 1000.0;

          std::cout << "  Throughput          : " << throughput << " Kbps\n";
          std::cout << "  Average One-way Delay: " << avgDelayMs << " ms\n";
        }
      std::cout << "--------------------------------------------------------\n";
    }

  Simulator::Destroy ();
  return 0;
}
