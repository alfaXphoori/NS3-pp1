/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/**
 * ============================================================================
 * LAB 2: Multi-hop Routing, Bottleneck Link & TCP vs UDP Behavior
 * ============================================================================
 * วัตถุประสงค์:
 * 1. เรียนรู้การจำลองเครือข่ายที่มี Router ขั้นกลาง (Multi-hop Routing)
 * 2. ศึกษาการทำงานของ Ipv4GlobalRoutingHelper เพื่อสร้าง Routing Table
 * 3. วิเคราะห์ปรากฏการณ์คอขวด (Bottleneck Link) และคิวตกหล่น (Queue Drop)
 * 4. เปรียบเทียบพฤติกรรมการควบคุมความคับคั่งระหว่าง TCP และ UDP
 * 
 * Topology:
 *   [Node 0: Client] (10.1.1.1)
 *         |
 *     (Access Link: 10Mbps, 2ms)
 *         v
 *   [Node 1: Router] (10.1.1.2 / 10.1.2.1)
 *         |
 *   (Bottleneck Link: 1Mbps, 20ms)
 *         v
 *   [Node 2: Server] (10.1.2.2)
 * ============================================================================
 */

#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/internet-module.h"
#include "ns3/point-to-point-module.h"
#include "ns3/applications-module.h"
#include "ns3/flow-monitor-module.h"

using namespace ns3;

NS_LOG_COMPONENT_DEFINE ("Lab2RoutingTcpUdp");

int main (int argc, char *argv[])
{
  std::string transportProt = "UDP"; // "TCP" หรือ "UDP"
  std::string appDataRate = "2Mbps";  // อัตราการส่งของ Client (สูงกว่า Bottleneck link 1Mbps)
  std::string bottleneckBandwidth = "1Mbps";
  std::string bottleneckDelay = "20ms";
  double simDuration = 10.0; // วินาที

  CommandLine cmd (__FILE__);
  cmd.AddValue ("protocol", "Transport Protocol: 'TCP' หรือ 'UDP'", transportProt);
  cmd.AddValue ("appRate", "อัตราส่งข้อมูลจาก Client (เช่น 2Mbps, 500Kbps)", appDataRate);
  cmd.AddValue ("bottleneckBw", "Bandwidth ของคอขวด (เช่น 1Mbps)", bottleneckBandwidth);
  cmd.AddValue ("bottleneckDelay", "Delay ของคอขวด (เช่น 20ms)", bottleneckDelay);
  cmd.AddValue ("duration", "ระยะเวลาจำลอง (วินาที)", simDuration);
  cmd.Parse (argc, argv);

  Time::SetResolution (Time::NS);

  std::cout << "\n======================================================\n";
  std::cout << " [LAB 2] Multi-hop Routing & Congestion Analysis\n";
  std::cout << " Protocol        : " << transportProt << "\n";
  std::cout << " Client App Rate : " << appDataRate << "\n";
  std::cout << " Bottleneck Link : " << bottleneckBandwidth << ", " << bottleneckDelay << "\n";
  std::cout << "======================================================\n\n";

  // ----------------------------------------------------
  // 1. สร้าง 3 Nodes (Client = 0, Router = 1, Server = 2)
  // ----------------------------------------------------
  NodeContainer nodes;
  nodes.Create (3);

  NodeContainer n0n1 = NodeContainer (nodes.Get (0), nodes.Get (1)); // Client <-> Router
  NodeContainer n1n2 = NodeContainer (nodes.Get (1), nodes.Get (2)); // Router <-> Server

  // ----------------------------------------------------
  // 2. กำหนดสายสัญญาณ
  // ----------------------------------------------------
  // Link 1: Access Link (Client <-> Router) -> 10 Mbps, 2 ms
  PointToPointHelper p2pAccess;
  p2pAccess.SetDeviceAttribute ("DataRate", StringValue ("10Mbps"));
  p2pAccess.SetChannelAttribute ("Delay", StringValue ("2ms"));

  // Link 2: Bottleneck Link (Router <-> Server) -> 1 Mbps, 20 ms
  PointToPointHelper p2pBottleneck;
  p2pBottleneck.SetDeviceAttribute ("DataRate", StringValue (bottleneckBandwidth));
  p2pBottleneck.SetChannelAttribute ("Delay", StringValue (bottleneckDelay));
  p2pBottleneck.SetQueue ("ns3::DropTailQueue<Packet>", "MaxSize", StringValue ("20p")); // ขนาด Queue 20 แพ็กเก็ต

  NetDeviceContainer d0d1 = p2pAccess.Install (n0n1);
  NetDeviceContainer d1d2 = p2pBottleneck.Install (n1n2);

  // ----------------------------------------------------
  // 3. ติดตั้ง Protocol Stack
  // ----------------------------------------------------
  InternetStackHelper stack;
  stack.Install (nodes);

  // ----------------------------------------------------
  // 4. กำหนด IP Address แต่ละ Subnet
  // ----------------------------------------------------
  // Subnet 1: 10.1.1.0/24 สำหรับ Client <-> Router
  Ipv4AddressHelper ipv4;
  ipv4.SetBase ("10.1.1.0", "255.255.255.0");
  Ipv4InterfaceContainer i0i1 = ipv4.Assign (d0d1);

  // Subnet 2: 10.1.2.0/24 สำหรับ Router <-> Server
  ipv4.SetBase ("10.1.2.0", "255.255.255.0");
  Ipv4InterfaceContainer i1i2 = ipv4.Assign (d1d2);

  // ----------------------------------------------------
  // 5. สั่งคำนวณ Routing Table ข้าม Subnet อัตโนมัติ (สำคัญมาก!)
  // ----------------------------------------------------
  Ipv4GlobalRoutingHelper::PopulateRoutingTables ();

  // ----------------------------------------------------
  // 6. ติดตั้ง Application (TCP หรือ UDP)
  // ----------------------------------------------------
  uint16_t sinkPort = 8080;
  Address sinkAddress (InetSocketAddress (i1i2.GetAddress (1), sinkPort)); // IP ของ Server (10.1.2.2)

  // ฝั่งรับ (Server Application): PacketSink เพื่อรับและนับปริมาณข้อมูล
  std::string socketType = (transportProt == "TCP") ? "ns3::TcpSocketFactory" : "ns3::UdpSocketFactory";
  PacketSinkHelper packetSinkHelper (socketType, InetSocketAddress (Ipv4Address::GetAny (), sinkPort));
  ApplicationContainer sinkApps = packetSinkHelper.Install (nodes.Get (2));
  sinkApps.Start (Seconds (0.5));
  sinkApps.Stop (Seconds (simDuration));

  // ฝั่งส่ง (Client Application):
  if (transportProt == "TCP")
    {
      // ใช้ BulkSendApplication สำหรับ TCP (ส่งข้อมูลต่อเนื่องแบบเต็มกำลังที่ TCP ควบคุมได้)
      BulkSendHelper source ("ns3::TcpSocketFactory", sinkAddress);
      source.SetAttribute ("MaxBytes", UintegerValue (0)); // 0 = ส่งไม่จำกัด
      ApplicationContainer sourceApps = source.Install (nodes.Get (0));
      sourceApps.Start (Seconds (1.0));
      sourceApps.Stop (Seconds (simDuration - 0.5));
    }
  else
    {
      // ใช้ OnOffApplication สำหรับ UDP (ส่งข้อมูลอัตราคงที่ Constant Bitrate ตามที่กำหนด)
      OnOffHelper onoff ("ns3::UdpSocketFactory", sinkAddress);
      onoff.SetConstantRate (DataRate (appDataRate));
      onoff.SetAttribute ("PacketSize", UintegerValue (1024));
      ApplicationContainer sourceApps = onoff.Install (nodes.Get (0));
      sourceApps.Start (Seconds (1.0));
      sourceApps.Stop (Seconds (simDuration - 0.5));
    }

  // ----------------------------------------------------
  // 7. บันทึก PCAP Trace
  // ----------------------------------------------------
  p2pBottleneck.EnablePcapAll ("lab2-bottleneck");

  // ----------------------------------------------------
  // 8. ติดตั้ง FlowMonitor และรัน Simulation
  // ----------------------------------------------------
  FlowMonitorHelper flowmon;
  Ptr<FlowMonitor> monitor = flowmon.InstallAll ();

  Simulator::Stop (Seconds (simDuration));
  Simulator::Run ();

  // ----------------------------------------------------
  // 9. วิเคราะห์ผลลัพธ์
  // ----------------------------------------------------
  monitor->CheckForLostPackets ();
  Ptr<Ipv4FlowClassifier> classifier = DynamicCast<Ipv4FlowClassifier> (flowmon.GetClassifier ());
  std::map<FlowId, FlowMonitor::FlowStats> stats = monitor->GetFlowStats ();

  std::cout << "\n------------------- Flow Analysis Summary -------------------\n";
  for (auto const& [flowId, flowStats] : stats)
    {
      Ipv4FlowClassifier::FiveTuple t = classifier->FindFlow (flowId);
      std::cout << "Flow " << flowId << ": " << t.sourceAddress << " -> " << t.destinationAddress << "\n";
      std::cout << "  Packets Transmitted : " << flowStats.txPackets << "\n";
      std::cout << "  Packets Received    : " << flowStats.rxPackets << "\n";
      std::cout << "  Packets Dropped/Lost: " << flowStats.lostPackets;
      if (flowStats.txPackets > 0)
        {
          std::cout << " (" << (double)flowStats.lostPackets / flowStats.txPackets * 100.0 << "%)\n";
        }
      else
        {
          std::cout << "\n";
        }

      if (flowStats.rxPackets > 0)
        {
          double duration = flowStats.timeLastRxPacket.GetSeconds () - flowStats.timeFirstTxPacket.GetSeconds ();
          double throughputMbps = (duration > 0) ? (flowStats.rxBytes * 8.0 / duration / 1e6) : 0;
          double avgDelayMs = (flowStats.delaySum.GetSeconds () / flowStats.rxPackets) * 1000.0;
          std::cout << "  Delivered Data      : " << flowStats.rxBytes / 1024.0 / 1024.0 << " MB\n";
          std::cout << "  Effective Throughput: " << throughputMbps << " Mbps\n";
          std::cout << "  Average End-to-End Delay : " << avgDelayMs << " ms\n";
        }
      std::cout << "-------------------------------------------------------------\n";
    }

  Simulator::Destroy ();
  return 0;
}
