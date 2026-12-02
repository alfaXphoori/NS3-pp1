/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/**
 * ตัวอย่าง Template สคริปต์จำลองเครือข่าย ns-3 เบื้องต้น
 * Topology: Node 0 (Client) <--- Point-to-Point (5Mbps, 2ms) ---> Node 1 (Server)
 */

#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/internet-module.h"
#include "ns3/point-to-point-module.h"
#include "ns3/applications-module.h"
#include "ns3/flow-monitor-module.h"

using namespace ns3;

NS_LOG_COMPONENT_DEFINE ("MyFirstSimExample");

int main (int argc, char *argv[])
{
  // 1. ตั้งค่า Command Line Parameters
  CommandLine cmd (__FILE__);
  bool enablePcap = true;
  cmd.AddValue ("enablePcap", "เปิดใช้งานการบันทึก PCAP trace", enablePcap);
  cmd.Parse (argc, argv);

  Time::SetResolution (Time::NS);
  LogComponentEnable ("UdpEchoClientApplication", LOG_LEVEL_INFO);
  LogComponentEnable ("UdpEchoServerApplication", LOG_LEVEL_INFO);

  // 2. สร้างโหนดเครือข่าย
  NS_LOG_INFO ("Creating Nodes...");
  NodeContainer nodes;
  nodes.Create (2);

  // 3. กำหนดคุณสมบัติ Channel และติดตั้ง NetDevice
  PointToPointHelper pointToPoint;
  pointToPoint.SetDeviceAttribute ("DataRate", StringValue ("5Mbps"));
  pointToPoint.SetChannelAttribute ("Delay", StringValue ("2ms"));

  NetDeviceContainer devices;
  devices = pointToPoint.Install (nodes);

  // 4. ติดตั้ง Protocol Stack (TCP/IP)
  InternetStackHelper stack;
  stack.Install (nodes);

  // 5. กำหนด IP Address
  Ipv4AddressHelper address;
  address.SetBase ("10.1.1.0", "255.255.255.0");
  Ipv4InterfaceContainer interfaces = address.Assign (devices);

  // 6. ติดตั้ง Applications
  // Server ติดตั้งที่ Node 1 (Port 9)
  uint16_t port = 9;
  UdpEchoServerHelper echoServer (port);
  ApplicationContainer serverApps = echoServer.Install (nodes.Get (1));
  serverApps.Start (Seconds (1.0));
  serverApps.Stop (Seconds (10.0));

  // Client ติดตั้งที่ Node 0 ส่งไปยัง IP ของ Node 1
  UdpEchoClientHelper echoClient (interfaces.GetAddress (1), port);
  echoClient.SetAttribute ("MaxPackets", UintegerValue (5));
  echoClient.SetAttribute ("Interval", TimeValue (Seconds (1.0)));
  echoClient.SetAttribute ("PacketSize", UintegerValue (1024));

  ApplicationContainer clientApps = echoClient.Install (nodes.Get (0));
  clientApps.Start (Seconds (2.0));
  clientApps.Stop (Seconds (10.0));

  // 7. บันทึก PCAP Traces
  if (enablePcap)
    {
      pointToPoint.EnablePcapAll ("my-first-sim");
    }

  // 8. ติดตั้ง FlowMonitor เพื่อวัดประสิทธิภาพ
  FlowMonitorHelper flowmon;
  Ptr<FlowMonitor> monitor = flowmon.InstallAll ();

  // 9. รันการจำลอง
  NS_LOG_INFO ("Starting Simulation...");
  Simulator::Stop (Seconds (11.0));
  Simulator::Run ();

  // สรุปผล FlowMonitor
  monitor->CheckForLostPackets ();
  Ptr<Ipv4FlowClassifier> classifier = DynamicCast<Ipv4FlowClassifier> (flowmon.GetClassifier ());
  std::map<FlowId, FlowMonitor::FlowStats> stats = monitor->GetFlowStats ();

  for (auto const& [flowId, flowStats] : stats)
    {
      Ipv4FlowClassifier::FiveTuple t = classifier->FindFlow (flowId);
      std::cout << "\n================ Flow " << flowId << " ================\n";
      std::cout << "Path: " << t.sourceAddress << " -> " << t.destinationAddress << "\n";
      std::cout << "Tx Packets : " << flowStats.txPackets << "\n";
      std::cout << "Rx Packets : " << flowStats.rxPackets << "\n";
      std::cout << "Lost Packets: " << flowStats.lostPackets << "\n";
      if (flowStats.rxPackets > 0)
        {
          double throughput = flowStats.rxBytes * 8.0 / (flowStats.timeLastRxPacket.GetSeconds () - flowStats.timeFirstTxPacket.GetSeconds ()) / 1024 / 1024;
          std::cout << "Throughput  : " << throughput << " Mbps\n";
          std::cout << "Mean Delay  : " << (flowStats.delaySum.GetSeconds () / flowStats.rxPackets) * 1000 << " ms\n";
        }
      std::cout << "==========================================\n";
    }

  Simulator::Destroy ();
  NS_LOG_INFO ("Done.");
  return 0;
}
