/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/**
 * ============================================================================
 * LAB 3: Wi-Fi Wireless LAN & Mobility Simulation
 * ============================================================================
 * วัตถุประสงค์:
 * 1. เรียนรู้การสร้างเครือข่ายไร้สาย Wi-Fi (IEEE 802.11a/g/n) ประกอบด้วย AP และ STA
 * 2. ศึกษาการกำหนดตำแหน่งและการเคลื่อนที่ของโหนด (Mobility Models)
 * 3. วิเคราะห์ผลกระทบของระยะทาง (Distance / Path Loss) ต่อความแรงสัญญาณและ Throughput
 * 
 * Topology:
 *   [Node 0: Access Point (AP)] (x=0, y=0) 
 *        )))   Wireless 802.11a Channel   (((
 *   [Node 1: Station (STA)] (x=Distance, y=0)
 * ============================================================================
 */

#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/internet-module.h"
#include "ns3/mobility-module.h"
#include "ns3/wifi-module.h"
#include "ns3/applications-module.h"
#include "ns3/flow-monitor-module.h"

using namespace ns3;

NS_LOG_COMPONENT_DEFINE ("Lab3WifiMobility");

int main (int argc, char *argv[])
{
  double distance = 10.0;             // ระยะห่างระหว่าง AP กับ STA (เมตร)
  std::string phyMode = "OfdmRate6Mbps"; // 802.11a Data rate
  std::string dataRate = "10Mbps";    // อัตราการส่งข้อมูลของ Application
  double simTime = 10.0;              // ระยะเวลาจำลอง (วินาที)
  bool enablePcap = false;

  CommandLine cmd (__FILE__);
  cmd.AddValue ("distance", "ระยะห่างระหว่าง AP กับ STA ในแนวแกน X (เมตร เช่น 10, 50, 100, 150)", distance);
  cmd.AddValue ("phyMode", "PHY Data Mode (เช่น OfdmRate6Mbps, OfdmRate54Mbps)", phyMode);
  cmd.AddValue ("appRate", "อัตราส่งข้อมูล Application (เช่น 5Mbps, 10Mbps)", dataRate);
  cmd.AddValue ("duration", "ระยะเวลาจำลอง (วินาที)", simTime);
  cmd.AddValue ("enablePcap", "เปิดใช้งาน PCAP", enablePcap);
  cmd.Parse (argc, argv);

  Time::SetResolution (Time::NS);

  std::cout << "\n======================================================\n";
  std::cout << " [LAB 3] Wi-Fi 802.11 Distance vs Throughput Simulation\n";
  std::cout << " Distance between AP and STA: " << distance << " meters\n";
  std::cout << " PHY Rate                   : " << phyMode << "\n";
  std::cout << " App Data Rate              : " << dataRate << "\n";
  std::cout << "======================================================\n\n";

  // ----------------------------------------------------
  // 1. สร้าง Node สำหรับ AP (Node 0) และ STA (Node 1)
  // ----------------------------------------------------
  NodeContainer wifiApNode;
  wifiApNode.Create (1);

  NodeContainer wifiStaNode;
  wifiStaNode.Create (1);

  // ----------------------------------------------------
  // 2. กำหนด Channel และ Physical Layer (PHY & Channel)
  // ----------------------------------------------------
  YansWifiChannelHelper channel = YansWifiChannelHelper::Default ();
  // ใช้ LogDistancePropagationLossModel โดยอัตโนมัติจาก Default
  YansWifiPhyHelper phy;
  phy.SetChannel (channel.Create ());

  // ----------------------------------------------------
  // 3. กำหนด Wi-Fi Helper & MAC Layer
  // ----------------------------------------------------
  WifiHelper wifi;
  wifi.SetStandard (WIFI_STANDARD_80211a);
  wifi.SetRemoteStationManager ("ns3::ConstantRateWifiManager",
                                "DataMode", StringValue (phyMode),
                                "ControlMode", StringValue (phyMode));

  WifiMacHelper mac;
  Ssid ssid = Ssid ("ns3-wifi-lab");

  // ติดตั้ง STA MAC ให้กับ STA Node
  mac.SetType ("ns3::StaWifiMac",
               "Ssid", SsidValue (ssid),
               "ActiveProbing", BooleanValue (false));
  NetDeviceContainer staDevices = wifi.Install (phy, mac, wifiStaNode);

  // ติดตั้ง AP MAC ให้กับ AP Node
  mac.SetType ("ns3::ApWifiMac",
               "Ssid", SsidValue (ssid));
  NetDeviceContainer apDevices = wifi.Install (phy, mac, wifiApNode);

  // ----------------------------------------------------
  // 4. ติดตั้ง Mobility Model กำหนดตำแหน่งพิกัด X, Y, Z
  // ----------------------------------------------------
  MobilityHelper mobility;
  Ptr<ListPositionAllocator> positionAlloc = CreateObject<ListPositionAllocator> ();
  positionAlloc->Add (Vector (0.0, 0.0, 0.0));       // AP อยู่ที่จุดกำเนิด (0, 0, 0)
  positionAlloc->Add (Vector (distance, 0.0, 0.0));  // STA อยู่ที่ (distance, 0, 0)
  
  mobility.SetPositionAllocator (positionAlloc);
  mobility.SetMobilityModel ("ns3::ConstantPositionMobilityModel");
  mobility.Install (wifiApNode);
  mobility.Install (wifiStaNode);

  // ----------------------------------------------------
  // 5. ติดตั้ง Internet Protocol Stack
  // ----------------------------------------------------
  InternetStackHelper stack;
  stack.Install (wifiApNode);
  stack.Install (wifiStaNode);

  // ----------------------------------------------------
  // 6. กำหนด IP Address
  // ----------------------------------------------------
  Ipv4AddressHelper address;
  address.SetBase ("192.168.1.0", "255.255.255.0");

  Ipv4InterfaceContainer staInterfaces = address.Assign (staDevices);
  Ipv4InterfaceContainer apInterfaces = address.Assign (apDevices);

  // ----------------------------------------------------
  // 7. ติดตั้ง Applications (ส่ง UDP จาก AP ไปยัง STA)
  // ----------------------------------------------------
  uint16_t port = 5000;

  // Server บน STA (รอรับข้อมูล)
  PacketSinkHelper sinkHelper ("ns3::UdpSocketFactory", InetSocketAddress (Ipv4Address::GetAny (), port));
  ApplicationContainer sinkApp = sinkHelper.Install (wifiStaNode.Get (0));
  sinkApp.Start (Seconds (0.5));
  sinkApp.Stop (Seconds (simTime));

  // Client บน AP (ยิงทราฟฟิกไปหา STA)
  OnOffHelper onOffHelper ("ns3::UdpSocketFactory", InetSocketAddress (staInterfaces.GetAddress (0), port));
  onOffHelper.SetConstantRate (DataRate (dataRate));
  onOffHelper.SetAttribute ("PacketSize", UintegerValue (1024));

  ApplicationContainer clientApp = onOffHelper.Install (wifiApNode.Get (0));
  clientApp.Start (Seconds (1.0));
  clientApp.Stop (Seconds (simTime - 0.5));

  if (enablePcap)
    {
      phy.EnablePcap ("lab3-ap", apDevices.Get (0));
      phy.EnablePcap ("lab3-sta", staDevices.Get (0));
    }

  // ----------------------------------------------------
  // 8. ติดตั้ง FlowMonitor และรันการจำลอง
  // ----------------------------------------------------
  FlowMonitorHelper flowmon;
  Ptr<FlowMonitor> monitor = flowmon.InstallAll ();

  Simulator::Stop (Seconds (simTime));
  Simulator::Run ();

  // ----------------------------------------------------
  // 9. วิเคราะห์ผล Throughput และ Packet Loss
  // ----------------------------------------------------
  monitor->CheckForLostPackets ();
  std::map<FlowId, FlowMonitor::FlowStats> stats = monitor->GetFlowStats ();

  std::cout << "\n------------------- Wireless Performance Summary -------------------\n";
  for (auto const& [flowId, flowStats] : stats)
    {
      std::cout << "Distance: " << distance << " m\n";
      std::cout << "  Sent Packets (Tx)   : " << flowStats.txPackets << "\n";
      std::cout << "  Received Packets (Rx): " << flowStats.rxPackets << "\n";
      std::cout << "  Lost Packets        : " << flowStats.lostPackets;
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
          std::cout << "  Throughput          : " << throughputMbps << " Mbps\n";
          std::cout << "  Average Delay       : " << (flowStats.delaySum.GetSeconds () / flowStats.rxPackets) * 1000.0 << " ms\n";
        }
      else
        {
          std::cout << "  Throughput          : 0 Mbps (Out of Range / Signal too weak!)\n";
        }
      std::cout << "--------------------------------------------------------------------\n";
    }

  Simulator::Destroy ();
  return 0;
}
