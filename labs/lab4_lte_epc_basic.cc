/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/**
 * ============================================================================
 * LAB 4: LTE/4G EPC (Evolved Packet Core) Network Simulation
 * ============================================================================
 * วัตถุประสงค์:
 * 1. เข้าใจสถาปัตยกรรม LTE/4G Evolved Packet Core (EPC)
 *    ประกอบด้วย: eNB (เสาสัญญาณ LTE), MME (Mobility Management Entity),
 *               S-GW (Serving Gateway) และ P-GW (PDN Gateway)
 * 2. เรียนรู้การใช้ LteHelper และ PointToPointEpcHelper ใน ns-3
 * 3. ศึกษา QoS Bearer Management และ EPS Bearer
 * 4. วิเคราะห์ Throughput, Delay, Packet Loss ของ UE
 *
 * Topology:
 *   [Remote Host] --P2P 1Gbps/1ms-- [P-GW/EPC] --LTE-- [eNB] --LTE-- [UE1..UEn]
 *
 * วิธีรัน (หลังคัดลอกไฟล์ไปที่ scratch/):
 *   ./ns3 run scratch/labs/lab4_lte_epc_basic
 *   ./ns3 run "scratch/labs/lab4_lte_epc_basic --numUes=6 --simTime=30"
 *   ./ns3 run "scratch/labs/lab4_lte_epc_basic --distance=300 --numUes=5"
 * ============================================================================
 */

#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/internet-module.h"
#include "ns3/mobility-module.h"
#include "ns3/lte-module.h"
#include "ns3/applications-module.h"
#include "ns3/point-to-point-module.h"
#include "ns3/flow-monitor-module.h"
#include <iomanip>

using namespace ns3;

NS_LOG_COMPONENT_DEFINE ("Lab4LteEpcBasic");

int main (int argc, char *argv[])
{
  // ============================================================
  // พารามิเตอร์ที่ปรับได้ผ่าน CommandLine
  // ============================================================
  uint32_t numUes     = 3;      // จำนวน UE (User Equipment)
  double   simTime    = 20.0;   // เวลาจำลองรวม (วินาที)
  double   distance   = 60.0;   // ระยะห่างระหว่าง eNB กับ UE (เมตร)
  bool     enablePcap = false;  // เปิด/ปิด PCAP capture
  bool     enableLog  = false;  // เปิด/ปิด ns-3 LTE Logging

  CommandLine cmd (__FILE__);
  cmd.AddValue ("numUes",     "จำนวน UE ในเซลล์ LTE", numUes);
  cmd.AddValue ("simTime",    "ระยะเวลาจำลอง (วินาที)", simTime);
  cmd.AddValue ("distance",   "ระยะห่าง UE จาก eNB (เมตร)", distance);
  cmd.AddValue ("enablePcap", "เปิดใช้งาน PCAP Capture", enablePcap);
  cmd.AddValue ("enableLog",  "เปิดใช้งาน LTE Module Logging", enableLog);
  cmd.Parse (argc, argv);

  if (enableLog)
    {
      LogComponentEnable ("LteHelper", LOG_LEVEL_INFO);
      LogComponentEnable ("EpcHelper", LOG_LEVEL_INFO);
    }

  Time::SetResolution (Time::NS);

  std::cout << "\n================================================================\n";
  std::cout << " [LAB 4] LTE/4G EPC Network Simulation\n";
  std::cout << " Number of UEs  : " << numUes << "\n";
  std::cout << " Sim Time       : " << simTime << " seconds\n";
  std::cout << " UE Distance    : " << distance << " meters from eNB\n";
  std::cout << "================================================================\n\n";

  // ============================================================
  // STEP 1: สร้าง LteHelper และ EpcHelper
  // LteHelper  : ตัวช่วยหลักสำหรับสร้าง LTE Radio Access Network (RAN)
  // EpcHelper  : สร้าง EPC Core Network (MME, S-GW, P-GW) พร้อม P2P links
  // ============================================================
  Ptr<LteHelper>             lteHelper = CreateObject<LteHelper> ();
  Ptr<PointToPointEpcHelper> epcHelper = CreateObject<PointToPointEpcHelper> ();
  lteHelper->SetEpcHelper (epcHelper);

  // Path Loss Model: Friis Free-Space (เหมาะสำหรับสภาพแวดล้อมเปิด)
  lteHelper->SetPathlossModelType (TypeId::LookupByName ("ns3::FriisPropagationLossModel"));

  // ============================================================
  // STEP 2: ดึง P-GW Node (จุดเชื่อมต่อ EPC กับ Internet)
  // ============================================================
  Ptr<Node> pgw = epcHelper->GetPgwNode ();

  // ============================================================
  // STEP 3: สร้าง Remote Host (Internet Server) เชื่อมกับ P-GW
  // ============================================================
  NodeContainer remoteHostContainer;
  remoteHostContainer.Create (1);
  Ptr<Node> remoteHost = remoteHostContainer.Get (0);

  InternetStackHelper internet;
  internet.Install (remoteHostContainer);

  // P2P Link: P-GW <-> Remote Host (1 Gbps, 1ms latency)
  PointToPointHelper p2pHelper;
  p2pHelper.SetDeviceAttribute  ("DataRate", StringValue ("1Gbps"));
  p2pHelper.SetChannelAttribute ("Delay",    StringValue ("1ms"));

  NetDeviceContainer internetDevices = p2pHelper.Install (pgw, remoteHost);

  Ipv4AddressHelper ipv4h;
  ipv4h.SetBase ("1.0.0.0", "255.0.0.0");
  Ipv4InterfaceContainer internetIpIfaces = ipv4h.Assign (internetDevices);
  Ipv4Address remoteHostAddr = internetIpIfaces.GetAddress (1);

  // Static Route: Remote Host -> UE subnet (7.0.0.0/8) ผ่าน P-GW
  Ipv4StaticRoutingHelper ipv4RoutingHelper;
  Ptr<Ipv4StaticRouting> remoteHostStaticRouting =
      ipv4RoutingHelper.GetStaticRouting (remoteHost->GetObject<Ipv4> ());
  remoteHostStaticRouting->AddNetworkRouteTo (Ipv4Address ("7.0.0.0"), Ipv4Mask ("255.0.0.0"), 1);

  // ============================================================
  // STEP 4: สร้าง eNB และ UE Nodes
  // ============================================================
  NodeContainer enbNodes;
  enbNodes.Create (1);

  NodeContainer ueNodes;
  ueNodes.Create (numUes);

  // ============================================================
  // STEP 5: กำหนดตำแหน่ง (Mobility)
  // eNB: (0, 0, 0) | UE: กระจายรอบ eNB ในรัศมี = distance
  // ============================================================
  MobilityHelper mobility;

  // eNB: อยู่นิ่ง
  mobility.SetMobilityModel ("ns3::ConstantPositionMobilityModel");
  mobility.Install (enbNodes);
  enbNodes.Get (0)->GetObject<MobilityModel> ()->SetPosition (Vector (0.0, 0.0, 0.0));

  // UE: กระจายรอบ eNB
  mobility.SetPositionAllocator ("ns3::UniformDiscPositionAllocator",
                                 "X",   DoubleValue (0.0),
                                 "Y",   DoubleValue (0.0),
                                 "rho", DoubleValue (distance));
  mobility.SetMobilityModel ("ns3::ConstantPositionMobilityModel");
  mobility.Install (ueNodes);

  // ============================================================
  // STEP 6: ติดตั้ง LTE Net Devices
  // ============================================================
  NetDeviceContainer enbLteDevs = lteHelper->InstallEnbDevice (enbNodes);
  NetDeviceContainer ueLteDevs  = lteHelper->InstallUeDevice  (ueNodes);

  // ============================================================
  // STEP 7: ติดตั้ง Internet Stack และ Assign UE IP
  // EPC จะจ่าย IP จาก 7.0.0.0/8 subnet ให้ UE
  // ============================================================
  internet.Install (ueNodes);
  Ipv4InterfaceContainer ueIpIfaces = epcHelper->AssignUeIpv4Address (NetDeviceContainer (ueLteDevs));

  // Default Route ของ UE ชี้ไปที่ P-GW (Default Gateway)
  for (uint32_t u = 0; u < ueNodes.GetN (); ++u)
    {
      Ptr<Node> ueNode = ueNodes.Get (u);
      Ptr<Ipv4StaticRouting> ueStaticRouting =
          ipv4RoutingHelper.GetStaticRouting (ueNode->GetObject<Ipv4> ());
      ueStaticRouting->SetDefaultRoute (epcHelper->GetUeDefaultGatewayAddress (), 1);
    }

  // ============================================================
  // STEP 8: Attach UE กับ eNB (สร้าง Default EPS Bearer)
  // ============================================================
  lteHelper->Attach (ueLteDevs, enbLteDevs.Get (0));

  // ============================================================
  // STEP 9: ติดตั้ง UDP Application
  // Remote Host -> ส่ง UDP Downlink ไปยัง UE แต่ละตัว
  // ============================================================
  uint16_t dlPort = 1234;
  ApplicationContainer serverApps;
  ApplicationContainer clientApps;

  for (uint32_t u = 0; u < ueNodes.GetN (); ++u)
    {
      // UDP Sink บน UE (รับข้อมูล)
      PacketSinkHelper sinkHelper ("ns3::UdpSocketFactory",
                                   InetSocketAddress (Ipv4Address::GetAny (), dlPort + u));
      serverApps.Add (sinkHelper.Install (ueNodes.Get (u)));

      // UDP Client บน Remote Host (ส่งข้อมูลไปยัง UE)
      UdpClientHelper clientHelper (ueIpIfaces.GetAddress (u), dlPort + u);
      clientHelper.SetAttribute ("Interval",    TimeValue (MicroSeconds (1000)));  // 1000 pkts/s
      clientHelper.SetAttribute ("MaxPackets",  UintegerValue (UINT32_MAX));
      clientHelper.SetAttribute ("PacketSize",  UintegerValue (1024));             // 1 KB/packet
      clientApps.Add (clientHelper.Install (remoteHost));
    }

  serverApps.Start (Seconds (1.0));
  serverApps.Stop  (Seconds (simTime));
  clientApps.Start (Seconds (1.0));
  clientApps.Stop  (Seconds (simTime - 0.5));

  // ============================================================
  // STEP 10: FlowMonitor Setup
  // ============================================================
  FlowMonitorHelper flowmonHelper;
  Ptr<FlowMonitor> flowMonitor = flowmonHelper.InstallAll ();

  if (enablePcap)
    p2pHelper.EnablePcapAll ("lab4-lte");

  // ============================================================
  // STEP 11: รัน Simulation
  // ============================================================
  Simulator::Stop (Seconds (simTime));
  std::cout << "[*] Starting LTE Simulation...\n\n";
  Simulator::Run ();

  // ============================================================
  // STEP 12: วิเคราะห์ผลและพิมพ์รายงาน
  // ============================================================
  std::cout << "\n=== 📊 FlowMonitor Results (LTE/4G EPC Simulation) ===\n\n";

  flowMonitor->CheckForLostPackets ();
  Ptr<Ipv4FlowClassifier> classifier =
      DynamicCast<Ipv4FlowClassifier> (flowmonHelper.GetClassifier ());
  FlowMonitor::FlowStatsContainer stats = flowMonitor->GetFlowStats ();

  double totalThroughput = 0.0;
  double totalDelay      = 0.0;
  double totalTxPkts     = 0.0;
  double totalRxPkts     = 0.0;
  int    flowCount       = 0;
  double txDuration      = simTime - 1.0;

  for (auto it = stats.begin (); it != stats.end (); ++it)
    {
      Ipv4FlowClassifier::FiveTuple t = classifier->FindFlow (it->first);

      double throughput = 0.0;
      double avgDelay   = 0.0;
      if (it->second.rxPackets > 0)
        {
          throughput = (it->second.rxBytes * 8.0) / (txDuration * 1e6);
          avgDelay   = (it->second.delaySum.GetNanoSeconds () / 1e6) / it->second.rxPackets;
        }

      double lossRate = 0.0;
      if (it->second.txPackets > 0)
        lossRate = ((it->second.txPackets - it->second.rxPackets) * 100.0) / it->second.txPackets;

      std::cout << "Flow " << it->first << " | UE " << ++flowCount << "\n";
      std::cout << "  " << t.sourceAddress << " -> " << t.destinationAddress << "\n";
      std::cout << "  TX: " << it->second.txPackets
                << " | RX: " << it->second.rxPackets << "\n";
      std::cout << "  Throughput : " << std::fixed << std::setprecision (3) << throughput << " Mbps\n";
      std::cout << "  Avg Delay  : " << std::fixed << std::setprecision (3) << avgDelay   << " ms\n";
      std::cout << "  Pkt Loss   : " << std::fixed << std::setprecision (2) << lossRate   << " %\n\n";

      totalThroughput += throughput;
      totalDelay      += avgDelay;
      totalTxPkts     += it->second.txPackets;
      totalRxPkts     += it->second.rxPackets;
    }

  if (flowCount > 0)
    {
      double overallLoss = ((totalTxPkts - totalRxPkts) * 100.0) / totalTxPkts;
      std::cout << "=== 📈 Summary ===\n";
      std::cout << "  Flows          : " << flowCount << "\n";
      std::cout << "  Total Tput     : " << std::fixed << std::setprecision (3) << totalThroughput << " Mbps\n";
      std::cout << "  Per-UE Tput    : " << std::fixed << std::setprecision (3) << totalThroughput / flowCount << " Mbps\n";
      std::cout << "  Avg Delay      : " << std::fixed << std::setprecision (3) << totalDelay / flowCount << " ms\n";
      std::cout << "  Overall Loss   : " << std::fixed << std::setprecision (2) << overallLoss << " %\n";
    }

  std::cout << "\n================================================================\n";
  std::cout << " [LAB 4] Simulation Complete!\n";
  std::cout << "================================================================\n\n";

  Simulator::Destroy ();
  return 0;
}
