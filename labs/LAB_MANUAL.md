# 🧪 ns-3 Hands-on Laboratory Manual (คู่มือปฏิบัติการเรียนรู้ ns-3)

คู่มือปฏิบัติการนี้ออกแบบมาเพื่อให้ผู้เรียนเข้าใจหลักการทำงานของระบบเครือข่ายคอมพิวเตอร์และการจำลองด้วย **ns-3** อย่างเป็นลำดับขั้นตอน จากเครือข่ายพื้นฐาน 2 โหนด ไปจนถึงการจัดเส้นทางหลายจุด, ระบบเครือข่ายไร้สาย (Wi-Fi), เครือข่ายมือถือ LTE/5G และการรักษาความปลอดภัยเครือข่าย

---

## 📋 สารบัญปฏิบัติการ

| Lab | ชื่อปฏิบัติการ | หัวข้อการเรียนรู้ | ไฟล์โค้ด |
| :--- | :--- | :--- | :--- |
| **Lab 1** | [Point-to-Point & Packet Analysis](#lab-1-point-to-point-communication--packet-analysis) | DataRate, Delay, Wireshark, RTT, FlowMonitor | [lab1_p2p_basic.cc](file:///C:/Users/ASUS%20NUC/Desktop/NS3/labs/lab1_p2p_basic.cc) |
| **Lab 2** | [Multi-hop Routing & TCP vs UDP](#lab-2-multi-hop-routing--tcp-vs-udp-congestion-behavior) | Subnet Routing, Bottleneck Link, Congestion Control | [lab2_routing_tcp_udp.cc](file:///C:/Users/ASUS%20NUC/Desktop/NS3/labs/lab2_routing_tcp_udp.cc) |
| **Lab 3** | [Wi-Fi Wireless LAN & Mobility](#lab-3-wi-fi-wireless-lan--distance-vs-throughput) | 802.11 PHY/MAC, Mobility, Path Loss, Signal Range | [lab3_wifi_mobility.cc](file:///C:/Users/ASUS%20NUC/Desktop/NS3/labs/lab3_wifi_mobility.cc) |
| **Lab 4** | [LTE/4G EPC Network Simulation](#lab-4-lte4g-epc-network-simulation) | LteHelper, EpcHelper, Bearer, Handover, QoS | [lab4_lte_epc_basic.cc](file:///C:/Users/ASUS%20NUC/Desktop/NS3/labs/lab4_lte_epc_basic.cc) |
| **Lab 5** | [5G NR & AI/ML-assisted Scheduling](#lab-5-5g-nr--aiml-assisted-scheduling) | 5G NR, QoS Classes (eMBB/URLLC/mMTC), RL Reward | [lab5_5gnr_ai_integration.cc](file:///C:/Users/ASUS%20NUC/Desktop/NS3/labs/lab5_5gnr_ai_integration.cc) |
| **Lab 6** | [Network Security & Intrusion Detection](#lab-6-network-security--intrusion-detection-ids) | DoS/DDoS Simulation, Packet Monitoring, IDS Threshold | [lab6_network_security_ids.cc](file:///C:/Users/ASUS%20NUC/Desktop/NS3/labs/lab6_network_security_ids.cc) |

---

## 🚀 วิธีการรัน Lab ใน ns-3

ns-3 คอมไพล์เฉพาะไฟล์ที่อยู่ใต้โฟลเดอร์ `scratch/` เท่านั้น จึงต้องวางโฟลเดอร์ `labs/` ไว้ใต้ `scratch/` (ns-3 v3.36+ รองรับโฟลเดอร์ย่อยใน `scratch/`) ทุกคำสั่งในคู่มือนี้จึงเรียกด้วยพาธ `scratch/labs/<ชื่อแล็บ>`

**กรณีติดตั้ง ns-3 บนเครื่องโดยตรง (Native):**
```bash
# คัดลอกทั้งโฟลเดอร์ labs ไปไว้ใต้ scratch/ ของ ns-3
cp -r labs <ns-3-path>/scratch/

# สั่งรันจาก root directory ของ ns-3
cd <ns-3-path>
./ns3 run scratch/labs/lab1_p2p_basic
```

**กรณีใช้ Docker (docker-compose.yml ของ Repository นี้):**
`./labs` ถูก Mount เข้าไปที่ `scratch/labs` ให้อัตโนมัติแล้ว ไม่ต้องคัดลอกไฟล์เอง แก้โค้ดบน Host แล้วสั่งรันในคอนเทนเนอร์ได้ทันที
```bash
docker compose exec ns3 bash
./ns3 run scratch/labs/lab1_p2p_basic
```

---

## Lab 1: Point-to-Point Communication & Packet Analysis

### 🎯 วัตถุประสงค์
1. เข้าใจขั้นตอนการสร้าง Node, Channel, NetDevice, Protocol Stack และ Application
2. เรียนรู้การใช้ Wireshark ตรวจสอบโครงสร้างของแพ็กเก็ต (Header, Payload, IP, UDP, Port)
3. ศึกษาความสัมพันธ์ระหว่าง Link Delay กับ Round-Trip Time (RTT)

### 📐 โครงสร้างเครือข่าย (Topology)
```mermaid
flowchart LR
    N0["Node 0 (Client) - IP: 10.1.1.1"] <-->|P2P Link: 5Mbps, 2ms| N1["Node 1 (Server) - IP: 10.1.1.2"]
```

---

### 🧪 ขั้นตอนการทดลอง

#### การทดลองที่ 1.1: รันด้วยค่าเริ่มต้นและตรวจสอบ Log
```bash
./ns3 run scratch/labs/lab1_p2p_basic
```
**สิ่งที่สังเกต:**
- ดู Log จาก Terminal: เวลาที่ Client ส่งแพ็กเก็ต และเวลาที่ Server ส่ง Echo ตอบกลับ
- ตรวจสอบรายงานของ FlowMonitor ใน Terminal

#### การทดลองที่ 1.2: วิเคราะห์ไฟล์ PCAP ใน Wireshark
เมื่อรันเสร็จ โปรแกรมจะสร้างไฟล์ `lab1-p2p-0-0.pcap` และ `lab1-p2p-1-0.pcap`:
```bash
wireshark lab1-p2p-0-0.pcap
```
**สิ่งที่ให้ตรวจสอบใน Wireshark:**
1. ดู **Source IP / Destination IP** และ **Port (9)**
2. ตรวจสอบ **Delta time** ระหว่าง Packet Request กับ Echo Reply (คำนวณ RTT)
3. ขนาดของ Frame และ Packet Payload

#### การทดลองที่ 1.3: ปรับเปลี่ยนพารามิเตอร์ Link Delay และขนาดแพ็กเก็ต
ทดลองรันโดยส่งค่า Arguments เพื่อเปลี่ยน Delay เป็น 50ms และ Packet Size เป็น 512 Bytes:
```bash
./ns3 run "scratch/labs/lab1_p2p_basic --delay=50ms --packetSize=512 --maxPackets=5"
```
**คำถามท้าย Lab 1:**
- *เมื่อตั้งค่า Delay ของสายเป็น 50ms ค่า Average One-way Delay ใน FlowMonitor และเวลาตอบสนองใน Wireshark เปลี่ยนแปลงไปอย่างไร สอดคล้องกับสูตรคำนวณทางทฤษฎีหรือไม่?*

---

## Lab 2: Multi-hop Routing & TCP vs UDP Congestion Behavior

### 🎯 วัตถุประสงค์
1. เรียนรู้การจำลองเครือข่ายข้าม Subnet ผ่าน Router (`Ipv4GlobalRoutingHelper`)
2. ศึกษาปรากฏการณ์คอขวด (Bottleneck Link) เมื่ออัตราการส่งข้อมูลสูงกว่า Bandwidth ของเส้นทาง
3. เปรียบเทียบพฤติกรรมการจัดการความคับคั่ง (Congestion Control) ระหว่าง **UDP (No Congestion Control)** กับ **TCP (Adaptive Congestion Control)**

### 📐 โครงสร้างเครือข่าย (Topology)
```mermaid
flowchart LR
    N0["Node 0 (Client) - 10.1.1.1"] -->|Access Link: 10Mbps, 2ms| N1["Node 1 (Router)"]
    N1 -->|Bottleneck Link: 1Mbps, 20ms| N2["Node 2 (Server) - 10.1.2.2"]
```

---

### 🧪 ขั้นตอนการทดลอง

#### การทดลองที่ 2.1: ทดสอบทราฟฟิกแบบ UDP (อัตราส่ง 2 Mbps สูงกว่าคอขวด 1 Mbps)
```bash
./ns3 run "scratch/labs/lab2_routing_tcp_udp --protocol=UDP --appRate=2Mbps --bottleneckBw=1Mbps"
```
**ผลลัพธ์ที่คาดหวัง:**
- UDP จะยิงข้อมูลอัตราคงที่ 2 Mbps อย่างต่อเนื่องโดยไม่รับรู้สภาพเครือข่าย
- คิวที่ Router (Node 1) จะล้น (Buffer Overflow) ทำให้เกิด **Packets Dropped/Lost สูงถึง ~50%**
- Throughput ที่ปลายทางจะได้รับสูงสุดเพียง ~1 Mbps (เท่ากับขนาดคอขวด)

#### การทดลองที่ 2.2: ทดสอบทราฟฟิกแบบ TCP (ส่งข้อมูลเต็มกำลัง)
```bash
./ns3 run "scratch/labs/lab2_routing_tcp_udp --protocol=TCP --bottleneckBw=1Mbps"
```
**ผลลัพธ์ที่คาดหวัง:**
- TCP Congestion Control (เช่น TCP NewReno / Cubic) จะตรวจจับการสูญหายของแพ็กเก็ต และปรับขนาด Congestion Window (cwnd) ให้พอดีกับ Bandwidth 1 Mbps
- **Packets Dropped/Lost จะลดลงเหลือน้อยมาก (< 1-2%)**
- ได้รับข้อมูลอย่างถูกต้องครบถ้วน

#### บันทึกผลเปรียบเทียบ:
| ตัวชี้วัด (Metrics) | UDP (2 Mbps Load) | TCP (Bulk Send) |
| :--- | :--- | :--- |
| Packets Transmitted (Tx) | | |
| Packets Received (Rx) | | |
| Packets Dropped (%) | | |
| Effective Throughput | | |
| Average End-to-End Delay | | |

**คำถามท้าย Lab 2:**
- *เหตุใด UDP จึงเกิด Packet Loss สูง ในขณะที่ TCP สามารถส่งข้อมูลผ่านคอขวดได้โดยแทบไม่มี Packet Loss?*

---

## Lab 3: Wi-Fi Wireless LAN & Distance vs Throughput

### 🎯 วัตถุประสงค์
1. เรียนรู้การจำลองเครือข่ายไร้สายมาตรฐาน IEEE 802.11 (Wi-Fi)
2. ศึกษาการกำหนดตำแหน่งทางกายภาพของโหนดด้วย `MobilityHelper`
3. วิเคราะห์ผลกระทบของระยะทาง (Distance) และการลดทอนของสัญญาณ (Path Loss) ต่อ Throughput และ Packet Loss

### 📐 โครงสร้างเครือข่าย (Topology)
```mermaid
flowchart LR
    AP["Node 0: Access Point (AP) - (0, 0, 0)"] -.->|Wireless 802.11a - Distance d m| STA["Node 1: Station (STA) - (d, 0, 0)"]
```

---

### 🧪 ขั้นตอนการทดลอง

#### การทดลองที่ 3.1: สังเกต Throughput ที่ระยะห่างต่างๆ
รันคำสั่งโดยเปลี่ยนค่าพารามิเตอร์ระยะทาง (`--distance`):

1. **ระยะใกล้ (10 เมตร):**
   ```bash
   ./ns3 run "scratch/labs/lab3_wifi_mobility --distance=10"
   ```
2. **ระยะปานกลาง (50 เมตร):**
   ```bash
   ./ns3 run "scratch/labs/lab3_wifi_mobility --distance=50"
   ```
3. **ระยะไกล (100 เมตร):**
   ```bash
   ./ns3 run "scratch/labs/lab3_wifi_mobility --distance=100"
   ```
4. **ระยะสุดขอบสัญญาณ (150 - 200 เมตร):**
   ```bash
   ./ns3 run "scratch/labs/lab3_wifi_mobility --distance=150"
   ./ns3 run "scratch/labs/lab3_wifi_mobility --distance=200"
   ```

#### ตารางบันทึกผลการทดลอง:
| ระยะทาง (เมตร) | Tx Packets | Rx Packets | Lost Packets (%) | Throughput (Mbps) | Average Delay (ms) |
| :---: | :---: | :---: | :---: | :---: | :---: |
| 10 m | | | | | |
| 50 m | | | | | |
| 100 m | | | | | |
| 150 m | | | | | |
| 200 m | | | | | |

**คำถามท้าย Lab 3:**
- *ที่ระยะทางเท่าใดสัญญาณ Wi-Fi เริ่มสูญหายจน Throughput กลายเป็น 0 Mbps?*
- *ปัจจัยใดบ้างในทางกายภาพที่ส่งผลต่อระยะการส่งของสัญญาณ Wi-Fi (เช่น Transmission Power, Antenna Gain, Propagation Model, Noise Floor)?*

---

## Lab 4: LTE/4G EPC Network Simulation

### 🎯 วัตถุประสงค์
1. เข้าใจสถาปัตยกรรม LTE/4G Evolved Packet Core (EPC) และส่วนประกอบสำคัญ (eNB, MME, S-GW, P-GW)
2. เรียนรู้การใช้ `LteHelper` และ `PointToPointEpcHelper` ใน ns-3 เพื่อสร้างเครือข่าย LTE ครบวงจร
3. ศึกษาการจัดสรร Bearer และ QoS Class Identifier (QCI) สำหรับแต่ละ UE
4. วิเคราะห์ Throughput, Delay และ Packet Loss ของ UE ที่อยู่ห่างจาก eNB ในระยะต่างๆ

### 📐 โครงสร้างเครือข่าย (Topology)
```mermaid
flowchart LR
    RH["Remote Host\n10.1.1.x"] <-->|P2P 1Gbps, 1ms| PGW["P-GW / S-GW\n(EPC Core)"]
    PGW <-->|LTE Radio| ENB["eNodeB (eNB)\n7.0.0.x"]
    ENB <-->|LTE Radio| UE1["UE 1\n7.0.0.2"]
    ENB <-->|LTE Radio| UE2["UE 2\n7.0.0.3"]
    ENB <-->|LTE Radio| UE3["UE 3\n7.0.0.4"]
```

---

### 🧪 ขั้นตอนการทดลอง

#### การทดลองที่ 4.1: จำลองเครือข่าย LTE พื้นฐาน (3 UE)
```bash
./ns3 run scratch/labs/lab4_lte_epc_basic
```
**สิ่งที่สังเกต:**
- ดู Log แสดง eNB IP, UE IP ที่ได้รับจาก EPC (DHCP-like assignment)
- ดูรายงาน FlowMonitor: Throughput ต่อ UE, Average Delay, Packet Loss

#### การทดลองที่ 4.2: เพิ่มจำนวน UE และดูผลกระทบต่อ Throughput
```bash
# UE 3 ตัว (ค่าเริ่มต้น)
./ns3 run "scratch/labs/lab4_lte_epc_basic --numUes=3"

# UE 6 ตัว
./ns3 run "scratch/labs/lab4_lte_epc_basic --numUes=6"

# UE 10 ตัว
./ns3 run "scratch/labs/lab4_lte_epc_basic --numUes=10"
```

#### ตารางบันทึกผลการทดลอง:
| จำนวน UE | Total Throughput (Mbps) | Per-UE Avg. Throughput (Mbps) | Avg. Delay (ms) | Packet Loss (%) |
| :---: | :---: | :---: | :---: | :---: |
| 3 | | | | |
| 6 | | | | |
| 10 | | | | |

#### การทดลองที่ 4.3: ปรับระยะห่าง UE จาก eNB
```bash
# ระยะ 60 เมตร (ใกล้)
./ns3 run "scratch/labs/lab4_lte_epc_basic --distance=60"

# ระยะ 300 เมตร (ปานกลาง)
./ns3 run "scratch/labs/lab4_lte_epc_basic --distance=300"

# ระยะ 800 เมตร (ไกล)
./ns3 run "scratch/labs/lab4_lte_epc_basic --distance=800"
```

**คำถามท้าย Lab 4:**
- *เมื่อจำนวน UE เพิ่มขึ้น Throughput ต่อ UE ลดลงตามสัดส่วนหรือไม่ เพราะอะไร?*
- *ระยะห่างจาก eNB ส่งผลต่อค่า SINR และ MCS อย่างไร และส่งผลต่อ Throughput อย่างไร?*

---

## Lab 5: 5G NR & AI/ML-assisted Scheduling

> ⚠️ **ขอบเขตของแล็บนี้ (อ่านก่อนเริ่ม):** โค้ด `lab5_5gnr_ai_integration.cc` **ไม่ได้ใช้โมดูล 5G NR จริง** (`nr` / 5G-LENA) แต่จำลองลิงก์ gNB→UE ด้วย `PointToPointHelper` และ **ไม่มี RL Agent ที่เรียนรู้จริง** — สวิตช์ `--enableRL` เพียงเปิดการคำนวณและแสดงค่า Reward จากผลที่วัดได้เท่านั้น ไม่ได้ย้อนกลับไปเปลี่ยนการจัดสรรทรัพยากรใดๆ
>
> แล็บนี้จึงมีไว้เพื่อเข้าใจ **แนวคิด** QoS Class และรูปแบบของ Reward Function ไม่ใช่เพื่อวัดประสิทธิภาพ 5G NR เชิงปริมาณ ตัวเลขที่ได้ห้ามนำไปอ้างอิงเป็นผล 5G NR ถ้าต้องการ PHY/MAC ของ NR จริง (Numerology, Resource Block, BWP, HARQ) ต้องติดตั้งโมดูล `nr` เพิ่มและเขียนใหม่

### 🎯 วัตถุประสงค์
1. เข้าใจความแตกต่างของ QoS Classes ใน 5G: **eMBB** (Enhanced Mobile Broadband), **URLLC** (Ultra-Reliable Low Latency Communication) และ **mMTC** (Massive Machine Type Communication)
2. เข้าใจรูปแบบการจำลองทราฟฟิกแยกตามคลาสบริการ ด้วยแบบจำลองเชิงแนวคิด (Abstraction) ที่ไม่ผูกกับ PHY/MAC จริง
3. ศึกษาหลักการออกแบบ Reward Function สำหรับ Network Scheduling ในเชิง Reinforcement Learning

### 📐 โครงสร้างเครือข่าย (Topology)
```mermaid
flowchart TD
    GNB["gNodeB (gNB)\n5G Base Station"] --> eMBB["eMBB UEs (High Throughput)\nVideo Streaming, AR/VR"]
    GNB --> URLLC["URLLC UEs (Ultra-Low Latency)\nIndustrial Control, V2X"]
    GNB --> mMTC["mMTC UEs (Many Devices)\nIoT Sensors, Smart Meter"]
    RL["RL Scheduler\n(AI-based RB Allocation)"] -.->|สั่งจัดสรร Resource Blocks| GNB
```

---

### 🧪 ขั้นตอนการทดลอง

#### การทดลองที่ 5.1: จำลองแบบ Static Scheduling (ไม่มี RL)
```bash
./ns3 run "scratch/labs/lab5_5gnr_ai_integration --numUes=6 --enableRL=false"
```
**สิ่งที่สังเกต:**
- Throughput และ Delay ของแต่ละ QoS Class
- URLLC ต้องการ Delay < 1ms แต่ Static Scheduler อาจไม่รองรับ

#### การทดลองที่ 5.2: เปิดใช้งานการคำนวณ RL Reward
```bash
./ns3 run "scratch/labs/lab5_5gnr_ai_integration --numUes=6 --enableRL=true"
```
**สิ่งที่สังเกต:**
- ค่า Reward ที่คำนวณจาก Throughput, Delay และ Loss ของแต่ละ Flow
- ⚠️ Throughput/Delay จะ **ไม่ต่างจากการทดลองที่ 5.1** เพราะยังไม่มีตัว Scheduler ที่นำ Reward ไปใช้จริง จุดประสงค์คือฝึกอ่านและออกแบบ Reward Function

#### ตารางเปรียบเทียบ:
| QoS Class | Static Throughput | RL Throughput | Static Delay (ms) | RL Delay (ms) | RL Reward |
| :---: | :---: | :---: | :---: | :---: | :---: |
| eMBB | | | | | |
| URLLC | | | | | |
| mMTC | | | | | |

**คำถามท้าย Lab 5:**
- *ทำไม URLLC จึงต้องการกลยุทธ์การจัดสรร Resource Block ที่แตกต่างจาก eMBB?*
- *Reward Function ที่ดีสำหรับ Network Scheduler ควรออกแบบอย่างไรเพื่อสมดุลทั้ง 3 QoS Class?*

---

## Lab 6: Network Security & Intrusion Detection (IDS)

### 🎯 วัตถุประสงค์
1. เรียนรู้การจำลองการโจมตีเครือข่ายแบบ **DoS/DDoS (Denial of Service)** ด้วย ns-3
2. ศึกษาการติดตั้งระบบตรวจจับการบุกรุก (IDS - Intrusion Detection System) แบบ Threshold-based
3. วิเคราะห์ผลกระทบของการโจมตีต่อ Legitimate Traffic (Throughput, Delay, Packet Loss)
4. ทำความเข้าใจ Metrics สำคัญของ IDS: Detection Rate, False Positive Rate

### 📐 โครงสร้างเครือข่าย (Topology)
```mermaid
flowchart LR
    ATK1["Attacker 1\n(UDP Flood)"] --> IDS
    ATK2["Attacker 2\n(UDP Flood)"] --> IDS
    ATK3["Attacker 3\n(UDP Flood)"] --> IDS
    LC1["Legit Client 1\n(TCP Normal)"] --> IDS
    LC2["Legit Client 2\n(TCP Normal)"] --> IDS
    LC3["Legit Client 3\n(TCP Normal)"] --> IDS
    IDS["Router + IDS Node\n(Packet Monitor + Threshold Alert)"] --> SRV["Server\n(Target)"]
```

---

### 🧪 ขั้นตอนการทดลอง

> 🔧 **พารามิเตอร์สำคัญสองตัว:** `--coreRate` (ค่าเริ่มต้น 20 Mbps) คือแบนด์วิดท์ของลิงก์ Router→Server ซึ่งทำหน้าที่เป็น **คอขวด** ของระบบ ถ้าตั้งกว้างเกินไปการโจมตีจะไหลผ่านได้หมดโดยไม่กระทบผู้ใช้สุจริตเลย และ `--threshold` (ค่าเริ่มต้น 1000 pps) คือเกณฑ์แจ้งเตือนของ IDS ซึ่งต้องสูงกว่าโหลดปกติของผู้ใช้สุจริต มิฉะนั้น IDS จะเตือนตลอดเวลาแม้ไม่มีการโจมตี
>
> 💾 **เก็บผลลงไฟล์ CSV อัตโนมัติ:** เพิ่ม `--csvPrefix=results/p1/lab6` เพื่อให้เขียนไฟล์ `results/p1/lab6_summary.csv` (สรุป 1 บรรทัดต่อการรัน) และ `results/p1/lab6_timeseries.csv` (Throughput ทุก 0.5 วินาที สำหรับพล็อตกราฟเทียบเวลา) จากนั้นรวมผลหลาย Seed ด้วย `python3 tools/aggregate_lab6.py results/p1/lab6_summary.csv`

#### การทดลองที่ 6.1: ทดสอบสถานการณ์ไม่มีการโจมตี (Baseline)
```bash
./ns3 run "scratch/labs/lab6_network_security_ids --numAttackers=0 --numClients=3 --legitRate=2Mbps"
```
**สิ่งที่สังเกต:**
- Throughput ปกติของ Legitimate Clients
- ไม่มี IDS Alert

#### การทดลองที่ 6.2: โจมตีแบบ DoS (Attacker 1 ตัว)
```bash
./ns3 run "scratch/labs/lab6_network_security_ids --numAttackers=1 --attackRate=5Mbps --numClients=3"
```

#### การทดลองที่ 6.3: โจมตีแบบ DDoS (Attacker หลายตัว)
```bash
./ns3 run "scratch/labs/lab6_network_security_ids --numAttackers=3 --attackRate=10Mbps --numClients=3"
```

#### ตารางเปรียบเทียบผลกระทบ:
| สถานการณ์ | Attacker Rate | Legit Throughput (Mbps) | Legit Delay (ms) | Packet Loss (%) | IDS Alerts |
| :---: | :---: | :---: | :---: | :---: | :---: |
| ไม่มีการโจมตี | 0 Mbps | | | | 0 |
| DoS (1 Attacker) | 5 Mbps | | | | |
| DDoS (3 Attackers) | 10 Mbps | | | | |

> 📌 **ค่าอ้างอิงที่วัดได้จริง** (ค่าเริ่มต้น `--coreRate=20Mbps --threshold=1000`, 3 seeds) ใช้ตรวจว่าผลของคุณอยู่ในระดับเดียวกันหรือไม่:
> | สถานการณ์ | Legit Tput | Legit Delay | Legit Loss | IDS Alerts |
> | :--- | :---: | :---: | :---: | :---: |
> | ไม่มีการโจมตี | ~6.1 Mbps | ~3.5 ms | 0% | 0 |
> | DoS 1 ตัว @5 Mbps | ~6.1 Mbps | ~3.5 ms | 0% | 8 |
> | DDoS 3 ตัว @10 Mbps | ~6.1 Mbps | **~27.3 ms** | 0% | 8 |
>
> **จุดสังเกตสำคัญ:** ผลกระทบของ DDoS ปรากฏที่ **Delay (เพิ่ม 7.8 เท่า)** ไม่ใช่ Throughput หรือ Packet Loss ของผู้ใช้สุจริต เพราะคิวแบบ DropTail ที่คอขวดทิ้งแพ็กเก็ตของฝั่งที่ส่งหนักกว่า (ผู้โจมตีสูญเสียไป 36% ขณะที่ผู้ใช้สุจริตยังส่งครบ 100%) — เป็นเหตุผลว่าทำไมการวัดเฉพาะ Throughput จึงมองไม่เห็นการโจมตี

**คำถามท้าย Lab 6:**
- *การโจมตี DDoS ส่งผลต่อ Legitimate Users อย่างไรเมื่อเปรียบเทียบกับการไม่มีการโจมตี?*
- *Threshold-based IDS มีข้อจำกัดอะไรบ้าง? และเหตุใดจึงต้องพัฒนาไปสู่ ML-based IDS?*
- *False Positive Rate (FPR) มีความสำคัญอย่างไรในระบบ IDS จริง?*

---

## 📊 แบบฝึกหัดท้าทายเพิ่มเติม (Challenge Exercises)

1. **Challenge 1 (Lab 1):** ดัดแปลงโค้ดให้ Node 0 ส่งทราฟฟิกไปยัง Node 1 โดยใช้โปรโตคอล TCP พร้อมคำนวณเวลารวมที่ใช้ในการส่งไฟล์ขนาด 10 MB
2. **Challenge 2 (Lab 2):** เพิ่ม Client อีก 1 ตัว (Node 3) เชื่อมต่อเข้ากับ Router ให้ส่งทราฟฟิกแข่งกับ Node 0 ไปยัง Server ตัวเดียวกัน เพื่อดูพฤติกรรมความยุติธรรม (TCP Fairness)
3. **Challenge 3 (Lab 3):** เปลี่ยน `ConstantPositionMobilityModel` เป็น `ConstantVelocityMobilityModel` ให้ Node 1 เคลื่อนที่ออกจาก AP ด้วยความเร็ว 10 เมตร/วินาที และพล็อต Throughput เทียบกับเวลา
4. **Challenge 4 (Lab 4):** เพิ่ม UE จำนวน 10 ตัวและจำลองการ Handover โดยย้าย UE จาก eNB หนึ่งไปยังอีก eNB หนึ่ง สังเกตการเปลี่ยนแปลงของ Throughput และ Delay ระหว่าง Handover
5. **Challenge 5 (Lab 5):** เปิดใช้งาน `--enableRL=true` และปรับ Threshold ของ Reward Function เพื่อดูผลกระทบต่อการจัดสรร Resource Block ระหว่าง eMBB/URLLC/mMTC
6. **Challenge 6 (Lab 6):** เพิ่มจำนวน Attacker Nodes เป็น 10 ตัว และปรับค่า Attack Rate ให้สูงขึ้น สังเกตว่า IDS Threshold ที่เหมาะสมควรอยู่ที่เท่าใด

---
