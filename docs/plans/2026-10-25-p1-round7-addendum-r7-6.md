# Paper 1 รอบ 7 — addendum: fair queueing ที่คอขวดฝั่ง victim (R7-6)

วันที่: 2026-10-25 · สถานะ: กำหนดก่อนรัน — commit ก่อนรัน group `victim2` ใด ๆ
เหตุ: reviewer (Fable, รอบตรวจหลัง round 7) ชี้ว่า victim cells ของ R7-3 ติดตั้ง FQ-CoDel/FQ-host บน core link
เท่านั้น ส่วนลิงก์ 10 Mb/s ไป Server1 ซึ่งเป็นคอขวดจริงยังเป็น pfifo_fast ค่าเริ่มต้นของ ns-3 การเทียบจึงยังไม่ใช่กับ
fair queueing ที่วางไว้ตรงคอขวด addendum นี้เป็นการทดสอบเพิ่มหลังเห็นผล R7-3 (post hoc ต่อ R7-3) และต้องรายงานแบบนั้น

## Flag ใหม่

`--serverQdisc=none|fq|fqhost` (default `none` = ไม่แตะ qdisc ของลิงก์ SiteRouter→Server1 เลย ผลเดิมต้องเหมือนเดิมทุกไบต์)
`fq` = FqCoDelQueueDisc ค่าเริ่มต้นบนอุปกรณ์ขาออกของ SiteRouter ไป Server1; `fqhost` = แบบเดียวกัน + SrcHostPacketFilter

## Cells (seeds 1401–1430, group `victim2`, label `r7w_<scen>_<design>`, ทุกตัว `--serverRate=10Mbps`)

| cell | args |
|---|---|
| r7w_base_none | base (3 users, 2 Mb/s), `--defense=none` |
| r7w_flash_none | flash (20 users × 8 Mb/s), `--defense=none` |
| r7w_{evade,split15,finplain}_sfq | `--defense=none --serverQdisc=fq` |
| r7w_{evade,split15,finplain}_sfqhost | `--defense=none --serverQdisc=fqhost` |
| r7w_{evade,split15,finplain}_pablip_sfqhost | Two-level (IP key, λ=1, trigger 3000) + `--serverQdisc=fqhost` |

11 cells × 30 = 330 runs. Scenario strings ตาม `tools/run_p1_round3.sh:67-73`

## Rule R7-6 (กำหนดก่อนรัน)

เทียบ Two-level บน core (cells `r7v_<scen>_pablip` ที่มีอยู่แล้ว) กับ fair queueing บนลิงก์ victim (`r7w_<scen>_sfq`, `r7w_<scen>_sfqhost`)
ด้วย paired CDR (reference เดียวกับ R7-3: `r7_base_none` / `r7_flash_none`) ราย seed:
claim "attribution pays when the victim, not the link, is the bottleneck" คงไว้ได้ก็ต่อเมื่อ 95% CI ของ
(pablip − sfq) และ (pablip − sfqhost) อยู่ต่ำกว่า 0 ทั้งคู่ใน ≥ 2 จาก 3 scenarios
ถ้าไม่ผ่าน paper ต้องเขียนว่า attribution ช่วยเมื่อคอขวดอยู่ปลายทางของ fair queue (downstream) เท่านั้น
และ fair queueing ที่วางตรงคอขวด victim ให้ผลเท่าหรือดีกว่า

รายงานเชิงพรรณนา (ไม่ใช้ตัดสิน): CDR เทียบกับ reference ที่ 10 Mb/s (`r7w_base_none`, `r7w_flash_none`) และผลต่าง
(pablip_sfqhost − sfqhost) ว่า attribution เพิ่มอะไรเมื่อมี fair queueing ที่ victim แล้ว

## แก้ไขก่อนรัน (2026-10-25, ก่อนรัน group victim2 ใด ๆ ใน seeds 1401–1430)

ข้อสมมติข้างต้นว่าลิงก์ Server1 ใช้ pfifo_fast **ผิด**: ns-3 build นี้ (`a16f7438`) ติดตั้ง `FqCoDelQueueDisc`
เป็น root qdisc ค่าเริ่มต้นบนทุกอุปกรณ์ตอน `Ipv4AddressHelper::Assign`
(`src/internet/helper/ipv4-address-helper.cc:171` → `TrafficControlHelper::Default`,
`src/traffic-control/helper/traffic-control-helper.cc:104`) ดังนั้น
- ลิงก์ victim ใน cells `r7v_*` ของ R7-3 มี FQ-CoDel แบบ flow-fair (5-tuple) อยู่แล้ว
- `--serverQdisc=fq` ติดตั้ง qdisc ชนิดเดียวกับค่าเริ่มต้น ผลจึงเหมือน `--serverQdisc=none` ทุกไบต์ (gate 22a)
  cells `r7w_*_sfq` จึงเท่ากับ `r7v_*_none` ทางโครงสร้าง (คงไว้เป็นการตรวจซ้ำ)
- ส่วนที่ใหม่จริงคือ `sfqhost` (host-fair ที่ลิงก์ victim) และ `pablip_sfqhost`

Rule R7-6 **ไม่เปลี่ยน** และรัน cells ตามตารางเดิมทุกตัว การตีความ: (pablip − sfq) คือ Two-level ที่ core
เทียบกับ flow-fair FQ-CoDel ที่ลิงก์ victim (ค่าเริ่มต้น); (pablip − sfqhost) คือเทียบกับ host-fair FQ ที่ลิงก์ victim
