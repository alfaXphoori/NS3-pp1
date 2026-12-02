# Paper 1 รอบ 7 — addendum 2: host-fair queueing ที่ทั้งสองลิงก์ (R7-7)

วันที่: 2026-10-26 · สถานะ: กำหนดก่อนรัน — commit ก่อนรัน group `victim3` ใด ๆ
เหตุ: reviewer (Fable รอบ 2) ชี้ว่าใน cells victim ลิงก์ core ยังอิ่มด้วย (evade: CDR ของ None 0.338 ที่ 10 Mb/s เทียบ 0.331
ที่ 100 Mb/s) และไม่เคยมี cell ที่วาง host-fair FQ ทั้งที่ core และที่ลิงก์ victim พร้อมกัน R7-3 เทียบ Two-level กับ FQ ที่ core
(victim เป็น FQ-CoDel ค่าเริ่มต้น) ส่วน R7-6 เทียบกับ host-fair ที่ victim อย่างเดียว (core เป็น FIFO)
addendum นี้ post hoc ต่อ R7-3 และ R7-6 และต้องรายงานแบบนั้น

## Cells (seeds 1401–1430, group `victim3`, label `r7x_<scen>_fqhost_sfqhost`, `--serverRate=10Mbps`)

`--defense=fq_host --serverQdisc=fqhost` บน evade, split15, finplain (scenario strings ตาม `tools/run_p1_round3.sh:67-73`)
3 cells × 30 = 90 runs, prefix `results/p1/lab7_round7x`

(cell "FQ-CoDel ที่ core + FQ-CoDel ที่ victim" มีอยู่แล้วคือ `r7v_<scen>_fq` เพราะลิงก์ victim ใช้ FQ-CoDel ค่าเริ่มต้น)

## Rule R7-7 (กำหนดก่อนรัน)

paired CDR (reference เดียวกับ R7-3: `r7_base_none` / `r7_flash_none`) ราย seed ของ Two-level บน core (`r7v_<scen>_pablip`)
ลบ host-fair FQ ทั้งสองลิงก์ (`r7x_<scen>_fqhost_sfqhost`):
claim "attribution pays when the victim is a bottleneck" คงไว้ได้ก็ต่อเมื่อ 95% CI ของผลต่างอยู่ต่ำกว่า 0 ใน ≥ 2 จาก 3 scenarios
ถ้าไม่ผ่าน paper ต้องเขียนว่า attribution ช่วยเฉพาะเมื่อไม่ได้วาง fair queueing ไว้ที่ทุกลิงก์ที่คับคั่ง และตัดแถวที่ 3
ของ decision table ออก

รายงานเชิงพรรณนา: attack ที่ไปถึง victim ของ cell ใหม่ เทียบกับ Two-level; และการแยก loss ว่าเกิดที่ core หรือ victim
(core-queue legit drops จาก `legit_drops_by_queue` เทียบ loss ทั้งหมด) สำหรับ cells `r7v_*_none`
