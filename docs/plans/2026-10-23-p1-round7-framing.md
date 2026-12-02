# Paper 1 รอบ 7 — framing memo (หลังเห็นผล)

วันที่: 2026-10-23 · ข้อมูล: `results/p1/p1_round7_analysis.txt`, `p1_round7_rules.txt`, `p1_round7_cells.csv` (seeds 1401–1430, 276 cells × 30)
แผนที่กำหนดไว้ก่อนรัน: `docs/plans/2026-10-22-p1-round7.md` (commit `e8a1939`)

## 1. Decision rules (รายงานตามที่ลงทะเบียน ห้ามปรับ)

| Rule | ผล | ผลต่อ paper |
|---|---|---|
| R7-1 FQ-host ≤ Two-level ด้าน CDR ใน ≥ 4/6 | **FAIL** (3/6: evade, split15, finplain ผ่าน; dist, flash, finevade ไม่ผ่าน) | ห้ามเขียนว่า host-fair queueing dominate attribution; ให้รายงานรายสถานการณ์ |
| R7-2 forest ทุกตัวพลาด ≥ 3/6 OOD mimicry | **FAIL** (ทุก forest พลาดแค่ ood8 200×0.3) | C2 คงถ้อยคำเดิมได้ แต่ต้องบอกขอบเขต: Forest (single-level) evaded ใน ood2/5/6; Two-level ไม่ |
| R7-3 Two-level < FQ และ FQ-host ใน victim cells ≥ 2/3 | **PASS** (3/3; split15 −0.33, evade −0.04, finplain −0.05) | claim ใหม่: attribution จ่ายผลเมื่อ victim เป็นคอขวด |
| R7-4 collateral ใน flash80 | **FAIL** (0 drops) | crowd collateral ของ forest มาจากโหลด ×4 ต่อผู้ใช้ ไม่ใช่จำนวนผู้ใช้ |
| R7-5 replication 1301 vs 1401 | 0/48 ต่างอย่างมีนัยสำคัญ | ผลหลักทำซ้ำได้บน block ใหม่ |

## 2. ข้อค้นพบหลัก (ตัวเลข = aw CDR / aw attack Mb/s, mean ของ 30 seeds)

1. **Link เป็นคอขวด, ผู้ใช้ 3 คน**: FQ-host และ Hashlimit-1M ให้บริการผู้ใช้ดีเท่าหรือดีกว่า attribution
   (evade: FQ-host 0.005/15.9, Hashlimit-1M 0.000/4.6, Two-level 0.012/5.9, FQ+Two-level 0.001/5.8)
   แต่ FQ-family ปล่อย attack ถึงปลายทางเกือบเต็ม
2. **Victim เป็นคอขวด (Server1 10 Mb/s)**: FQ-family เสียประโยชน์ เพราะ attack ที่ปล่อยผ่านไปทำร้ายผู้ใช้ที่ victim
   (split15: Two-level 0.048 vs FQ 0.375, FQ-host 0.387) → R7-3 PASS
3. **Crowd (20 ผู้ใช้ × 8 Mb/s) + attack**: Forest single-level ดีที่สุด (finplain 0.067/1.4, finevade 0.235/5.0)
   Two-level ทิ้งผู้ใช้ (finplain 0.331, ~12.9k legit drops) — กลไก share_of_total เดิม; ที่ 80 ผู้ใช้ × 2 Mb/s ไม่มี collateral และ Two-level ดีที่สุดใน finevade80 (0.116)
4. **Per-source rate limit ต้อง calibrate ต่อ site**: Hashlimit-1M ดีมากกับผู้ใช้ 2 Mb/s แต่ทำลาย flash crowd (CDR 0.479); Hashlimit-4M ไม่กันอะไร
5. **ข้อจำกัดของทุก design**: bots จำนวนมากอัตราต่ำ (100×0.6, 200×0.3 mimicry) หลบทุก detector และทุก rate limit; FQ ทำให้แย่ลง (CDR 0.58–0.69)
6. **Non-monotone misses (6×2.5–3.0 constant)** หลบทุก forest — memorisation artefact ของ training grid (share_of_total + rate pockets; `p1_ood_paths.txt`) แต่ผู้ใช้ไม่เสียหาย (CDR ≈ 0)
7. **Policer-sig** ช่วยเฉพาะ attack ที่ยิงพอร์ตเดียว (dist 0.006, finplain 0.111) ไม่ช่วยกับ mimicry ข้ามพอร์ต; Blackhole แย่ที่สุดทุก cell
8. **Two-level-bytes** แทบไม่ยิง (evaded ใน 4/6) — byte-rate threshold จาก training ไม่ทั่วไป
9. **Real trace (BCCC)**: forest transfer ไม่ได้ (attack windows flagged 0.18% ที่ τ, benign windows 4.6%)
10. **TCP split15**: Two-level ≈ FQ-CoDel ด้านผู้ใช้; Forest single-level evaded

## 3. คำตอบของ title (ข้อเสนอ)

Per-source attribution จ่ายผลเมื่อ (a) victim ไม่ใช่ link เป็นคอขวด หรือ (b) attack ซ่อนในฝูงชน (single-level Forest) และเมื่อการโจมตีอยู่ใกล้ training grid
ไม่จ่ายผลเมื่อ link เป็นคอขวดและผู้ใช้เบา (FQ-host หรือ per-source rate limit ที่ calibrate แล้วพอ), เมื่อ bots จำนวนมากอัตราต่ำ, และบน traffic จริงโดยไม่ retrain
