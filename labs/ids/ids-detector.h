/*
 * ids-detector.h - ตัวตรวจจับ IDS: Threshold / Tree Ensemble / Oracle
 *
 * โมเดล ML เทรนนอกด้วย Python (scikit-learn) แล้ว export เป็นไฟล์สเปกข้อความ
 * ให้ C++ อ่านมา inference เอง ไม่มี Python รันระหว่างการจำลอง (§0, §4 ของเอกสารออกแบบ)
 * คะแนนที่คำนวณที่นี่ต้องตรงกับ predict_proba(...)[:, 1] ของ sklearn เป๊ะ เพราะมี
 * tools/test_model_roundtrip.py มาทดสอบเทียบและจะ fail build ถ้าต่างกันเกิน 1e-6
 *
 * เอกสารออกแบบ: docs/specs/2026-09-05-stage-b-closed-loop-ids-design.md §4
 */

#ifndef LAB_IDS_DETECTOR_H
#define LAB_IDS_DETECTOR_H

#include "ids-types.h"

#include "ns3/ptr.h"
#include "ns3/simple-ref-count.h"

#include <string>
#include <vector>

namespace ns3
{
namespace lab
{

/**
 * อินเทอร์เฟซร่วมของตัวตรวจจับทุกชนิด
 *
 * Score() ไม่จำกัดช่วง (ตัว ThresholdDetector คืน pps ดิบ ไม่ใช่ความน่าจะเป็น)
 * ส่วน IsAttack() คือจุดตัดสินร่วมเดียวที่ตัวควบคุมเรียกใช้ ไม่ว่าจะเป็นตัวตรวจจับชนิดใด
 */
class IdsDetector : public SimpleRefCount<IdsDetector>
{
  public:
    virtual ~IdsDetector()
    {
    }

    /**
     * ให้คะแนนหนึ่งหน้าต่าง (ไม่จำกัดช่วง ขึ้นกับชนิดตัวตรวจจับ)
     * \param w หน้าต่าง feature ของหนึ่งคีย์ (source IP, dst port)
     * \return คะแนนดิบ
     */
    virtual double Score(const FlowWindow& w) const = 0;

    /**
     * เกณฑ์ตัดสิน เทียบแบบ Score() >= Threshold() คือโจมตี
     */
    virtual double Threshold() const = 0;

    /**
     * เรียกหนึ่งครั้งต่อหนึ่งหน้าต่าง ก่อนจะเริ่มให้คะแนนแถวใดๆ ในหน้าต่างนั้น
     *
     * มีไว้ให้ตัวตรวจจับที่ตัดสินจาก "ภาพรวมทั้งหน้าต่าง" ไม่ใช่จากแถวเดี่ยวๆ
     * (เช่น AggregateThresholdDetector ที่ต้องรู้อัตรารวมของทุกต้นทางก่อน)
     * ค่าเริ่มต้นไม่ทำอะไร ตัวตรวจจับที่ตัดสินรายแถวจึงไม่ต้องสนใจเมธอดนี้
     */
    virtual void BeginWindow(const std::vector<FlowWindow>& windows)
    {
        (void)windows;
    }

    /**
     * จุดตัดสินร่วม: โจมตีเมื่อ Score() >= Threshold()
     */
    bool IsAttack(const FlowWindow& w) const
    {
        return Score(w) >= Threshold();
    }
};

/**
 * B1: ตัวตรวจจับตาม pps ดิบเทียบเกณฑ์คงที่ - ไม่ใช่ ML
 *
 * Score() คืนค่า f[0] (pkt_rate) ตรงๆ ไม่ผ่านโมเดลใดๆ
 */
class ThresholdDetector : public IdsDetector
{
  public:
    /**
     * \param pps เกณฑ์แพ็กเก็ตต่อวินาทีที่ถือว่าเป็นการโจมตี
     */
    explicit ThresholdDetector(double pps);

    double Score(const FlowWindow& w) const override;
    double Threshold() const override;

  private:
    double m_pps; //!< เกณฑ์ pps
};

/**
 * B1-aggregate: เกณฑ์ pps บน "อัตรารวมของทั้งเราเตอร์" ไม่ใช่รายต้นทาง
 *
 * ทำไมต้องมีตัวนี้ (ดูเอกสารออกแบบ §8.3):
 *   Stage A นับ pps รวมทั้งเราเตอร์แล้วเทียบเกณฑ์ ส่วน ThresholdDetector ของ Stage B
 *   ตัดสินรายคีย์ (ต้นทาง, พอร์ต) ผลคือ Flash crowd ที่มีผู้ใช้ 20 คน แต่ละคนต่ำกว่าเกณฑ์
 *   จะไม่ทริกเกอร์อะไรเลย ทั้งที่ Delay พุ่งไป 212 ms ข้อค้นพบเด่นของ Stage A ที่ว่า
 *   Threshold IDS ได้ FPR สูงมากตอน Flash crowd จึงยกมาใช้กับ Stage B ไม่ได้
 *   เพราะ "B1" ของสองสเตจไม่ใช่ตัวตรวจจับเดียวกัน ตัวนี้คือ B1 ของ Stage A ที่แท้จริง
 *
 * ข้อจำกัดโดยธรรมชาติของมัน ซึ่งเป็นประเด็นของเปเปอร์:
 *   ตัวตรวจจับระดับรวมบอกได้แค่ว่า "มีอะไรผิดปกติ" แต่บอกไม่ได้ว่า "ใคร" สิ่งเดียวที่
 *   ทำได้ตอนตอบโต้คือเหมารวมทุกต้นทางที่ยังส่งอยู่ ซึ่งทำให้ผู้ใช้สุจริตโดนลูกหลง
 *   นี่คือเหตุผลที่ตัวชี้วัด Collateral Damage Ratio มีอยู่ตั้งแต่แรก
 */
class AggregateThresholdDetector : public IdsDetector
{
  public:
    /**
     * \param pps เกณฑ์อัตรารวมทั้งเราเตอร์ (แพ็กเก็ตต่อวินาที)
     */
    explicit AggregateThresholdDetector(double pps);

    /** รวม pkt_rate ของทุกคีย์ในหน้าต่างนี้ แล้วจำผลไว้ว่าหน้าต่างนี้เกินเกณฑ์หรือไม่ */
    void BeginWindow(const std::vector<FlowWindow>& windows) override;

    /** คืน 1 ให้ "ทุกแถว" เมื่อหน้าต่างนี้เกินเกณฑ์ (เหมารวม) มิฉะนั้นคืน 0 */
    double Score(const FlowWindow& w) const override;
    double Threshold() const override;

    /** อัตรารวมของหน้าต่างล่าสุด ใช้ตรวจสอบ/ดีบัก */
    double LastAggregateRate() const;

  private:
    double m_pps;              //!< เกณฑ์อัตรารวม
    double m_lastAggRate;      //!< อัตรารวมของหน้าต่างล่าสุด
    bool m_windowOverThreshold; //!< หน้าต่างล่าสุดเกินเกณฑ์หรือไม่
};

/** โครงสร้างหนึ่งโหนดของต้นไม้ตัดสินใจ (แบบ Binary tree ของ sklearn) */
struct TreeNode
{
    bool isLeaf;         //!< true = โหนดใบ, false = โหนด split
    uint32_t featIdx;    //!< ดัชนี feature ที่ใช้ split (ใช้เมื่อ !isLeaf)
    double threshold;    //!< เกณฑ์ split (ใช้เมื่อ !isLeaf)
    uint32_t leftId;     //!< โหนดลูกซ้าย (ใช้เมื่อ !isLeaf)
    uint32_t rightId;    //!< โหนดลูกขวา (ใช้เมื่อ !isLeaf)
    double leafValue;    //!< ค่าที่โหนดใบ (ใช้เมื่อ isLeaf)
};

/**
 * B2 / P: Tree ensemble ที่โหลดจากไฟล์สเปกซึ่ง export มาจาก scikit-learn
 *
 * คะแนนรวม = ค่าเฉลี่ยของ leaf value ทุกต้น ต้องตรงกับ predict_proba(...)[:, 1]
 * ของ RandomForestClassifier เป๊ะ (ดู tools/train_ids_model.py และ §7 ของเอกสารออกแบบ)
 */
class TreeEnsembleDetector : public IdsDetector
{
  public:
    /**
     * โหลดสเปกโมเดลจากไฟล์
     *
     * โยน std::runtime_error เมื่อไฟล์เปิดไม่ได้, รูปแบบผิด, version/type ไม่ตรง,
     * id โหนดไม่ต่อเนื่อง, จำนวน tree ไม่ตรงกับ ntrees หรือที่สำคัญที่สุดคือเมื่อบรรทัด
     * features: ไม่ตรงกับ kFeatureNames ทั้งชุดและลำดับ (กันทั้งบั๊กลำดับ feature สลับ
     * ซึ่งผิดเงียบๆ และกัน Label Leakage เพราะชื่อที่ไม่อยู่ใน kFeatureNames เช่น "label"
     * จะถูกปฏิเสธทันที)
     * \param path พาธไฟล์สเปก
     * \return ตัวตรวจจับที่โหลดเสร็จแล้ว
     */
    static Ptr<TreeEnsembleDetector> LoadFromFile(const std::string& path);

    double Score(const FlowWindow& w) const override;
    double Threshold() const override;

    /**
     * เกณฑ์ "โหมดถูกโจมตี" ที่ TwoLevelDetector ใช้เมื่อสัญญาณระดับรวมยิงแล้ว
     *
     * มาจากบรรทัด `threshold_low:` ในไฟล์สเปก ซึ่ง tools/train_ids_model.py คำนวณจาก
     * การแจกแจงคะแนนของ **แถวที่ไม่ใช่การโจมตีในชุดเทรน** ไม่ใช่ตัวเลขที่จูนมือ
     * ถ้าไฟล์สเปกไม่มีบรรทัดนี้ (ไฟล์รุ่นก่อน) จะคืนค่าเท่ากับ Threshold() ทำให้
     * TwoLevelDetector เสื่อมลงเป็นตัวตรวจจับรายต้นทางธรรมดาอย่างปลอดภัย
     */
    double ThresholdLow() const;

    /**
     * round 3 (S2): แทนที่ threshold_low ที่อ่านจากไฟล์สเปก เพื่อสวีปความไวของ tau_low
     * ต้องได้ 0 <= tauLow <= Threshold() มิฉะนั้น abort
     */
    void SetThresholdLow(double tauLow);

  private:
    // ตั้งค่าเริ่มต้นในคลาสเพราะ LoadFromFile ใช้ Create<TreeEnsembleDetector>() ซึ่งเรียก
    // constructor ปริยาย ไม่มีใครตั้งค่าให้ ปล่อยไว้แล้ว m_hasThresholdLow จะเป็น bool ที่
    // ไม่ถูกกำหนดค่า = undefined behaviour และ m_threshold ก็เคยไม่ถูกกำหนดค่ามาก่อนหน้านี้
    // (รอดมาได้เพราะตัว parser บังคับว่าต้องมีบรรทัด threshold: เสมอ แต่ไม่ควรพึ่งโชค)
    double m_threshold = 0.5;                     //!< ค่าจากบรรทัด threshold:
    double m_thresholdLow = 0.5;                  //!< ค่าจากบรรทัด threshold_low: (ถ้าไม่มี = m_threshold)
    bool m_hasThresholdLow = false;               //!< ไฟล์สเปกระบุ threshold_low มาหรือไม่
    std::vector<std::vector<TreeNode>> m_trees;   //!< ต้นไม้แต่ละต้น เรียงตามดัชนีโหนด
};

/**
 * **วิธีที่เสนอ (Stage D): ตัวตรวจจับสองระดับ**
 *
 * ทำไมต้องสองระดับ - ข้อมูลจากสองทางบังคับโครงนี้ (เอกสารออกแบบ §8.3-§8.6):
 *   - ตรวจจับ **รายต้นทาง** แม่นมาก (precision 1.000, ไม่ทิ้งแพ็กเก็ตสุจริตเลย)
 *     แต่ถูกหลบได้ ESR 0.97 ด้วยการเจือจางอัตราต่อคีย์ (กระจายเครื่อง/กระจายพอร์ต + on-off)
 *   - ตรวจจับ **ระดับรวม** หลบไม่ได้เลย ESR 0.00 ทุกกรณี เพราะการแบ่งไม่ลดผลรวม
 *     แต่บอกไม่ได้ว่าใคร จึงเหมารวมและทิ้งแพ็กเก็ตสุจริต 365-463 แพ็กเก็ต (CDR 0.095
 *     ซึ่งแย่กว่าไม่ป้องกันเลย)
 *   จุดแข็งของสองฝ่ายไม่ทับกัน จุดอ่อนก็ไม่ทับกัน
 *
 * กลไก - **สัญญาณระดับรวมเป็นตัวสลับโหมด ไม่ใช่ตัวสั่งทิ้ง**:
 *   ระดับรวมเงียบ -> ใช้เกณฑ์ปกติของโมเดล (0.5) พฤติกรรมเหมือน B2/P เดิมเป๊ะ
 *   ระดับรวมยิง   -> ลดเกณฑ์รายต้นทางลงเป็น threshold_low
 *
 * เหตุที่ได้ผล วัดมาแล้วบนสถานการณ์ที่หลบสำเร็จ: การหลบทำงานด้วยการดันคะแนนให้
 * ลอด **ใต้เกณฑ์** เท่านั้น ไม่ได้ทำให้แยกไม่ออก แถวผู้โจมตีได้ median 0.200
 * (p75 0.420, max 0.480) ขณะที่แถวที่ไม่ใช่ผู้โจมตีได้ 0.000 ทุกแถว AUC = 0.958
 *
 * เหตุที่ Flash crowd ยังปลอดภัย ทั้งที่มันทำให้ระดับรวมยิง: คะแนนสูงสุดของ
 * Flash crowd 20 คน (1,780 แถว) คือ **0.019** ซึ่งยังต่ำกว่า threshold_low
 * จึงไม่มีใครถูกตราหน้า ไม่ใช่เรื่องโชค แต่เพราะโมเดลแยก "ผู้ใช้เยอะ" ออกจาก
 * "การโจมตีแบบกระจาย" ได้จริงในระดับการจัดอันดับ
 */
class TwoLevelDetector : public IdsDetector
{
  public:
    /**
     * \param trigger ระดับ 1: ตัวตรวจจับระดับรวมที่ทำหน้าที่สลับโหมด (หลบไม่ได้)
     * \param attributor ระดับ 2: โมเดลรายต้นทางที่ทำหน้าที่ชี้ตัวผู้กระทำ (แม่น)
     */
    TwoLevelDetector(Ptr<AggregateThresholdDetector> trigger,
                     Ptr<TreeEnsembleDetector> attributor);

    void BeginWindow(const std::vector<FlowWindow>& windows) override;
    double Score(const FlowWindow& w) const override;
    double Threshold() const override;

    /** หน้าต่างล่าสุดอยู่ในโหมดถูกโจมตีหรือไม่ (ระดับ 1 ยิงแล้วหรือยัง) ใช้บันทึกผล */
    bool InAlertMode() const;

  private:
    Ptr<AggregateThresholdDetector> m_trigger;
    Ptr<TreeEnsembleDetector> m_attributor;
    bool m_alertMode; //!< ตั้งใน BeginWindow ใช้เลือกเกณฑ์ใน Threshold()
};

/**
 * **ablation แบบไม่ใช้ ML ของวิธีที่เสนอ: ตัวตรวจจับสองระดับด้วยเกณฑ์อัตราแพ็กเก็ต**
 *
 * โครงเดียวกับ TwoLevelDetector ทุกประการ ต่างกันที่ระดับ 2 เท่านั้น:
 *   ระดับ 1 - AggregateThresholdDetector เป็นตัวสลับโหมด (ไม่ใช่ตัวสั่งทิ้ง)
 *   ระดับ 2 - เกณฑ์ pkt_rate รายต้นทางธรรมดา (f[0]) ไม่มีโมเดล
 *             ระดับรวมเงียบ -> เกณฑ์ ppsNormal, ระดับรวมยิง -> ลดเป็น ppsLow
 *
 * มีไว้ตอบคำถามว่า "ป่าสุ่ม (forest) จำเป็นจริงหรือไม่" ถ้าตัวนี้ได้ผลเท่ากัน
 * แปลว่าประโยชน์มาจากการสลับเกณฑ์ ไม่ใช่จากโมเดล
 */
class TwoLevelThresholdDetector : public IdsDetector
{
  public:
    /**
     * \param trigger ระดับ 1: ตัวตรวจจับระดับรวมที่ทำหน้าที่สลับโหมด
     * \param ppsNormal เกณฑ์ pkt_rate รายต้นทางตอนระดับรวมเงียบ (> 0)
     * \param ppsLow เกณฑ์ pkt_rate รายต้นทางตอนระดับรวมยิง (> 0 และ <= ppsNormal)
     */
    TwoLevelThresholdDetector(Ptr<AggregateThresholdDetector> trigger,
                              double ppsNormal,
                              double ppsLow);

    void BeginWindow(const std::vector<FlowWindow>& windows) override;
    double Score(const FlowWindow& w) const override;
    double Threshold() const override;

    /** หน้าต่างล่าสุดอยู่ในโหมดถูกโจมตีหรือไม่ (ระดับ 1 ยิงแล้วหรือยัง) ใช้บันทึกผล */
    bool InAlertMode() const;

    /**
     * round 7: เลือก feature ที่ระดับ 2 ใช้ (ดัชนีใน kFeatureNames) ค่าเริ่มต้น 0 = pkt_rate
     * ตั้ง 1 = byte_rate แล้วเกณฑ์ทั้งสองตัวของ constructor มีหน่วยเป็นไบต์/วินาทีแทน
     */
    void SetFeatureIndex(uint32_t idx);

  private:
    Ptr<AggregateThresholdDetector> m_trigger;
    double m_ppsNormal;
    double m_ppsLow;
    bool m_alertMode; //!< ตั้งใน BeginWindow ใช้เลือกเกณฑ์ใน Threshold()
    uint32_t m_featureIndex; //!< feature ที่ Score() คืน (0 = pkt_rate)
};

/**
 * ตัวตรวจจับ "เฉลย" ใช้ดีบักเท่านั้น ห้ามปรากฏในผลของเปเปอร์
 *
 * เป็นจุดเดียวในระบบทั้งหมดที่ได้รับอนุญาตให้อ่าน labelAttack เพื่อให้คะแนน
 * เพราะมีไว้แยกอาการว่า "actuator พัง" หรือ "โมเดลไม่เก่ง" เท่านั้น (§1 ของเอกสารออกแบบ)
 */
class OracleDetector : public IdsDetector
{
  public:
    double Score(const FlowWindow& w) const override;
    double Threshold() const override;
};

} // namespace lab
} // namespace ns3

#endif /* LAB_IDS_DETECTOR_H */
