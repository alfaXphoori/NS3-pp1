/*
 * ids-detector.cc - ตัวตรวจจับ IDS: Threshold / Tree Ensemble / Oracle
 *
 * เอกสารออกแบบ: docs/specs/2026-09-05-stage-b-closed-loop-ids-design.md §4
 */

#include "ids-detector.h"

#include "ns3/abort.h"

#include <cstdio>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace ns3
{
namespace lab
{

// ---------------------------------------------------------------------------
// ThresholdDetector (B1)
// ---------------------------------------------------------------------------

ThresholdDetector::ThresholdDetector(double pps)
    : m_pps(pps)
{
}

double
ThresholdDetector::Score(const FlowWindow& w) const
{
    return w.f[0]; // pkt_rate ดิบ ไม่ผ่านโมเดล
}

double
ThresholdDetector::Threshold() const
{
    return m_pps;
}

// ---------------------------------------------------------------------------
// AggregateThresholdDetector (B1-aggregate: ตัวตรวจจับแบบเดียวกับ Stage A)
// ---------------------------------------------------------------------------

AggregateThresholdDetector::AggregateThresholdDetector(double pps)
    : m_pps(pps),
      m_lastAggRate(0.0),
      m_windowOverThreshold(false)
{
}

void
AggregateThresholdDetector::BeginWindow(const std::vector<FlowWindow>& windows)
{
    // อัตรารวมทั้งเราเตอร์ = ผลบวก pkt_rate ของทุกคีย์ในหน้าต่างนี้
    // บวกจาก f[0] ตรงๆ ไม่คำนวณย้อนจาก share_of_total เพราะการหารด้วยสัดส่วนจะขยาย
    // ความคลาดเคลื่อนจุดทศนิยมของคีย์ที่มีสัดส่วนน้อยมาก
    m_lastAggRate = 0.0;
    for (const auto& w : windows)
    {
        m_lastAggRate += w.f[0];
    }
    m_windowOverThreshold = (m_lastAggRate >= m_pps);
}

double
AggregateThresholdDetector::Score(const FlowWindow& w) const
{
    // เหมารวม: ถ้าหน้าต่างนี้เกินเกณฑ์ ทุกต้นทางที่ยังส่งอยู่ถูกตัดสินว่าโจมตีเหมือนกันหมด
    // ตัวตรวจจับระดับรวมแยกไม่ออกว่าใครเป็นใคร นี่คือข้อจำกัดที่ตั้งใจให้เห็น ไม่ใช่บั๊ก
    (void)w;
    return m_windowOverThreshold ? 1.0 : 0.0;
}

double
AggregateThresholdDetector::Threshold() const
{
    return 0.5; // Score เป็น 0 หรือ 1 เท่านั้น จุดตัดจึงอยู่ตรงกลาง
}

double
AggregateThresholdDetector::LastAggregateRate() const
{
    return m_lastAggRate;
}

// ---------------------------------------------------------------------------
// TreeEnsembleDetector (B2 / P)
// ---------------------------------------------------------------------------

namespace
{

/**
 * ตัดช่องว่างหัวท้ายบรรทัด และตัดคอมเมนต์ท้ายบรรทัด (ถ้ามี) ออก - ยังไม่ต้องใช้ในตอนนี้
 * เก็บไว้เป็น helper เล็กๆ สำหรับ trim
 */
std::string
Trim(const std::string& s)
{
    const std::string ws = " \t\r\n";
    size_t start = s.find_first_not_of(ws);
    if (start == std::string::npos)
    {
        return "";
    }
    size_t end = s.find_last_not_of(ws);
    return s.substr(start, end - start + 1);
}

/**
 * แยกสตริงด้วยตัวคั่นเดียว (ใช้กับบรรทัด features: ที่คั่นด้วยจุลภาค)
 */
std::vector<std::string>
Split(const std::string& s, char delim)
{
    std::vector<std::string> out;
    std::stringstream ss(s);
    std::string item;
    while (std::getline(ss, item, delim))
    {
        out.push_back(Trim(item));
    }
    return out;
}

} // namespace

Ptr<TreeEnsembleDetector>
TreeEnsembleDetector::LoadFromFile(const std::string& path)
{
    std::ifstream in(path.c_str());
    if (!in.is_open())
    {
        throw std::runtime_error("TreeEnsembleDetector: เปิดไฟล์สเปกโมเดลไม่ได้: " + path);
    }

    Ptr<TreeEnsembleDetector> det = Create<TreeEnsembleDetector>();
    bool haveVersion = false;
    bool haveFeatures = false;
    bool haveType = false;
    bool haveThreshold = false;
    uint32_t declaredNtrees = 0;
    bool haveNtrees = false;

    // สถานะของต้นไม้ที่กำลังอ่านอยู่ (นอกลูป while เพราะบล็อก "tree N" คร่อมหลายบรรทัด)
    bool inTree = false;
    std::vector<TreeNode> curTree;

    auto flushTree = [&]() {
        if (inTree)
        {
            det->m_trees.push_back(curTree);
            curTree.clear();
            inTree = false;
        }
    };

    std::string rawLine;
    uint32_t lineNo = 0;
    while (std::getline(in, rawLine))
    {
        ++lineNo;
        std::string line = Trim(rawLine);
        if (line.empty() || line[0] == '#')
        {
            continue;
        }

        std::istringstream ls(line);
        std::string key;
        ls >> key;

        if (key == "version:")
        {
            int v = 0;
            ls >> v;
            if (v != 1)
            {
                throw std::runtime_error(
                    "TreeEnsembleDetector: version ต้องเป็น 1 แต่พบ " + std::to_string(v) +
                    " (บรรทัด " + std::to_string(lineNo) + ")");
            }
            haveVersion = true;
        }
        else if (key == "features:")
        {
            // ที่เหลือของบรรทัดคือรายการ feature คั่นด้วยจุลภาค - ต้อง re-parse จาก line ดิบ
            // เพราะ istringstream ตัดด้วยช่องว่าง ซึ่งจะพังถ้ามีช่องว่างรอบจุลภาค
            size_t colonPos = line.find(':');
            std::string rest = Trim(line.substr(colonPos + 1));
            std::vector<std::string> names = Split(rest, ',');

            // ด่านสำคัญที่สุดของตัวโหลด: features: ต้องตรงกับ kFeatureNames ทั้งชุดและ
            // ลำดับเป๊ะ กันทั้งบั๊กลำดับ feature สลับ (ผิดเงียบๆ ไม่มีอาการ) และกัน
            // Label Leakage (ชื่อที่ไม่อยู่ใน kFeatureNames เช่น "label" ถูกปฏิเสธทันที)
            if (names.size() != kNumFeatures)
            {
                throw std::runtime_error(
                    "TreeEnsembleDetector: บรรทัด features: มี " + std::to_string(names.size()) +
                    " รายการ แต่โมเดลต้องมี " + std::to_string(kNumFeatures) + " รายการ (บรรทัด " +
                    std::to_string(lineNo) + ")");
            }
            for (uint32_t i = 0; i < kNumFeatures; ++i)
            {
                if (names[i] != kFeatureNames[i])
                {
                    throw std::runtime_error(
                        "TreeEnsembleDetector: features: ไม่ตรงกับ kFeatureNames ที่ดัชนี " +
                        std::to_string(i) + " - คาดหวัง \"" + std::string(kFeatureNames[i]) +
                        "\" แต่พบ \"" + names[i] + "\" (บรรทัด " + std::to_string(lineNo) + ")");
                }
            }
            haveFeatures = true;
        }
        else if (key == "type:")
        {
            std::string t;
            ls >> t;
            if (t != "tree_ensemble")
            {
                throw std::runtime_error(
                    "TreeEnsembleDetector: type ต้องเป็น tree_ensemble แต่พบ \"" + t +
                    "\" (บรรทัด " + std::to_string(lineNo) + ")");
            }
            haveType = true;
        }
        else if (key == "threshold:")
        {
            ls >> det->m_threshold;
            haveThreshold = true;
        }
        else if (key == "threshold_low:")
        {
            // เกณฑ์โหมดถูกโจมตีของ TwoLevelDetector - เป็นตัวเลือก ไฟล์รุ่นก่อนไม่มีบรรทัดนี้
            // และต้องยังโหลดได้ (ไฟล์ผลของ Stage B/C ที่เก็บไว้แล้วต้องทำซ้ำได้)
            ls >> det->m_thresholdLow;
            det->m_hasThresholdLow = true;
        }
        else if (key == "ntrees:")
        {
            ls >> declaredNtrees;
            haveNtrees = true;
        }
        else if (key == "tree")
        {
            flushTree();
            uint32_t treeIdx = 0;
            ls >> treeIdx;
            if (treeIdx != det->m_trees.size())
            {
                throw std::runtime_error(
                    "TreeEnsembleDetector: บล็อก tree ต้องเรียงลำดับ 0..ntrees-1 แต่พบ tree " +
                    std::to_string(treeIdx) + " ในตำแหน่งที่ควรเป็น tree " +
                    std::to_string(det->m_trees.size()) + " (บรรทัด " + std::to_string(lineNo) +
                    ")");
            }
            inTree = true;
        }
        else if (key == "node")
        {
            if (!inTree)
            {
                throw std::runtime_error(
                    "TreeEnsembleDetector: พบบรรทัด node ก่อนมีบรรทัด tree (บรรทัด " +
                    std::to_string(lineNo) + ")");
            }
            uint32_t nodeId = 0;
            std::string kind;
            ls >> nodeId >> kind;

            if (nodeId != curTree.size())
            {
                throw std::runtime_error(
                    "TreeEnsembleDetector: id ของ node ต้องเริ่มที่ 0 และต่อเนื่องไม่มีช่องว่าง "
                    "แต่พบ node " +
                    std::to_string(nodeId) + " ในตำแหน่งที่ควรเป็น node " +
                    std::to_string(curTree.size()) + " (บรรทัด " + std::to_string(lineNo) + ")");
            }

            TreeNode n{};
            if (kind == "split")
            {
                n.isLeaf = false;
                uint32_t featIdx = 0;
                double thresh = 0.0;
                uint32_t leftId = 0;
                uint32_t rightId = 0;
                if (!(ls >> featIdx >> thresh >> leftId >> rightId))
                {
                    throw std::runtime_error(
                        "TreeEnsembleDetector: บรรทัด split รูปแบบผิด (บรรทัด " +
                        std::to_string(lineNo) + ")");
                }
                if (featIdx >= kNumFeatures)
                {
                    throw std::runtime_error(
                        "TreeEnsembleDetector: split อ้างดัชนี feature " +
                        std::to_string(featIdx) + " ซึ่งเกินขอบเขต kNumFeatures=" +
                        std::to_string(kNumFeatures) + " (บรรทัด " + std::to_string(lineNo) + ")");
                }
                n.featIdx = featIdx;
                n.threshold = thresh;
                n.leftId = leftId;
                n.rightId = rightId;
            }
            else if (kind == "leaf")
            {
                n.isLeaf = true;
                if (!(ls >> n.leafValue))
                {
                    throw std::runtime_error(
                        "TreeEnsembleDetector: บรรทัด leaf รูปแบบผิด (บรรทัด " +
                        std::to_string(lineNo) + ")");
                }
            }
            else
            {
                throw std::runtime_error("TreeEnsembleDetector: ชนิด node ไม่รู้จัก \"" + kind +
                                          "\" (บรรทัด " + std::to_string(lineNo) + ")");
            }
            curTree.push_back(n);
        }
        else
        {
            throw std::runtime_error("TreeEnsembleDetector: บรรทัดไม่รู้จัก \"" + key +
                                      "\" (บรรทัด " + std::to_string(lineNo) + ")");
        }
    }
    flushTree();

    if (!haveVersion || !haveFeatures || !haveType || !haveThreshold || !haveNtrees)
    {
        throw std::runtime_error(
            "TreeEnsembleDetector: ไฟล์สเปกไม่ครบ (ต้องมี version/features/type/threshold/ntrees): " +
            path);
    }
    if (det->m_trees.size() != declaredNtrees)
    {
        throw std::runtime_error(
            "TreeEnsembleDetector: ntrees ประกาศไว้ " + std::to_string(declaredNtrees) +
            " แต่พบบล็อก tree จริง " + std::to_string(det->m_trees.size()) + " บล็อก");
    }
    if (det->m_trees.empty())
    {
        throw std::runtime_error("TreeEnsembleDetector: ไม่มีบล็อก tree เลยในไฟล์: " + path);
    }
    for (const auto& tree : det->m_trees)
    {
        if (tree.empty())
        {
            throw std::runtime_error("TreeEnsembleDetector: พบบล็อก tree ที่ไม่มี node เลย");
        }
    }

    return det;
}

double
TreeEnsembleDetector::Score(const FlowWindow& w) const
{
    double sum = 0.0;
    for (const auto& tree : m_trees)
    {
        // เริ่มที่โหนด 0 เสมอ - เดินจนเจอ leaf
        uint32_t nodeId = 0;
        while (!tree[nodeId].isLeaf)
        {
            const TreeNode& n = tree[nodeId];
            // convention ของ sklearn: ไปทางซ้ายเมื่อ x[featIdx] <= threshold มิฉะนั้นไปขวา
            // สลับด้าน (ใช้ < แทน <=) จะทำให้ค่าที่ตกพอดีบนเกณฑ์ไปผิดกิ่งอย่างเงียบๆ
            if (w.f[n.featIdx] <= n.threshold)
            {
                nodeId = n.leftId;
            }
            else
            {
                nodeId = n.rightId;
            }
        }
        sum += tree[nodeId].leafValue;
    }
    return sum / static_cast<double>(m_trees.size());
}

double
TreeEnsembleDetector::Threshold() const
{
    return m_threshold;
}

double
TreeEnsembleDetector::ThresholdLow() const
{
    // ไม่มีบรรทัด threshold_low: ในสเปก -> คืนเกณฑ์ปกติ ทำให้ TwoLevelDetector
    // เสื่อมลงเป็นตัวตรวจจับรายต้นทางธรรมดา ไม่ใช่ล้มหรือเดาค่าเอง
    return m_hasThresholdLow ? m_thresholdLow : m_threshold;
}

void
TreeEnsembleDetector::SetThresholdLow(double tauLow)
{
    NS_ABORT_MSG_IF(tauLow < 0 || tauLow > Threshold(),
                    "TreeEnsembleDetector::SetThresholdLow: ต้องได้ 0 <= tauLow <= threshold");
    m_thresholdLow = tauLow;
    m_hasThresholdLow = true;
}

// ---------------------------------------------------------------------------
// TwoLevelDetector (วิธีที่เสนอ - Stage D)
// ---------------------------------------------------------------------------

TwoLevelDetector::TwoLevelDetector(Ptr<AggregateThresholdDetector> trigger,
                                   Ptr<TreeEnsembleDetector> attributor)
    : m_trigger(trigger),
      m_attributor(attributor),
      m_alertMode(false)
{
    NS_ABORT_MSG_IF(!trigger || !attributor,
                    "TwoLevelDetector: ต้องมีทั้งระดับ 1 (aggregate) และระดับ 2 (โมเดล)");
}

void
TwoLevelDetector::BeginWindow(const std::vector<FlowWindow>& windows)
{
    // ระดับ 1 ตัดสินก่อนว่าหน้าต่างนี้อยู่ในโหมดถูกโจมตีหรือไม่ จากอัตรารวมทั้งเราเตอร์
    // ซึ่งการกระจายเครื่องหรือกระจายพอร์ตลดค่านี้ไม่ได้ จึงหลบไม่ได้
    m_trigger->BeginWindow(windows);
    m_attributor->BeginWindow(windows);

    // ใช้ FlowWindow ตัวใดก็ได้เป็นตัวถาม เพราะ AggregateThresholdDetector ตัดสิน
    // ที่ระดับหน้าต่าง คะแนนของมันเหมือนกันทุกแถวอยู่แล้ว
    m_alertMode = !windows.empty() && m_trigger->IsAttack(windows.front());
}

double
TwoLevelDetector::Score(const FlowWindow& w) const
{
    // คะแนนมาจากโมเดลรายต้นทางเสมอ ระดับ 1 ไม่เคยให้คะแนน มันแค่สลับเกณฑ์
    // นี่คือจุดที่ทำให้ต่างจาก aggregate ล้วนๆ ซึ่งเหมารวมทุกต้นทางเท่ากันหมด
    return m_attributor->Score(w);
}

double
TwoLevelDetector::Threshold() const
{
    return m_alertMode ? m_attributor->ThresholdLow() : m_attributor->Threshold();
}

bool
TwoLevelDetector::InAlertMode() const
{
    return m_alertMode;
}

// ---------------------------------------------------------------------------
// TwoLevelThresholdDetector (ablation แบบไม่ใช้ ML ของ TwoLevelDetector)
// ---------------------------------------------------------------------------

TwoLevelThresholdDetector::TwoLevelThresholdDetector(Ptr<AggregateThresholdDetector> trigger,
                                                     double ppsNormal,
                                                     double ppsLow)
    : m_trigger(trigger),
      m_ppsNormal(ppsNormal),
      m_ppsLow(ppsLow),
      m_alertMode(false),
      m_featureIndex(0)
{
    NS_ABORT_MSG_IF(!trigger, "TwoLevelThresholdDetector: ต้องมีตัวตรวจจับระดับ 1 (aggregate)");
    NS_ABORT_MSG_IF(ppsNormal <= 0 || ppsLow <= 0,
                    "TwoLevelThresholdDetector: ppsNormal และ ppsLow ต้องมากกว่า 0");
    NS_ABORT_MSG_IF(ppsLow > ppsNormal,
                    "TwoLevelThresholdDetector: ppsLow ต้องไม่เกิน ppsNormal");
}

void
TwoLevelThresholdDetector::BeginWindow(const std::vector<FlowWindow>& windows)
{
    // เหมือน TwoLevelDetector: ระดับ 1 ตัดสินจากอัตรารวมทั้งเราเตอร์ แล้วสลับเกณฑ์ระดับ 2
    m_trigger->BeginWindow(windows);
    m_alertMode = !windows.empty() && m_trigger->IsAttack(windows.front());
}

double
TwoLevelThresholdDetector::Score(const FlowWindow& w) const
{
    // คะแนนคืออัตราแพ็กเก็ตรายต้นทาง (f[0] = pkt_rate) ระดับ 1 ไม่ให้คะแนน แค่สลับเกณฑ์
    // round 7: SetFeatureIndex(1) เปลี่ยนเป็น byte_rate
    return w.f[m_featureIndex];
}

void
TwoLevelThresholdDetector::SetFeatureIndex(uint32_t idx)
{
    NS_ABORT_MSG_IF(idx >= kNumFeatures, "TwoLevelThresholdDetector: ดัชนี feature เกินจำนวน feature");
    m_featureIndex = idx;
}

double
TwoLevelThresholdDetector::Threshold() const
{
    return m_alertMode ? m_ppsLow : m_ppsNormal;
}

bool
TwoLevelThresholdDetector::InAlertMode() const
{
    return m_alertMode;
}

// ---------------------------------------------------------------------------
// OracleDetector (ดีบักเท่านั้น)
// ---------------------------------------------------------------------------

double
OracleDetector::Score(const FlowWindow& w) const
{
    // อ่าน labelAttack ตรงๆ ได้ที่นี่ที่เดียวในระบบ เพราะจุดประสงค์คือแยกอาการ
    // "actuator พัง" ออกจาก "โมเดลไม่เก่ง" ห้ามใช้ oracle ในผลของเปเปอร์
    return w.labelAttack ? 1.0 : 0.0;
}

double
OracleDetector::Threshold() const
{
    return 0.5;
}

} // namespace lab
} // namespace ns3
