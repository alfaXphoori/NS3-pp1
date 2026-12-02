/*
 * ids_score_tool.cc - เครื่องมือทดสอบ: อ่าน CSV เวกเตอร์ feature -> พิมพ์คะแนน
 *
 * โปรแกรมยืนอิสระ (มี main ของตัวเอง) ไม่รันการจำลองใดๆ มีไว้ให้
 * tools/test_model_roundtrip.py เรียกเพื่อเทียบผล inference ฝั่ง C++ กับ
 * predict_proba(...)[:, 1] ของ scikit-learn ว่าตรงกันภายใน 1e-6 หรือไม่
 * (เอกสารออกแบบ §7)
 *
 * เลือกคอลัมน์ feature ด้วย "ชื่อหัวคอลัมน์" ไม่ใช่ตำแหน่ง เพื่อให้ CSV มีคอลัมน์อื่น
 * ปนอยู่ได้ (เช่น scenario,seed,label) โดยไม่กระทบผล และสลับลำดับคอลัมน์อื่นได้อิสระ
 */

#include "ids/ids-detector.h"

#include "ns3/command-line.h"

#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace ns3;
using namespace ns3::lab;

namespace
{

/** ตัดช่องว่างหัวท้าย (คั่นด้วย \r ด้วย เผื่อไฟล์ CSV มาจาก Windows) */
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

/** แยกบรรทัด CSV ด้วยจุลภาค (ไม่รองรับ quoting เพราะ featureCsv ไม่มี field ที่มีจุลภาคใน) */
std::vector<std::string>
SplitCsvLine(const std::string& line)
{
    std::vector<std::string> out;
    std::stringstream ss(line);
    std::string item;
    while (std::getline(ss, item, ','))
    {
        out.push_back(Trim(item));
    }
    return out;
}

} // namespace

int
main(int argc, char* argv[])
{
    std::string modelPath;
    std::string inPath;
    std::string outPath;

    CommandLine cmd;
    cmd.AddValue("model", "พาธไฟล์สเปกโมเดล (Model spec file path)", modelPath);
    cmd.AddValue("in", "พาธไฟล์ CSV อินพุตที่มีคอลัมน์ feature ทั้งเก้าตัว (Input CSV path)", inPath);
    cmd.AddValue("out", "พาธไฟล์ CSV ผลลัพธ์ row,score (Output CSV path)", outPath);
    cmd.Parse(argc, argv);

    if (modelPath.empty() || inPath.empty() || outPath.empty())
    {
        std::cerr << "ids_score_tool: ต้องระบุ --model, --in และ --out ทั้งสามตัว" << std::endl;
        return 1;
    }

    try
    {
        Ptr<TreeEnsembleDetector> detector = TreeEnsembleDetector::LoadFromFile(modelPath);

        std::ifstream in(inPath.c_str());
        if (!in.is_open())
        {
            throw std::runtime_error("เปิดไฟล์ CSV อินพุตไม่ได้: " + inPath);
        }

        std::string headerLine;
        if (!std::getline(in, headerLine))
        {
            throw std::runtime_error("ไฟล์ CSV อินพุตว่างเปล่า ไม่มีแม้แต่บรรทัดหัว: " + inPath);
        }
        std::vector<std::string> headers = SplitCsvLine(headerLine);

        // หาตำแหน่งคอลัมน์ของแต่ละ feature ด้วยชื่อ ไม่ใช่ตำแหน่ง - คอลัมน์อื่นที่ไม่รู้จัก
        // (เช่น scenario,seed,t_end,src_ip,dst_port,label) ถูกมองข้ามไปเฉยๆ
        uint32_t colIdx[kNumFeatures];
        for (uint32_t i = 0; i < kNumFeatures; ++i)
        {
            colIdx[i] = static_cast<uint32_t>(headers.size());
        }
        for (uint32_t h = 0; h < headers.size(); ++h)
        {
            for (uint32_t i = 0; i < kNumFeatures; ++i)
            {
                if (headers[h] == kFeatureNames[i])
                {
                    colIdx[i] = h;
                    break;
                }
            }
        }
        for (uint32_t i = 0; i < kNumFeatures; ++i)
        {
            if (colIdx[i] >= headers.size())
            {
                throw std::runtime_error("ไฟล์ CSV อินพุตไม่มีคอลัมน์ feature ที่ชื่อ \"" +
                                          std::string(kFeatureNames[i]) + "\"");
            }
        }

        std::ofstream out(outPath.c_str());
        if (!out.is_open())
        {
            throw std::runtime_error("เปิดไฟล์ CSV ผลลัพธ์ไม่ได้: " + outPath);
        }
        out << "row,score\n";
        out << std::setprecision(10);

        std::string line;
        uint64_t rowNum = 0;
        while (std::getline(in, line))
        {
            if (Trim(line).empty())
            {
                continue;
            }
            std::vector<std::string> cells = SplitCsvLine(line);
            if (cells.size() != headers.size())
            {
                throw std::runtime_error("แถวที่ " + std::to_string(rowNum) +
                                          " มีจำนวนคอลัมน์ไม่ตรงกับบรรทัดหัว");
            }

            FlowWindow w{};
            w.labelAttack = false; // เครื่องมือนี้ไม่รู้และไม่สนใจเฉลย ให้คะแนนจาก feature ล้วนๆ
            for (uint32_t i = 0; i < kNumFeatures; ++i)
            {
                w.f[i] = std::stod(cells[colIdx[i]]);
            }

            double score = detector->Score(w);
            out << rowNum << "," << score << "\n";
            ++rowNum;
        }

        std::cout << "ids_score_tool: ให้คะแนนแล้ว " << rowNum << " แถว -> " << outPath
                   << std::endl;
        return 0;
    }
    catch (const std::exception& e)
    {
        std::cerr << "ids_score_tool: " << e.what() << std::endl;
        return 1;
    }
}
