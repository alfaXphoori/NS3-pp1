# ============================================================================
# สร้าง Target แยกหนึ่งตัวต่อไฟล์แล็บหนึ่งไฟล์
#
# ทำไมต้องมีไฟล์นี้:
#   ถ้าไม่มี ns-3 จะเหมารวมทุกไฟล์ .cc ในโฟลเดอร์นี้เป็นโปรแกรมเดียว แล้วล้มด้วย
#   ข้อความ "contain N files with a main function" เพราะแต่ละแล็บมี main() ของตัวเอง
#
# ทำไมไม่เรียก create_scratch() ของ ns-3 ตรงๆ:
#   create_scratch() คำนวณคำนำหน้าชื่อ Target จาก CMAKE_CURRENT_SOURCE_DIR ซึ่งเมื่อ
#   ถูกเรียกจากในไดเรกทอรีนี้จะได้คำนำหน้าเป็น "scratch_" ทำให้ Target ชื่อ
#   scratch_lab1_p2p_basic และสั่ง ./ns3 run scratch/labs/lab1_p2p_basic ไม่ได้
#   (ns-3 จะไปหา Target ชื่อ scratch_labs_lab1_p2p_basic) จึงเรียก build_exec()
#   เองพร้อมกำหนดคำนำหน้าให้ตรงกับพาธ
#
# ผลลัพธ์: ./ns3 run scratch/labs/lab1_p2p_basic  (ไล่ไปจนถึง lab6)
# ============================================================================

file(GLOB lab_sources CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/[^.]*.cc)

# labs/ids/ เก็บ Translation Unit ช่วยของ Stage B (flow-feature-extractor,
# ids-detector, mitigation-actuator) ไม่มีไฟล์ไหนมี main() ของตัวเอง
# เหตุผลที่ต้อง glob แยกตรงนี้:
#   scratch/CMakeLists.txt สแกนเฉพาะไดเรกทอรีลูกชั้นเดียวของ scratch/ แล้วส่ง
#   labs/ ทั้งโฟลเดอร์มาให้ไฟล์นี้จัดการเอง (เพราะ labs/ มี CMakeLists.txt ของ
#   ตัวเอง) ส่วน glob ด้านบนของไฟล์นี้เองก็ไม่ลงลึกเช่นกัน (ไม่มี ** )
#   ผลคือถ้าไม่ glob labs/ids/*.cc แยกไว้ตรงนี้ ไฟล์เหล่านั้นจะไม่ถูกคอมไพล์เลย
#   และห้าม glob รวมเข้ากับ lab_sources ข้างบนตรงๆ ด้วย เพราะ lab_sources แต่ละ
#   ไฟล์ถูกส่งเข้า build_exec() เป็นโปรแกรม scratch เดี่ยวๆ ทีละไฟล์ (ดูลูปด้านล่าง)
#   ถ้า labs/ids/*.cc หลุดเข้าไปในลูปนั้นด้วย ns-3 จะพยายามสร้าง target ให้ไฟล์
#   พวกนี้ทีละไฟล์เหมือนกัน แล้วล้มเพราะไม่มี main() เลยสักไฟล์
file(GLOB ids_sources CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/ids/[^.]*.cc)

foreach(lab_src ${lab_sources})
  get_filename_component(lab_name ${lab_src} NAME_WLE)
  get_filename_component(lab_abs_dir ${lab_src} DIRECTORY)

  # แปลงพาธ Source เป็นพาธ Output ที่อยู่ใต้ build/
  string(REPLACE "${PROJECT_SOURCE_DIR}" "${CMAKE_OUTPUT_DIRECTORY}" lab_out_dir
                 ${lab_abs_dir}
  )

  # ผูก labs/ids/*.cc เข้ากับเฉพาะ lab7 (โปรแกรมทดลอง Stage B) และ ids_*
  # (เครื่องมือทดสอบอย่าง ids_score_tool) เท่านั้น lab1-lab6 ไม่ต้องพึ่งโค้ด
  # ชุดนี้ จึง lab_extra_sources ว่างเปล่าเหมือนเดิมทุกประการ ไม่กระทบ build เดิม
  set(lab_extra_sources "")
  if(lab_name MATCHES "^lab7|^ids_")
    set(lab_extra_sources ${ids_sources})
  endif()

  build_exec(
    EXECNAME ${lab_name}
    EXECNAME_PREFIX scratch_labs_
    SOURCE_FILES "${lab_src}" ${lab_extra_sources}
    LIBRARIES_TO_LINK "${ns3-libs}" "${ns3-contrib-libs}"
    EXECUTABLE_DIRECTORY_PATH ${lab_out_dir}/
  )
endforeach()
