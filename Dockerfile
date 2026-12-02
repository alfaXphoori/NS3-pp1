# ============================================================================
# ns-3 (Network Simulator 3) Production Dockerfile
# Base: Ubuntu 24.04 LTS with full C++20, CMake, Python3, and Qt GUI Support
# ============================================================================

FROM ubuntu:24.04

LABEL maintainer="NS-3 Research Community"
LABEL description="Complete ready-to-use Docker environment for ns-3 Network Simulation"

ENV DEBIAN_FRONTEND=noninteractive
ENV TZ=Asia/Bangkok

# 1. ติดตั้ง System Dependencies ทั้งหมดของ ns-3
#    หมายเหตุว่าทำไมต้องมีห้าตัวที่เพิ่มเข้ามา (ตรวจจากผลลัพธ์ ./ns3 configure จริง):
#      pybind11-dev       -> ถ้าไม่มี contrib/ai (ns3-ai) และ contrib/defiance จะถูกข้าม
#      libprotobuf-dev    -> ตัวถัดไปที่ contrib/ai ต้องการหลังจากมี pybind11 แล้ว
#      protobuf-compiler  -> ns3-ai ใช้ protoc สร้างโครงสร้างข้อความที่ใช้คุยกับ Python
#      libabsl-dev        -> ตัวอย่าง multi-bss ของ ns3-ai include absl/time/time.h
#                            ถ้าไม่มี ./ns3 build จะล้มทั้ง build หลังเปิด contrib/ai สำเร็จ
#      libpython3-dev     -> แก้ "Python: development libraries were not found"
#      libeigen3-dev      -> ถ้าไม่มี ฟีเจอร์ MIMO ของโมดูล nr (5G-LENA) จะถูกปิด
#      python3-matplotlib -> ใช้โดย tools/aggregate_lab6.py ตอนสั่ง --plot
#      python3-numpy      -> dependency ของ matplotlib
#      pkg-config         -> ถ้าไม่มี src/openflow จะถูกข้าม
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    ninja-build \
    git \
    python3 \
    python3-pip \
    python3-dev \
    python3-setuptools \
    gcc \
    g++ \
    gdb \
    valgrind \
    tcpdump \
    wireshark \
    libxml2 \
    libxml2-dev \
    libsqlite3-dev \
    qtbase5-dev \
    qtchooser \
    qt5-qmake \
    qtbase5-dev-tools \
    libboost-all-dev \
    libgsl-dev \
    gnuplot \
    pybind11-dev \
    libprotobuf-dev \
    protobuf-compiler \
    libabsl-dev \
    libpython3-dev \
    libeigen3-dev \
    python3-matplotlib \
    python3-numpy \
    pkg-config \
    ca-certificates \
    curl \
    wget \
    iproute2 \
    net-tools \
    && rm -rf /var/lib/apt/lists/*

# 2. ตั้งค่าไดเรกทอรีทำงาน
WORKDIR /workspace

# 3. Clone ns-3 all-in-one และดาวน์โหลดโมดูลเสริม โดยตรึง (pin) commit ไว้
#    ค่าทั้งสองอ่านมาจาก ns3_container (image 1f08f2f0 สร้าง 2026-09-03) ซึ่งเป็น
#    container ที่รันทุก campaign ใน results/ — reflog ของ ns-3-dev ในนั้นมีแค่
#    การ clone ครั้งเดียว ไม่เคย pull/checkout ทับ จึงเป็นเวอร์ชันที่ผลลัพธ์ใช้จริง
#      NS3_ALLINONE_COMMIT -> ตรึง download.py และ MANIFEST.md (ns-3.48) ซึ่ง
#                             ตรึงโมดูล contrib/ ทั้ง 17 ตัวไว้ที่ tag อยู่แล้ว
#      NS3_DEV_COMMIT      -> download.py clone ns-3-dev จาก master เสมอ ต้อง
#                             checkout ทับเอง (ns-3.48-184-ga16f74383, 2026-09-02)
#    ห้ามเปลี่ยนค่าเหล่านี้โดยไม่รัน campaign ใหม่ ไม่เช่นนั้นผลใน paper จะอ้าง
#    เวอร์ชันที่ไม่ได้ใช้จริง
ARG NS3_ALLINONE_COMMIT=a5438371ea695cbab75c7462198642b5b3552b8d
ARG NS3_DEV_COMMIT=a16f74383ac260cbdae6e93fc78276f01b078aa4
RUN git clone https://gitlab.com/nsnam/ns-3-allinone.git /workspace/ns-3-allinone && \
    cd /workspace/ns-3-allinone && \
    git checkout --detach ${NS3_ALLINONE_COMMIT} && \
    python3 download.py && \
    git -C ns-3-dev checkout --detach ${NS3_DEV_COMMIT} && \
    test "$(git -C ns-3-dev rev-parse HEAD)" = "${NS3_DEV_COMMIT}"

# 4. เข้าไปยังโฟลเดอร์ ns-3 เพื่อ Configure และคอมไพล์
WORKDIR /workspace/ns-3-allinone/ns-3-dev

RUN ./ns3 configure --enable-examples --enable-tests --build-profile=default && \
    ./ns3 build

# 5. ติดตั้ง scikit-learn ให้ tools/train_ids_model.py (เทรนโมเดล IDS ของ Stage B)
#    ตั้งใจแยกเป็น RUN คนละชั้นจากบล็อก apt ก้อนใหญ่ด้านบน (ข้อ 1) เพราะบล็อก
#    นั้นอยู่ก่อนขั้นตอน clone/compile ns-3 ซึ่งใช้เวลานานมาก ถ้าเพิ่มแพ็กเกจ
#    เข้าไปในบล็อกเดิม Docker layer cache ของทุกชั้นถัดไปจะถูกล้าง ทำให้ต้อง
#    configure + build ns-3 ใหม่ทั้งหมดโดยไม่จำเป็น การเพิ่มเป็นชั้นแยกท้ายสุด
#    ทำให้ตอน rebuild เสียเวลาแค่ apt install แพ็กเกจเดียว
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3-sklearn \
    && rm -rf /var/lib/apt/lists/*

# กำหนด Default Command ให้เปิด Interactive Bash
CMD ["/bin/bash"]
