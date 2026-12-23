#!/usr/bin/env python3
"""EMK850+ 低功耗分析仪串口协议编解码 —— 两段式解析架构。

帧格式（固定 64 字节）:
    [0]  magic 0x33
    [1]  cmd
    [2]  len    (payload 有效长度, 0~60)
    [3]  seq    (普通帧固定 0x00; 大块数据延续帧是帧序号 1,2,3...)
    [4..63] payload (60 字节, 不足补 0)

两段式架构:
    第一段 FrameDecoder : 逐字节流式状态机, 字节流 -> 数据帧, 产出推入队列
        - 任何一字节匹配/校验失败, 只丢弃"当前这一字节", 剩余字节继续匹配
        - 只校验 magic + len, 不做命令级解析, 保证通用
    第二段 ProtocolParser: 从队列消费数据帧, 按 cmd 分发到各处理器
        - 版本 / 配置块重组 / 采样解算 / 清零确认等
        - 永远不接触原始字节流
两段之间用 queue.Queue 解耦, 第一段只管生产, 第二段只管消费。
"""
from __future__ import annotations

import math
import queue
import re
import struct

MAGIC = 0x33
FRAME_SIZE = 64
PAYLOAD_SIZE = 60

# ---- 命令定义 (mpa/Protocol.cs) ----
CMD_REQ_VERSION = 0x10          # 16  请求版本
CMD_RES_VERSION = 0x11          # 17  版本响应
CMD_REQ_POWERON = 0x12          # 18  电源开
CMD_RES_POWERON = 0x13          # 19
CMD_REQ_POWEROFF = 0x14         # 20  电源关
CMD_RES_POWEROFF = 0x15         # 21
CMD_REQ_START = 0x16            # 22  启动采样(波形模式)
CMD_REQ_STOP = 0x18             # 24  停止采样(波形模式)
CMD_RES_STOP = 0x19             # 25
CMD_RESULT = 0x21               # 33  采样数据帧(14×Sample)
CMD_SYNC = 0x23                 # 35
CMD_REQ_WRITE_CONFIG = 0x30     # 48  写配置
CMD_RES_WRITE_CONFIG = 0x31     # 49
CMD_REQ_READ_CONFIG = 0x32      # 50  请求读配置
CMD_RES_READ_CONFIG = 0x33      # 51
CMD_REQ_BIG_DATA = 0x40         # 64  大块数据延续帧
CMD_REW_BIG_DATA = 0x41         # 65
CMD_REQ_BIG_DATA_FIRST = 0x42   # 66  大块数据首帧
CMD_REQ_BIG_DATA_LAST = 0x44    # 68
CMD_USER_STOP = 0x5F            # 95  停止(工厂模式)
CMD_USER_START = 0x60           # 96  启动(工厂模式)
CMD_USER_CONFIG_VOLT = 0x61     # 97  设置电压
CMD_USER_CURRENT_RESULT = 0x62  # 98  电流数据帧(工厂)
CMD_USER_VOLT_RESULT = 0x63     # 99  电压数据帧(工厂)
CMD_USER_START_CLEAR = 0x64     # 100 清零开始(空载清零)
CMD_USER_END_CLEAR = 0x65       # 101 清零结束
CMD_REQ_READ_ALARMCONFIG = 0x68  # 104
CMD_RES_ALARM1 = 0x66            # 102  报警/分段配置(len=60, 15×float32)
CMD_RES_ALARM2 = 0x67            # 103  报警配置续(len=12/20, min_6/max_6/avg_6)
CMD_REQ_VOLTSET = 0x69          # 105
CMD_AUTOCHECK = 0x74            # 116
CMD_REQ_ID_PRIVATE = 0x75       # 117
CMD_REQ_START_MAX_CURRENT_CHECK = 0x77  # 119
CMD_REQ_STOP_MAX_CURRENT_CHECK = 0x78   # 120
CMD_FORCE_HALL_SENSOR = 0x79    # 121
CMD_CLOSE_HALL_SENSOR = 0x80    # 128
CMD_RESULT_PROCESS = 0x81       # 129
CMD_REQ_100K = 0x82             # 130
CMD_REQ_10K = 0x83              # 131
CMD_REQ_HIGH_SPEED_DATA = 0x84  # 132 高速采样数据帧
CMD_STORE_100K_PARAM_PRIVATE = 0x85  # 133
CMD_REQ_100K_PARAM_PRIVATE = 0x86    # 134
CMD_CALIB_CONTROL = 0xB5        # 181 校准/输出控制 (子命令见下)
CMD_LCD_ACK = 0xB7              # 183

# cmd 181 (0xB5) 子命令
CALIB_SUB_SET_VOLT = 6          # 设置输出电压 (mV) —— 实测有效
CALIB_SUB_CLEAR_CAL = 1         # 清除校准参数
CALIB_SUB_LOCK_CHANNEL = 3      # 锁档(校准)
CALIB_SUB_READ_CURRENT = 4      # 读电流
CALIB_SUB_READ_VOLT = 7         # 读电压
CALIB_SUB_CHARGE_PARAM = 9      # 充放电参数
CALIB_SUB_LOAD = 11             # 接(1)/断(0)校准负载(内部继电器)

CMD_NAMES = {
    0x10: "REQ_VERSION", 0x11: "RES_VERSION",
    0x12: "REQ_POWERON", 0x13: "RES_POWERON",
    0x14: "REQ_POWEROFF", 0x15: "RES_POWEROFF",
    0x16: "REQ_START", 0x18: "REQ_STOP", 0x19: "RES_STOP",
    0x21: "RESULT(sample)", 0x23: "SYNC",
    0x30: "REQ_WRITE_CONFIG", 0x31: "RES_WRITE_CONFIG",
    0x32: "REQ_READ_CONFIG", 0x33: "RES_READ_CONFIG",
    0x40: "REQ_BIG_DATA", 0x41: "REW_BIG_DATA",
    0x42: "REQ_BIG_DATA_FIRST", 0x44: "REQ_BIG_DATA_LAST",
    0x5F: "USER_STOP", 0x60: "USER_START",
    0x61: "USER_CONFIG_VOLT", 0x62: "USER_CURRENT_RESULT",
    0x63: "USER_VOLT_RESULT", 0x64: "USER_START_CLEAR",
    0x65: "USER_END_CLEAR", 0x68: "REQ_READ_ALARMCONFIG",
    0x69: "REQ_VOLTSET", 0x74: "AUTOCHECK", 0x75: "REQ_ID_PRIVATE",
    0x77: "START_MAX_CUR", 0x78: "STOP_MAX_CUR",
    0x79: "FORCE_HALL", 0x80: "CLOSE_HALL",
    0x81: "RESULT_PROCESS", 0x82: "REQ_100K", 0x83: "REQ_10K",
    0x84: "HIGH_SPEED_DATA", 0x85: "STORE_100K_PARAM",
    0x86: "REQ_100K_PARAM", 0xB7: "LCD_ACK",
}


def cmd_name(cmd: int) -> str:
    return CMD_NAMES.get(cmd, f"0x{cmd:02X}")


def build_frame(cmd: int, payload: bytes = b"", seq: int = 0) -> bytes:
    """构造 64 字节帧。payload 不超过 60 字节。"""
    assert len(payload) <= PAYLOAD_SIZE, f"payload 超长: {len(payload)}"
    p = bytearray(payload) + bytes(PAYLOAD_SIZE - len(payload))
    return bytes([MAGIC, cmd & 0xFF, len(payload) & 0xFF, seq & 0xFF]) + bytes(p)


# ============================================================
# 第一段: 逐字节流式状态机 (字节流 -> 数据帧)
# ============================================================
class FrameDecoder:
    """字节流 -> 64 字节数据帧。

    逐字节扫描; 任何失败只丢当前 1 字节, 剩余字节继续匹配。
    产出的帧推入 out_queue (默认内部队列, 可用 get_frames() 取出)。
    """

    WAIT_MAGIC, HEADER, PAYLOAD = 0, 1, 2

    def __init__(self, out_queue: queue.Queue | None = None):
        self.out_queue = out_queue if out_queue is not None else queue.Queue()
        self.state = self.WAIT_MAGIC
        self.buf = bytearray()          # 当前候选帧缓冲区(最多 64B)
        self.stats = {"dropped": 0, "frames": 0, "bad_header": 0}

    def feed(self, data: bytes) -> int:
        """喂入字节流, 返回本次产出的帧数(帧已入队)。"""
        n0 = self.stats["frames"]
        for b in data:
            self._feed_byte(b)
        return self.stats["frames"] - n0

    def _feed_byte(self, b: int) -> None:
        if self.state == self.WAIT_MAGIC:
            if b == MAGIC:
                self.buf = bytearray([b])
                self.state = self.HEADER
            else:
                self.stats["dropped"] += 1      # 非 magic, 丢弃这一字节
            return

        self.buf.append(b)

        if self.state == self.HEADER:
            if len(self.buf) == 4:
                # magic(0) cmd(1) len(2) seq(3)
                # 只校验 len: 大块数据延续帧 seq 是 1,2,3...
                if self.buf[2] <= PAYLOAD_SIZE:
                    self.state = self.PAYLOAD
                else:
                    self.stats["bad_header"] += 1
                    self.stats["dropped"] += 1
                    self._rescan()
            return

        if self.state == self.PAYLOAD:
            if len(self.buf) == FRAME_SIZE:
                self._emit(bytes(self.buf))
                self.state = self.WAIT_MAGIC
                self.buf = bytearray()

    def _emit(self, frame: bytes) -> None:
        self.stats["frames"] += 1
        self.out_queue.put({
            "cmd": frame[1],
            "len": frame[2],
            "seq": frame[3],
            "raw": frame,
            "payload": frame[4:4 + frame[2]],
            "payload_full": frame[4:],
        })

    def _rescan(self) -> None:
        """HEADER 校验失败: 只丢失败的那个字节, 剩余字节继续匹配。"""
        rest = bytes(self.buf[1:])
        self.state = self.WAIT_MAGIC
        self.buf = bytearray()
        for b in rest:
            self._feed_byte(b)

    def get_frames(self) -> list[dict]:
        """取出队列里累积的所有帧。"""
        out = []
        while True:
            try:
                out.append(self.out_queue.get_nowait())
            except queue.Empty:
                break
        return out


# ============================================================
# 第二段: 配置块重组器 (消费帧 -> 配置数据)
# ============================================================
class BigDataAssembler:
    """大块数据(配置)重组器。

    FIRST 帧 (0x42): payload[0..3]=头, [4..7]=总长N, [8..11]=累加和,
                     [12..59]=首段数据(48B)
    延续帧 (0x40):   payload[0..]=数据块, 逐帧拼接, 累计到 N 字节
    校验: sum(全部数据字节) == 累加和
    """

    PL_CONFIG2_NAMES = ["voltage", "offset", "max", "g1", "om1", "o1", "p1",
                        "g2", "om2", "o2", "p2", "g3", "om3", "o3", "p3",
                        "o4", "p4", "o5", "p5", "ov", "pv",
                        "ch2_min", "ch2_max", "ch4_min", "ch4_max",
                        "ch5_min", "ch5_max",
                        "om4", "om5"]

    def __init__(self):
        self.reset()

    def reset(self):
        self.buf = bytearray()
        self.total = 0
        self.checksum = 0

    def feed_frame(self, frame: dict) -> bytes | None:
        """喂入一帧; 配置块完整时返回 bytes, 否则 None。"""
        cmd = frame["cmd"]
        if cmd == CMD_REQ_BIG_DATA_FIRST:
            self.reset()
            self.total = struct.unpack_from("<I", frame["payload_full"], 4)[0]
            self.checksum = struct.unpack_from("<I", frame["payload_full"], 8)[0]
            self.buf += frame["payload_full"][12:]
        elif cmd == CMD_REQ_BIG_DATA:
            self.buf += frame["payload"]
        else:
            return None
        if len(self.buf) >= self.total:
            data = bytes(self.buf[: self.total])
            if (sum(data) & 0xFFFFFFFF) == self.checksum:
                return data
            return None
        return None

    @staticmethod
    def to_plconfig2(data: bytes) -> dict:
        """把 216/232/244/264 字节配置块解析成命名字典。"""
        n = len(data) // 8
        vals = struct.unpack(f"<{n}d", data[: n * 8])
        names = BigDataAssembler.PL_CONFIG2_NAMES
        return {names[i]: vals[i] for i in range(min(len(names), n))}


# ============================================================
# 第二段: 协议解析器 (消费队列里的帧 -> 按 cmd 分发)
# ============================================================
class ProtocolParser:
    """从帧队列消费数据帧, 按 cmd 分发解析。

    使用方式:
        q = queue.Queue()
        decoder = FrameDecoder(q)          # 第一段, 喂字节流
        parser = ProtocolParser(q)         # 第二段, 消费帧
        parser.on_cmd(CMD_RES_VERSION, handler)
        ...
        decoder.feed(raw_bytes)            # 生产
        parser.run(timeout=0.5)            # 消费一次(非阻塞)
    """

    def __init__(self, in_queue: queue.Queue | None = None):
        self.in_queue = in_queue if in_queue is not None else queue.Queue()
        self._handlers = {}                # cmd -> [handler(frame)]
        self.on_any = None                 # 全帧回调 fn(frame) (赋值使用)
        self.bigdata = BigDataAssembler()  # 内置配置块重组
        self.config = None                 # 解析完成的 PLConfig2
        self.version = None                # 解析完成的版本字符串
        self.on_config = None              # 配置完成回调 fn(config_dict)
        self.on_version = None             # 版本回调 fn(version_str)

    def on_cmd(self, cmd: int, handler) -> None:
        """注册某命令帧的处理函数 fn(frame)。"""
        self._handlers.setdefault(cmd, []).append(handler)

    def run(self, timeout: float = 0.0, max_frames: int | None = None) -> int:
        """从队列消费帧并分发, 返回处理帧数。timeout>0 时阻塞等待。"""
        n = 0
        while True:
            try:
                frame = self.in_queue.get(timeout=timeout)
                timeout = 0.0
            except queue.Empty:
                break
            self.on_frame(frame)
            n += 1
            if max_frames is not None and n >= max_frames:
                break
        return n

    def on_frame(self, frame: dict) -> None:
        """处理单帧: 内置逻辑 + 用户注册处理器。"""
        cmd = frame["cmd"]

        # 内置: 配置块重组
        if cmd in (CMD_REQ_BIG_DATA_FIRST, CMD_REQ_BIG_DATA):
            cfg = self.bigdata.feed_frame(frame)
            if cfg is not None:
                self.config = BigDataAssembler.to_plconfig2(cfg)
                if self.on_config:
                    self.on_config(self.config)

        # 内置: 版本
        if cmd == CMD_RES_VERSION:
            self.version = parse_version(frame["payload"])
            if self.on_version:
                self.on_version(self.version)

        # 用户注册处理器
        for h in self._handlers.get(cmd, []):
            h(frame)
        if self.on_any is not None:
            self.on_any(frame)


# ---------- 采样载荷解析 ----------

def parse_samples_14(payload_full: bytes):
    """cmd 33/99: payload[4..] = 14×Sample{ushort voltage; short current}。"""
    samples = []
    data = payload_full[4:]
    for i in range(0, min(len(data), 14 * 4), 4):
        voltage, current = struct.unpack_from("<Hh", data, i)
        samples.append((voltage, current))
    return samples


def parse_high_speed(payload_full: bytes, unsigned: bool = False):
    """cmd 0x84 高速帧: payload[0..8]=9B通道头, [9..58]=25×short 采样,
    payload[59]=标志。
    返回 (header9, [25 个 current 原始值], flag)。
    约定: 采样[0] 是电压, 采样[1..24] 是电流。
    unsigned=True 按 uint16 解（5A 机型家族正常路径即无符号）。"""
    hdr = payload_full[0:9]
    samples = struct.unpack("<25H" if unsigned else "<25h", payload_full[9:59])
    flag = payload_full[59]
    return hdr, list(samples), flag


def is_have_5a(version: str) -> bool:
    """5A 机型家族（厂商 MainWindow.cs:4442-4472）：电流 raw 全程按无符号解码。
    机型分支: -KL-/-MR-/-MT-/-KT-/-K3-/-TT-/-TM-/-T2-/-M2-。"""
    return bool(re.search(r"-(?:KL|MR|MT|KT|K3|TT|TM|T2|M2)-", version or ""))


def is_jv(version: str | None) -> bool:
    parts = (version or "").split("-")
    return len(parts) > 3 and parts[2] == "JV"


def is_jv_autocheck(version: str | None) -> bool:
    """2024 vendor's JV AutoCheck (before AutoProtect) firmware range."""
    if not is_jv(version):
        return False
    build = version.split("-")[3]
    return build.isdigit() and len(build) == 8 and "22051701" <= build < "22083001"


def parse_jv_voltage_status(frame: dict) -> dict:
    """JV AutoCheck cmd 0x69 MCU voltage report, separate from waveform ADC.

    Vendor HandleVoltSet reads the first and third signed Int32 fields
    in centivolts as voltage setpoint and MCU voltage readback.
    """
    payload = frame["payload_full"]
    if frame.get("len", len(payload)) != 60 or len(payload) != 60:
        raise ValueError("invalid JV voltage status frame")
    voltage_set, _, reported_voltage = struct.unpack_from("<3i", payload)
    return {"setpoint_V": voltage_set / 100.0,
            "reported_voltage_V": reported_voltage / 100.0}


def have_ch4(version: str) -> bool:
    """固件分段修正开关（厂商 MainWindow.cs:3398）：版本第 4 段 >= 21052001。"""
    seg = (version or "").split("-")
    return len(seg) > 3 and seg[3] >= "21052001"


def ch_number(hdr9: bytes, sample_index: int) -> int:
    """9 字节头中每 3 位表示一个采样通道号 (getChNumberToServer)。"""
    idx = sample_index * 3
    byte_pos, bit_pos = idx // 8, idx % 8
    v = 0
    for k in range(3):
        bpos, b = (byte_pos + (bit_pos + k) // 8, (bit_pos + k) % 8)
        v |= ((hdr9[bpos] >> b) & 1) << k
    return v


def parse_sample_current(payload_full: bytes):
    """cmd 98: payload[4..] = 14×SampleCurrent{int current}。"""
    out = []
    data = payload_full[4:]
    for i in range(0, min(len(data), 14 * 4), 4):
        (current,) = struct.unpack_from("<i", data, i)
        out.append(current)
    return out


def parse_version(payload: bytes) -> str:
    """cmd 17 版本响应: 以空终止符结尾的 ASCII 字符串。"""
    return payload.split(b"\x00")[0].decode("ascii", errors="replace").strip()


def parse_alarm1(payload: bytes) -> dict:
    """cmd 0x66 len 60: 15×float32 LE（厂商 handleAlarm1Config MainWindow.cs:10801）。
    avg_1=电压倍率(0 则用 7.8)，avg_3=电流反向报告(flag==2)换算系数。"""
    names = ("min_1", "max_1", "avg_1", "min_2", "max_2", "avg_2",
             "min_3", "max_3", "avg_3", "min_4", "max_4", "avg_4",
             "min_5", "max_5", "avg_5")
    return {n: struct.unpack_from("<f", payload, i * 4)[0] for i, n in enumerate(names)}


def post_correct(I: float, cfg: dict, have_ch4: bool) -> float:
    """分段斜率修正（厂商 MainWindow.cs:2394，m_nDebug!=3 分支）。
    a 取修正前的 |I|，ch4/ch5 两段判断共用；旧固件只对 |I|>60 mA 用 p2/o2。"""
    if not math.isfinite(I):
        return I
    a = abs(I)
    if have_ch4:
        if (cfg.get("ch4_min", 0.0) or cfg.get("ch4_max", 0.0)) and \
                a >= cfg.get("ch4_min", 0.0) and a < cfg.get("ch4_max", 0.0):
            I += I * cfg.get("p4", 0.0) + cfg.get("o4", 0.0)
        if (cfg.get("ch5_min", 0.0) or cfg.get("ch5_max", 0.0)) and \
                a >= cfg.get("ch5_min", 0.0) and a < cfg.get("ch5_max", 0.0):
            I += I * cfg.get("p5", 0.0) + cfg.get("o5", 0.0)
    elif a > 60.0:
        I += I * cfg.get("p2", 0.0) + cfg.get("o2", 0.0)
    return I


# ---------- 电流/电压/功耗换算 (HandleSampleHighSpeed, 非5A分支) ----------

# 高速帧: 通道号 -> (om, p, o) 校准系数组
# 实测修正: 厂商 HandleSampleHighSpeed 的 channel 3/4 用 m_conf2_Channel5.om4/om5
# (即配置块 232B 的索引 [27]/[28]), 不是 m_conf2.ch4/ch5。
# 档位: channel0=uA(om1) ch1=nA(om2) ch2=om3(读 µA!) ch3=mA(om4=0.5) ch4=om5
_HS_CH = {
    0: ("om1", "p1", "o1"),   # uA 档 (om1)
    1: ("om2", "p2", "o2"),   # nA 档 (om2)
    2: ("om3", "p3", "o3"),   # om3 档 (实测读 µA 量级)
    3: ("om4", "p4", "o4"),   # mA 档 (om4, 实测 T2=0.5)
    4: ("om5", "p5", "o5"),   # 5 通道 (om5)
}


def current_from_hs(raw: int, channel: int, cfg: dict,
                    gain=None, adc_full: float = 65536.0) -> float:
    """高速采样 raw -> 电流 (mA)。channel 用 ch_number() 得到 0~5。"""
    key = _HS_CH.get(channel)
    if key is None:
        return float("nan")
    om_k, p_k, o_k = key
    om = cfg.get(om_k, 0.0)
    if om == 0.0:
        return float("nan")
    g = gain if gain is not None else cfg.get("g1", 1.0)
    I = (raw + cfg.get("offset", 0.0)) * cfg.get("voltage", 1.0) / adc_full / g / om * 1000.0
    I = I * (1.0 + cfg.get(p_k, 0.0)) + cfg.get(o_k, 0.0)
    return I


def voltage_from_hs(raw: int, cfg: dict, adc_mag: float = 7.8,
                    alarm: dict | None = None, flag_alt: bool = False,
                    adc_full: float = 65535.0) -> float:
    """高速采样电压 raw -> 电压 (V)。

    实测: raw=10640 -> 4.20V。×7.8 缩放对应 ~25.7V 满量程(与"过压<24V"一致)。
    报警配置 avg_1 非零时覆盖 adc_mag（厂商 adc_magnification）；
    flag==1 时改用报警校准对 max_2/min_2，否则用 cfg.pv/ov。"""
    if alarm and alarm.get("avg_1"):
        adc_mag = alarm["avg_1"]
    V = (raw & 0xFFFF) * cfg.get("voltage", 1.0) / adc_full * adc_mag
    if flag_alt and alarm:
        p, o = alarm.get("max_2", 0.0), alarm.get("min_2", 0.0)
    else:
        p, o = cfg.get("pv", 0.0), cfg.get("ov", 0.0)
    return V * (1.0 + p) + o



def decode_legacy_power(frame: dict, cfg: dict, is_5a: bool = False,
                        have_ch4: bool = True, adc_mag: float = 7.8) -> dict:
    """Decode cmd 0x21: 4-byte header and 14 paired voltage/current ADC samples.

    The legacy grade mapping differs from the 0x84 channel mapping. An
    unsupported or uncalibrated grade, or a saturated current ADC, is missing
    current data. Voltage remains independently observable.
    """
    payload = frame["payload_full"]
    if frame.get("len", len(payload)) != 60 or len(payload) != 60:
        raise ValueError("invalid 0x21 payload length")
    grades = {0: 0, 1: 2, 2: 1}
    voltages = []
    currents = []
    powers = []
    channels = []
    invalid_reasons = {}
    def missing(reason):
        invalid_reasons[reason] = invalid_reasons.get(reason, 0) + 1

    pairs = parse_samples_14(payload)
    # On JV an otherwise normal 0x21 frame was observed with a long
    # zero-filled suffix. There is no per-frame checksum or sample-count
    # field. Flag a trailing run of at least four zero pairs as suspect
    # padding, rather than interpreting it as calibrated zero ADC data.
    zero_tail = 0
    for pair in reversed(pairs):
        if pair != (0, 0):
            break
        zero_tail += 1
    data_points = len(pairs) - zero_tail if zero_tail >= 4 else len(pairs)
    for index, (voltage_word, signed_current) in enumerate(pairs):
        grade = voltage_word >> 14
        channels.append(grade)
        if index >= data_points:
            missing("suspect_zero_padding")
            continue
        # The legacy voltage ADC is 12-bit. Use its documented default
        # multiplier; the alarm table's avg_1 is not a proven multiplier on JV.
        voltage = voltage_from_hs(voltage_word & 0xFFF, cfg, adc_mag=adc_mag,
                                  adc_full=4096.0)
        if math.isfinite(voltage):
            voltages.append(voltage)

        channel = grades.get(grade)
        if channel is None:
            missing("unsupported_grade")
            continue
        om_key, p_key, o_key = _HS_CH[channel]
        gain = cfg.get("g1", 0.0)
        om = cfg.get(om_key, 0.0)
        reference = cfg.get("voltage", 0.0)
        if (not all(math.isfinite(v) for v in (gain, om, reference,
                cfg.get("offset", 0.0), cfg.get(p_key, 0.0), cfg.get(o_key, 0.0)))
                or gain <= 0 or om <= 0 or reference <= 0):
            missing("uncalibrated_grade")
            continue
        raw = signed_current & 0xFFFF if is_5a else signed_current
        limits = (65535,) if is_5a else (-32768, 32767)
        if raw in limits:
            missing("saturated_current")
            continue
        current = post_correct(current_from_hs(raw, channel, cfg), cfg, have_ch4)
        if not math.isfinite(current) or not math.isfinite(voltage):
            missing("non_finite_sample")
            continue
        currents.append(current)
        powers.append(abs(voltage) * abs(current))

    mean_voltage = sum(voltages) / len(voltages) if voltages else float("nan")
    mean_current = sum(currents) / len(currents) if currents else float("nan")
    mean_power = sum(powers) / len(powers) if powers else float("nan")
    return {
        "voltage_V": mean_voltage,
        "current_mA": mean_current,
        "power_mW": mean_power,
        "power_uW": mean_power * 1000.0,
        "samples": len(currents),
        "total_samples": len(channels),
        "voltage_samples": len(voltages),
        "invalid_samples": len(channels) - len(currents),
        "invalid_reasons": invalid_reasons,
        "channels": channels,
    }


def decode_high_speed_power(frame: dict, cfg: dict, alarm: dict | None = None,
                            is_5a: bool = False, have_ch4: bool = True) -> dict:
    """解码一帧高速数据, 返回 {voltage_V, current_mA, power_uW, ...}。
    约定: 采样[0] = 电压, 采样[1..24] = 电流。

    is_5a=True（5A 机型家族）: 正常路径电流 raw 按无符号解（厂商 SampleUint_HighSpeed）。
    flag==2: 电流反向报告，无符号 raw × 报警系数 avg_3 解码并强制取反
    （厂商 MainWindow.cs:2175-2192），跳过通道 om 路径。"""
    hdr, samples, flag = parse_high_speed(frame["payload_full"], unsigned=True)
    v = voltage_from_hs(samples[0], cfg, alarm=alarm, flag_alt=(flag == 1))
    currents = []
    use_f2 = flag == 2 and alarm and alarm.get("avg_3")
    for i in range(1, 25):
        # 厂商代码: 电流采样序号 1..24 对应通道索引 0..23 (getChNumberToServer(array2, num3-1))
        ch = ch_number(hdr, i - 1)
        raw = samples[i]
        if use_f2:
            x = (raw & 0xFFFF) * cfg.get("voltage", 1.0) / 65536.0 / alarm["avg_3"] * 1000.0
            x = x + x * alarm.get("max_3", 0.0) + alarm.get("min_3", 0.0)
            c = post_correct(-x, cfg, have_ch4)
        elif ch <= 4:
            r = raw if is_5a else (raw - 65536 if raw >= 32768 else raw)
            c = current_from_hs(r, ch, cfg)
            if math.isfinite(c):
                c = post_correct(c, cfg, have_ch4)
        else:
            continue
        if math.isfinite(c):          # 跳过未校准档位(om=0)导致的 NaN
            currents.append(c)
    # 取电流平均值
    I_ma = sum(currents) / len(currents) if currents else float("nan")
    P_mW = abs(v) * abs(I_ma)          # V * mA = mW
    return {
        "voltage_V": v,
        "current_mA": I_ma,
        "power_mW": P_mW,
        "power_uW": P_mW * 1000.0,
        "samples": len(currents),
        "channels": [ch_number(hdr, i - 1) for i in range(1, 25)],
    }


if __name__ == "__main__":
    # 自测: 两段式解析(含错位字节 + 配置重组)
    q = queue.Queue()
    fd = FrameDecoder(q)

    good = build_frame(CMD_RES_VERSION, b"AA-EMK850+-XX-XXXXXXXX-XXXXXXXX")
    bad = bytes([0x12, 0x99, 0x00]) + good  # 前置 3 垃圾字节 + 错位 magic
    fd.feed(bad)
    parser = ProtocolParser(q)
    parser.run()
    assert parser.version == "AA-EMK850+-XX-XXXXXXXX-XXXXXXXX", parser.version
    print("两段式解析自测通过:", parser.version, "丢弃:", fd.stats["dropped"])

    # 自测: 机型门控 + 5A 无符号解码 + flag==2 反向报告（厂商 MainWindow.cs:2175 数值自洽）
    v = "PA-EMK850+-T2-26042101-1F001700"
    assert is_have_5a(v) and have_ch4(v)
    assert not is_have_5a("AA-EMK850+-ND-21100101-XXXX") and have_ch4("AA-EMK850+-ND-21100101-XXXX")
    hdr = bytearray(9)
    for i in range(24):                      # 24 个采样全部编为通道 3（3 位打包）
        for k in range(3):
            if (3 >> k) & 1:
                hdr[(i * 3 + k) // 8] |= 1 << ((i * 3 + k) % 8)
    cfg = {"voltage": 3.3, "offset": 0.0, "g1": 20.0, "om4": 0.5}
    payload = bytes(hdr) + struct.pack("<25H", 10640, *([45465] * 24)) + bytes([0])
    r = decode_high_speed_power({"payload_full": payload}, cfg, is_5a=True, have_ch4=True)
    assert abs(r["current_mA"] - 228.94) < 0.1, r   # 45465 无符号 → 228.94 mA（有符号解读会是 -101 mA）
    payload2 = bytes(hdr) + struct.pack("<25H", 10640, *([45696] * 24)) + bytes([2])
    r2 = decode_high_speed_power({"payload_full": payload2}, cfg,
                                 alarm={"avg_3": 10.27}, have_ch4=True)
    assert abs(r2["current_mA"] + 224.06) < 0.1, r2  # flag==2: raw×avg_3 取反 → -224.06 mA
    print("5A 无符号 / flag==2 自测通过:", r["current_mA"], r2["current_mA"])
