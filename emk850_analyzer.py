#!/usr/bin/env python3
"""EMK850+ 低功耗分析仪 Python 驱动。

功能:
  - read_power()   读取实时功耗 (V / I / P), 自动 启动采样→解码→停止
  - clear_counter() 清零计数(空载清零): cmd 100 → 等待 → cmd 101
  - read_version() 读取版本号
  - read_config()  读取校准配置 (PLConfig2)

架构: 两段式解析
  第一段 FrameDecoder : 逐字节流式状态机, 字节流 -> 64字节数据帧, 入队列
  第二段 ProtocolParser: 从队列消费帧, 按 cmd 分发 (版本/配置/采样)
  详情见 tools/emk850_proto.py 与 EMK850+_PROTOCOL.md

用法:
  命令行:
    python emk850_analyzer.py power COM19
    python emk850_analyzer.py version COM19
    python emk850_analyzer.py config COM19
    python emk850_analyzer.py clear COM19        # 需设备悬空空载!
  库:
    from emk850_analyzer import Emk850Analyzer
    a = Emk850Analyzer("COM19")
    print(a.read_power())
    a.close()
"""
from __future__ import annotations

import os
import sys
import time
import threading
import queue
import struct
import statistics
import math
from collections import deque

import serial
from serial.tools.list_ports import comports

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "tools"))
from emk850_proto import (
    FrameDecoder, ProtocolParser,
    build_frame,
    decode_high_speed_power, decode_legacy_power, parse_alarm1, is_have_5a, have_ch4 as fw_have_ch4,
    is_jv, is_jv_autocheck, parse_jv_voltage_status,
    CMD_REQ_READ_CONFIG, CMD_REQ_START, CMD_REQ_STOP, CMD_REQ_VERSION,
    CMD_RESULT, CMD_REQ_HIGH_SPEED_DATA, CMD_REQ_VOLTSET,
    CMD_REQ_READ_ALARMCONFIG, CMD_RES_ALARM1, CMD_RES_ALARM2,
    CMD_USER_START_CLEAR, CMD_USER_END_CLEAR,
    CMD_CALIB_CONTROL, CALIB_SUB_SET_VOLT,
)


class Emk850Analyzer:
    """EMK850+ 低功耗分析仪驱动。

    打开串口后启动后台读线程: 字节流 -> FrameDecoder -> 队列 -> ProtocolParser。
    调用高层方法即可, 无需关心底层帧。
    """

    POWER_WINDOW_LIMIT = 65536
    OPEN_RETRY_DELAYS = (0.25, 0.5, 1.0, 2.0)

    def __init__(self, port: str = "COM19", baudrate: int = 115200,
                 timeout: float = 0.2):
        self.baudrate = baudrate
        self.timeout = timeout
        self.port = port
        self._io_lock = threading.Lock()
        self.serial_open_errors: list[str] = []
        self.ser = self._open_serial(port)

        self._q = queue.Queue()
        self.decoder = FrameDecoder(self._q)
        self.parser = ProtocolParser(self._q)

        self.cfg: dict = {}          # 校准配置 PLConfig2
        self.version: str | None = None
        self.alarm: dict | None = None     # 报警/分段配置（cmd 0x68 请求 / 0x66 应答）
        self.is_5a: bool = False           # 5A 机型家族：电流 raw 全程无符号
        self.fw_ch4: bool = True           # 固件分段修正开关（版本第 4 段 >= 21052001）
        self.zero_offset_mA: float = 0.0   # 空载清零基线(PC端), 读功耗时扣除
        self._config_events = queue.Queue()   # 配置完成信号
        self._power_window: deque[dict] = deque(maxlen=self.POWER_WINDOW_LIMIT)
        self._window_evicted = 0
        self.sample_decode_errors = 0
        self._voltage_status_window: deque[dict] = deque(maxlen=4096)

        self.parser.on_config = self._on_config
        self.parser.on_version = self._on_version
        self.parser.on_any = self._on_any

        self._stop = threading.Event()
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    @staticmethod
    def _is_retryable_open_error(exc: Exception, port: str) -> bool:
        # pyserial 3.5 embeds ctypes.WinError() in a SerialException string
        # when Windows SetCommState fails. Do not retry busy/access-denied,
        # missing device or other unrelated errors.
        message = str(exc)
        if (getattr(exc, "winerror", None) == 31
                or ("Cannot configure port" in message and ", None, 31)" in message)):
            return True
        # Windows may publish a COM device in enumeration before CreateFile
        # can open it after USB replug. Retry error 2 only while this exact
        # port is enumerated, not a typo or absent device.
        not_ready = (getattr(exc, "winerror", None) == 2
                     or ("could not open port" in message and ", None, 2)" in message))
        if not_ready:
            return any(p.device.upper() == port.upper() for p in comports())
        return False

    def _open_serial(self, port: str):
        self.serial_open_errors = []
        self.serial_open_attempts = 0
        for attempt in range(len(self.OPEN_RETRY_DELAYS) + 1):
            self.serial_open_attempts += 1
            connection = serial.Serial(port=None, baudrate=self.baudrate, timeout=self.timeout)
            connection.port = port
            try:
                connection.open()
                connection.reset_input_buffer()
                return connection
            except (OSError, serial.SerialException) as exc:
                self.serial_open_errors.append(str(exc))
                connection.close()
                if (not self._is_retryable_open_error(exc, port)
                        or attempt == len(self.OPEN_RETRY_DELAYS)):
                    raise
                time.sleep(self.OPEN_RETRY_DELAYS[attempt])

    def _reset_measurements(self):
        self._power_window.clear()
        self._voltage_status_window.clear()
        self._window_evicted = 0
        self.sample_decode_errors = 0

    # ---------------- 底层 ----------------
    def _read_loop(self):
        while not self._stop.is_set():
            try:
                with self._io_lock:
                    if self.ser.is_open:
                        n = self.ser.in_waiting
                        if n:
                            self.decoder.feed(self.ser.read(n))
                            continue
                time.sleep(0.005)
            except Exception:
                time.sleep(0.01)

    def _require_open(self):
        """端口未打开时抛 RuntimeError。"""
        if not self.ser.is_open:
            raise RuntimeError(f"串口 {self.port} 未打开")

    def _drain(self, timeout: float = 0.05):
        """消费队列里的帧(分发到处理器)。"""
        self.parser.run(timeout=timeout)

    # ---------------- 串口管理 ----------------
    def get_port(self) -> dict:
        """获取当前串口信息。"""
        with self._io_lock:
            return {
                "port": self.port,
                "is_open": self.ser.is_open,
                "baudrate": self.baudrate,
                "config_loaded": bool(self.cfg),
                "device": self.version,
                "open_attempts": self.serial_open_attempts,
                "open_errors": list(self.serial_open_errors),
            }

    def open_port(self, port: str) -> dict:
        """打开(或切换)串口。关闭旧端口并打开新端口。"""
        with self._io_lock:
            if self.ser.is_open:
                try:
                    self.ser.close()
                except Exception:
                    pass
            self.port = port
            self.cfg = {}
            self.version = None
            self.alarm = None
            self.is_5a = False
            self.fw_ch4 = True
            self.zero_offset_mA = 0.0
            self._reset_measurements()
            self._q = queue.Queue()
            self.decoder = FrameDecoder(self._q)
            self.parser = ProtocolParser(self._q)
            self.parser.on_config = self._on_config
            self.parser.on_version = self._on_version
            self.parser.on_any = self._on_any
            self.ser = self._open_serial(port)
        return self.get_port()

    def close_port(self) -> dict:
        """关闭串口(后台读线程保持存活, 可随时 reopen)。"""
        with self._io_lock:
            if self.ser.is_open:
                try:
                    self.ser.close()
                except Exception:
                    pass
        return self.get_port()

    def _on_config(self, cfg: dict):
        self.cfg = cfg
        try:
            self._config_events.put_nowait(True)
        except queue.Full:
            pass

    def _on_version(self, v: str):
        """版本串就位后判定机型门控：5A 无符号解码 / 固件分段修正。"""
        self.version = v
        self.is_5a = is_have_5a(v)
        self.fw_ch4 = fw_have_ch4(v)

    def _on_any(self, frame: dict):
        if frame["cmd"] == CMD_REQ_VOLTSET and is_jv_autocheck(self.version):
            try:
                self._voltage_status_window.append(parse_jv_voltage_status(frame))
            except ValueError:
                self.sample_decode_errors += 1
        elif frame["cmd"] == CMD_RES_ALARM1 and frame["len"] == 60:
            self.alarm = parse_alarm1(frame["payload_full"][:60])
        elif frame["cmd"] == CMD_RES_ALARM2 and frame["len"] >= 12:
            import struct as _s
            self.alarm = self.alarm or {}
            self.alarm.update(
                min_6=_s.unpack_from("<f", frame["payload_full"], 0)[0],
                max_6=_s.unpack_from("<f", frame["payload_full"], 4)[0],
                avg_6=_s.unpack_from("<f", frame["payload_full"], 8)[0],
            )
        if frame["cmd"] in (CMD_RESULT, CMD_REQ_HIGH_SPEED_DATA) and self.cfg:
            try:
                if frame["cmd"] == CMD_RESULT:
                    sample = decode_legacy_power(
                        frame, self.cfg, is_5a=self.is_5a, have_ch4=self.fw_ch4)
                else:
                    sample = decode_high_speed_power(
                        frame, self.cfg, alarm=self.alarm,
                        is_5a=self.is_5a, have_ch4=self.fw_ch4)
                sample["command"] = frame["cmd"]
                if len(self._power_window) == self.POWER_WINDOW_LIMIT:
                    self._window_evicted += 1
                self._power_window.append(sample)
            except (ValueError, ArithmeticError, struct.error, KeyError):
                self.sample_decode_errors += 1

    def _send(self, cmd: int, payload: bytes = b""):
        self._require_open()
        with self._io_lock:
            self.ser.write(build_frame(cmd, payload))
        time.sleep(0.03)

    # ---------------- 高层命令 ----------------
    def read_version(self, retries: int = 2) -> str:
        """读取版本号。返回形如 'AA-EMK850+-XX-XXXXXXXX-XXXXXXXX'。"""
        self.version = None
        for _ in range(retries):
            self._send(CMD_REQ_VERSION)
            t0 = time.time()
            while time.time() - t0 < 1.0 and self.version is None:
                self._drain(0.05)
            if self.version:
                return self.version
        return ""

    def read_config(self, retries: int = 3) -> dict:
        """读取校准配置 (PLConfig2)。先停采样再读, 避免数据流干扰。"""
        self._send(CMD_REQ_STOP)
        time.sleep(0.1)
        if not self.version:
            self.read_version()
        self.cfg = {}
        for _ in range(retries):
            self._send(CMD_REQ_READ_CONFIG)
            t0 = time.time()
            while time.time() - t0 < 1.5:
                self._drain(0.05)
                if self.cfg:
                    # 顺带请求报警/分段配置（旧固件 flag==2 解码与电压倍率需要；5A 机型不需要但无害）
                    self._send(CMD_REQ_READ_ALARMCONFIG)
                    t1 = time.time()
                    while time.time() - t1 < 0.3 and self.alarm is None:
                        self._drain(0.05)
                    return self.cfg
        return {}

    def start(self):
        """启动采样，JV 使用原厂自动量程及三次启动帧。"""
        if not self.version:
            self.read_version()
        if is_jv(self.version):
            payload = struct.pack("<hh", 32000, 0)
            for _ in range(3):
                self._send(CMD_REQ_START, payload)
                time.sleep(0.07)
        else:
            self._send(CMD_REQ_START, struct.pack("<hh", 0, 0x7FFF))

    def stop(self):
        """停止采样 (cmd 24)。JV 保持与原厂一致的发送次数。"""
        repeats = 3 if is_jv(self.version) else 1
        for _ in range(repeats):
            self._send(CMD_REQ_STOP)
            time.sleep(0.07 if repeats > 1 else 0.05)

    def _voltage_status_summary(self):
        if not is_jv_autocheck(self.version):
            return {}
        readings = list(self._voltage_status_window)
        voltages = [r["reported_voltage_V"] for r in readings]
        return {
            "voltage_source": "waveform_adc_uncompensated",
            "device_setpoint_V": readings[-1]["setpoint_V"] if readings else None,
            "device_reported_voltage_V": statistics.mean(voltages) if voltages else None,
            "device_reported_voltage_min_V": min(voltages) if voltages else None,
            "device_reported_voltage_max_V": max(voltages) if voltages else None,
            "device_voltage_status_samples": len(voltages),
        }

    # ---------------- 电压输出控制 (cmd 181 子命令 6) ----------------
    # 实测有效: cmd 181(0xB5) sub=6 + mV 设置输出电压。
    # (cmd 18/20 POWERON/POWEROFF 对本设备实测无效, 弃用。)
    def set_output_voltage(self, voltage_mV: int) -> dict:
        """设置输出电压 (mV)。cmd 181 sub=6: [0x33][0xB5][len=3][0][6][mV低][mV高]"""
        mv = int(voltage_mV)
        mv = max(0, min(65535, mv))
        payload = bytes([CALIB_SUB_SET_VOLT, mv & 0xFF, (mv >> 8) & 0xFF])
        self._send(CMD_CALIB_CONTROL, payload)
        return {"output_mV": mv, "output_V": mv / 1000.0}

    def set_output(self, voltage_V: float) -> dict:
        """设输出电压 (V)。"""
        return self.set_output_voltage(int(round(float(voltage_V) * 1000.0)))

    def output_on(self, voltage_V: float = 3.0) -> dict:
        """打开输出并设电压 (V)。"""
        return self.set_output(voltage_V)

    def output_off(self) -> dict:
        """关闭输出: 协议无直接关断命令, 通过设 0mV (cmd 181 sub=6) 间接把输出降到最低。
        实测设 0mV 后测量端读 ~2.6V (测量下限), 输出端子是否真 0V 需万用表确认。"""
        return self.set_output_voltage(0)

    def read_power(self, settle_s: float = 0.3, sample_s: float = 0.8) -> dict:
        """读取实时功耗。

        流程: 停止 → 读配置(如缺) → 启动采样 → 收0x21/0x84采样帧 → 解码平均 → 停止
        返回: {voltage_V, current_uA, current_mA, power_uW, samples, ...}
        """
        self.stop()
        if not self.cfg:
            self.read_config()
        if not self.cfg:
            return {"error": "读取配置失败"}

        self._reset_measurements()
        self.start()
        try:
            time.sleep(settle_s)
            deadline = time.monotonic() + sample_s
            while time.monotonic() < deadline:
                self._drain(0.05)
        finally:
            self.stop()

        win = list(self._power_window)
        if not win:
            return {"error": "未收到采样数据", **self._voltage_status_summary()}
        vs = [r["voltage_V"] for r in win if math.isfinite(r["voltage_V"])]
        cs = [r["current_mA"] for r in win if math.isfinite(r["current_mA"])]
        valid_samples = sum(r.get("samples", 0) for r in win)
        invalid_samples = sum(r.get("invalid_samples", 0) for r in win)
        commands = sorted({r["command"] for r in win})
        if not cs or not vs:
            return {
                "error": "采样有效电流或电压数据为空",
                "voltage_V": statistics.mean(vs) if vs else None,
                "current_uA": None,
                "current_mA": None,
                "power_uW": None,
                "power_mW": None,
                "samples": len(win),
                "valid_current_samples": valid_samples,
                "invalid_current_samples": invalid_samples,
                "sample_commands": commands,
                "window_evicted_frames": self._window_evicted,
                "sample_decode_errors": self.sample_decode_errors,
                **self._voltage_status_summary(),
            }

        def j(v):
            """NaN/inf -> None (JSON 安全)。"""
            return None if not math.isfinite(v) else v

        # 扣除空载清零偏移
        legacy = commands == [CMD_RESULT]
        if legacy:
            valid_frames = [r for r in win if r["samples"] and math.isfinite(r["current_mA"])]
            cur_mA = (sum(r["current_mA"] * r["samples"] for r in valid_frames)
                      / valid_samples - self.zero_offset_mA)
        else:
            cur_mA = statistics.mean(cs) - self.zero_offset_mA
        power_mW = abs(statistics.mean(vs)) * abs(cur_mA)
        if legacy and self.zero_offset_mA == 0.0:
            power_mW = sum(r["power_mW"] * r["samples"] for r in valid_frames) / valid_samples
        cur_uA = cur_mA * 1000.0
        min_uA = (min(cs) - self.zero_offset_mA) * 1000.0
        max_uA = (max(cs) - self.zero_offset_mA) * 1000.0
        return {
            "voltage_V": j(statistics.mean(vs)),
            "voltage_min_V": j(min(vs)),
            "voltage_max_V": j(max(vs)),
            "current_uA": j(cur_uA),
            "current_min_uA": j(min_uA),
            "current_max_uA": j(max_uA),
            "current_mA": j(cur_mA),
            "power_uW": j(power_mW * 1000.0),
            "power_mW": j(power_mW),
            "zero_offset_uA": j(self.zero_offset_mA * 1000.0),
            "samples": len(win),
            "valid_current_samples": valid_samples,
            "invalid_current_samples": invalid_samples,
            "sample_commands": commands,
            "window_evicted_frames": self._window_evicted,
            "sample_decode_errors": self.sample_decode_errors,
            **self._voltage_status_summary(),
            "port": self.port,
            "device": self.version,
        }

    def clear_counter(self, wait_s: float = 10.0, require_floating: bool = True) -> dict:
        """清零计数 (空载清零)。

        ⚠️ 前提: 分析仪输入端必须悬空空载(不接待测产品)!
        实测结论: cmd 100/101 设备会回显确认(0x64), 但不影响高速流式数据;
        厂商上位机普通模式的清零本质是【PC 端】：悬空测 wait_s 秒基线,
        存为 zero_offset, 后续读功耗时扣除。

        流程: 测空载基线 → 存偏移 → 另发 cmd100/101 与设备同步(无副作用)。
        """
        if require_floating:
            print("⚠️  清零前请确认分析仪输入端处于【空载状态(悬空-不接待测产品)】")
        self.stop()
        if not self.cfg:
            self.read_config()

        # 测空载基线(采样 wait_s 秒, 取电流均值)
        self._reset_measurements()
        self.start()
        print(f"清零中... 空载采样 {wait_s}s")
        t0 = time.time()
        while time.time() - t0 < wait_s:
            self._drain(0.05)
        self.stop()

        cs = [r["current_mA"] for r in self._power_window
              if math.isfinite(r["current_mA"])]
        if not cs or self._window_evicted:
            return {"cleared": False, "error": "采样无有效电流或清零窗口已截断"}
        baseline = statistics.mean(cs)
        self.zero_offset_mA = baseline

        # 与设备同步(实测设备回显 0x64 确认, 对高速流无影响)
        self._send(CMD_USER_START_CLEAR)
        time.sleep(0.1)
        self._send(CMD_USER_END_CLEAR)

        return {
            "cleared": True,
            "wait_s": wait_s,
            "zero_offset_uA": baseline * 1000.0,
            "zero_offset_mA": baseline,
            "port": self.port,
        }

    def close(self):
        self._stop.set()
        try:
            if self.ser.is_open:
                self.stop()
        except (OSError, RuntimeError, serial.SerialException):
            pass
        finally:
            with self._io_lock:
                self.ser.close()
            self._reader.join(timeout=2.0)


def _cli():
    if len(sys.argv) < 3:
        print(__doc__)
        return 1
    cmd, port = sys.argv[1], sys.argv[2]
    a = Emk850Analyzer(port)
    try:
        if cmd == "power":
            r = a.read_power()
            if "error" in r:
                print(r)
            else:
                print(f"电压: {r['voltage_V']:.3f} V   "
                      f"电流: {r['current_uA']:.3f} uA   "
                      f"功耗: {r['power_uW']:.2f} uW")
        elif cmd == "version":
            print("版本:", a.read_version())
        elif cmd == "config":
            cfg = a.read_config()
            for k, v in cfg.items():
                print(f"  {k:10s} = {v}")
        elif cmd == "clear":
            a.clear_counter()
        else:
            print(__doc__)
            return 1
    finally:
        a.close()
    return 0


if __name__ == "__main__":
    sys.exit(_cli())
