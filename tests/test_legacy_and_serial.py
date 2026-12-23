"""JV legacy protocol and transient Windows serial-open regression tests."""
from collections import deque
import math
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from emk850_analyzer import Emk850Analyzer
from emk850_proto import (CMD_RESULT, CMD_REQ_HIGH_SPEED_DATA, CMD_REQ_START,
    CMD_REQ_STOP, CMD_REQ_VOLTSET, decode_legacy_power, is_jv_autocheck, parse_jv_voltage_status)
import serial


def legacy_frame(pairs):
    payload = bytes(4) + b"".join(struct.pack("<HH", voltage, current & 0xFFFF)
                                 for voltage, current in pairs)
    return {"cmd": CMD_RESULT, "len": len(payload), "payload_full": payload}


class LegacyTests(unittest.TestCase):
    cfg = {"voltage": 3.3, "g1": 20, "om1": 50, "om2": 0, "om3": 0.03}

    def test_mixed_grades_and_pair_power(self):
        pairs = [(600, 1200), (0x4000 | 700, 2400)] * 7
        decoded = decode_legacy_power(legacy_frame(pairs), self.cfg)
        v0, v1 = 600 * 3.3 * 7.8 / 4096, 700 * 3.3 * 7.8 / 4096
        i0 = 1200 * 3.3 / 65536 / 20 / 50 * 1000
        i1 = 2400 * 3.3 / 65536 / 20 / .03 * 1000
        self.assertAlmostEqual(decoded["voltage_V"], (v0+v1)/2)
        self.assertAlmostEqual(decoded["current_mA"], (i0+i1)/2)
        self.assertAlmostEqual(decoded["power_mW"], (v0*i0+v1*i1)/2)
        self.assertEqual(decoded["samples"], 14)

    def test_real_jv_uncalibrated_frame(self):
        payload = bytes.fromhex("00000000de820080da820080d9820080da820080d9820080d9820080d9820080da820080d9820080d9820080d9820080da820080d9820080da820080")
        decoded = decode_legacy_power({"cmd": CMD_RESULT, "len":60,"payload_full":payload},
                                      {**self.cfg,"ov":-.79})
        self.assertEqual(decoded["samples"], 0)
        self.assertEqual(decoded["invalid_reasons"], {"uncalibrated_grade":14})
        self.assertTrue(math.isfinite(decoded["voltage_V"]))
        self.assertTrue(math.isnan(decoded["current_mA"]))
        self.assertTrue(math.isnan(decoded["power_mW"]))

    def test_saturation_unsupported_and_unsigned(self):
        pairs = [(500,-32768), (0xC000 | 500, 30)] * 7
        result = decode_legacy_power(legacy_frame(pairs), self.cfg)
        self.assertEqual(result["invalid_reasons"], {"saturated_current":7, "unsupported_grade":7})
        result = decode_legacy_power(legacy_frame([(500,40000)]*14), self.cfg, is_5a=True)
        self.assertGreater(result["current_mA"], 0)
        self.assertEqual(result["samples"],14)

    def test_zero_filled_tail_from_real_jv_capture(self):
        pairs = [(33498,-32768),(33497,-32768),(33497,-256)] + [(0,0)]*11
        result = decode_legacy_power(legacy_frame(pairs), self.cfg)
        self.assertEqual(result["invalid_reasons"], {"uncalibrated_grade":3, "suspect_zero_padding":11})
        self.assertEqual(result["voltage_samples"],3)
        self.assertEqual(result["samples"],0)
        self.assertTrue(math.isnan(result["power_mW"]))

    def test_short_frame(self):
        with self.assertRaises(ValueError):
            decode_legacy_power(legacy_frame([(500,30)]), self.cfg)

    def test_normal_parser_callback_and_window(self):
        a = Emk850Analyzer.__new__(Emk850Analyzer)
        a.POWER_WINDOW_LIMIT = 2
        a._power_window = deque(maxlen=2)
        a._window_evicted = 0
        a.sample_decode_errors = 0
        a.is_5a = False
        a.fw_ch4 = True
        a.alarm = None
        a.cfg = self.cfg
        for _ in range(3):
            a._on_any(legacy_frame([(500,30)]*14))
        self.assertEqual(len(a._power_window),2)
        self.assertEqual(a._window_evicted,1)
        self.assertEqual(a._power_window[-1]["command"], CMD_RESULT)
        a._on_any({"cmd":CMD_REQ_HIGH_SPEED_DATA,"len":60,
                   "payload_full":bytes(9)+struct.pack("<25H",1000,*([10]*24))+bytes(1)})
        self.assertEqual(a._power_window[-1]["command"], CMD_REQ_HIGH_SPEED_DATA)
        a._on_any(legacy_frame([(500,30)]))
        self.assertEqual(a.sample_decode_errors,1)


class JVStartAndReadbackTests(unittest.TestCase):
    @patch("emk850_analyzer.time.sleep")
    def test_jv_automatic_start_and_stop(self, sleep):
        a = Emk850Analyzer.__new__(Emk850Analyzer)
        a.version = "PA-EMK850+-JV-22082901-240033"
        a._send = Mock()
        a.start()
        self.assertEqual(a._send.call_count, 3)
        self.assertTrue(all(c.args == (CMD_REQ_START, struct.pack("<hh", 32000, 0))
                            for c in a._send.call_args_list))
        a._send.reset_mock()
        a.stop()
        self.assertEqual(a._send.call_count, 3)
        self.assertTrue(all(c.args == (CMD_REQ_STOP,) for c in a._send.call_args_list))

    @patch("emk850_analyzer.time.sleep")
    def test_non_jv_old_start_unchanged(self, sleep):
        a = Emk850Analyzer.__new__(Emk850Analyzer)
        a.version = "PA-EMK850+-T2-26042101-1F001700"
        a._send = Mock()
        a.start()
        a._send.assert_called_once_with(CMD_REQ_START, struct.pack("<hh", 0, 32767))

    def test_jv_status_semantics_and_model_gate(self):
        frame = {"cmd": CMD_REQ_VOLTSET, "len":60,
                 "payload_full":struct.pack("<4i",331,0,329,-13000)+bytes(44)}
        v = "PA-EMK850+-JV-22082901-240033"
        self.assertTrue(is_jv_autocheck(v))
        self.assertFalse(is_jv_autocheck("PA-EMK850+-JV-22083001-240033"))
        self.assertFalse(is_jv_autocheck("PA-EMK850+-T2-22082901-240033"))
        self.assertEqual(parse_jv_voltage_status(frame),
                         {"setpoint_V":3.31,"reported_voltage_V":3.29})
        a = Emk850Analyzer.__new__(Emk850Analyzer)
        a.version = v
        a._voltage_status_window = deque(maxlen=4)
        a.sample_decode_errors = 0
        a._on_any(frame)
        status = a._voltage_status_summary()
        self.assertEqual(status["device_reported_voltage_V"],3.29)
        self.assertEqual(status["device_setpoint_V"],3.31)
        self.assertEqual(status["device_voltage_status_samples"],1)
        self.assertEqual(status["voltage_source"],"waveform_adc_uncompensated")

class SerialOpenTests(unittest.TestCase):
    def setUp(self):
        self.a = Emk850Analyzer.__new__(Emk850Analyzer)
        self.a.baudrate = 115200
        self.a.timeout = .2
        self.error = serial.SerialException(
            "Cannot configure port, something went wrong. Original message: PermissionError(13, 'device failed', None, 31)")

    @patch("emk850_analyzer.time.sleep")
    @patch("emk850_analyzer.serial.Serial")
    def test_retry_and_cleanup(self, factory, sleep):
        failed, success = Mock(), Mock()
        failed.open.side_effect = self.error
        factory.side_effect = [failed,success]
        self.assertIs(self.a._open_serial("COM45"),success)
        failed.close.assert_called_once()
        success.reset_input_buffer.assert_called_once()
        self.assertEqual(self.a.serial_open_attempts,2)
        self.assertEqual(len(self.a.serial_open_errors),1)
        sleep.assert_called_once_with(.25)

    @patch("emk850_analyzer.time.sleep")
    @patch("emk850_analyzer.serial.Serial")
    def test_busy_error_not_retried(self, factory, sleep):
        failed = Mock()
        failed.open.side_effect = serial.SerialException("could not open port: Access denied")
        factory.return_value = failed
        with self.assertRaises(serial.SerialException):
            self.a._open_serial("COM45")
        factory.assert_called_once()
        failed.close.assert_called_once()
        sleep.assert_not_called()

    @patch("emk850_analyzer.comports")
    def test_usb_enumeration_race(self, ports):
        exc = serial.SerialException("could not open port 'COM45': FileNotFoundError(2, 'not ready', None, 2)")
        ports.return_value = [Mock(device="COM45")]
        self.assertTrue(self.a._is_retryable_open_error(exc, "COM45"))
        ports.return_value = []
        self.assertFalse(self.a._is_retryable_open_error(exc, "COM45"))

    @patch("emk850_analyzer.time.sleep")
    @patch("emk850_analyzer.serial.Serial")
    def test_retry_is_bounded(self, factory, sleep):
        connections = [Mock() for _ in range(5)]
        for connection in connections:
            connection.open.side_effect = self.error
        factory.side_effect = connections
        with self.assertRaises(serial.SerialException):
            self.a._open_serial("COM45")
        self.assertEqual(self.a.serial_open_attempts,5)
        self.assertEqual(sleep.call_count,4)
        for connection in connections:
            connection.close.assert_called_once()

if __name__=="__main__":
    unittest.main()
