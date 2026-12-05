import base64
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import threading
import tempfile
import unittest
from unittest.mock import MagicMock, Mock, patch

os.environ.setdefault("ETS_TARGET_IMAGE", r"C:\2KLA\RT\Rtsys\rtsys.exe")

import ets_dap


def wire(message):
    data = json.dumps(message).encode("utf-8")
    return b"Content-Length: %d\r\n\r\n" % len(data) + data


def messages(stream):
    stream.seek(0)
    result = []
    while True:
        message = ets_dap.read_message(stream)
        if message is None:
            return result
        result.append(message)


class AdapterTests(unittest.TestCase):
    def setUp(self):
        recovery_directory = tempfile.TemporaryDirectory()
        self.addCleanup(recovery_directory.cleanup)
        root = patch.object(ets_dap.debug, "ROOT", Path(recovery_directory.name))
        root.start()
        self.addCleanup(root.stop)
        self.output = io.BytesIO()
        self.adapter = ets_dap.Adapter(self.output)
        self.session = MagicMock()
        self.session.command.return_value = "6 6"
        self.session.thread_list.return_value = {
            "threads": [{"id": 6, "name": "", "priority": None}],
            "selected": 6, "event": 6}
        self.session.port = "COM4"
        self.image = Mock()

    def test_launch_requires_explicit_download_choice_and_confirmation(self):
        self.request("initialize")
        for arguments in (
            {"mode": "boundedDebug"},
            {"mode": "boundedDebug", "download": "yes"},
            {"mode": "boundedDebug", "download": True, "image": "test.exe"},
            {"mode": "inspectStopped", "download": True, "confirmDownload": True, "image": "test.exe"},
        ):
            with self.subTest(arguments=arguments), patch.object(ets_dap.debug, "Session") as session:
                self.request("launch", arguments)
                self.assertFalse(messages(self.output)[-1]["success"])
                session.assert_not_called()

    def test_launch_and_attach_report_pending_download_to_user(self):
        record = ets_dap.debug.ROOT / "EtsPendingDownload.bin"
        record.write_text("retain")
        self.request("initialize")
        for command, arguments in (
            ("attach", {"mode": "boundedDebug"}),
            ("launch", {"mode": "boundedDebug", "download": False}),
        ):
            with self.subTest(command=command), patch.object(ets_dap.debug, "Session") as session:
                self.request(command, arguments)
                response = messages(self.output)[-1]
                self.assertFalse(response["success"])
                self.assertIn("Pending download", response["message"])
                self.assertTrue(response["body"]["error"]["showUser"])
                self.assertEqual(response["body"]["error"]["variables"]["detail"], response["message"])
                session.assert_not_called()
                self.assertEqual(record.read_text(), "retain")

    def test_attach_reports_helper_crash_concisely_and_logs_details(self):
        self.request("initialize")
        error = ets_dap.debug.HelperExitError(0xC0000005, "native diagnostic detail")
        session = MagicMock()
        session.__enter__.side_effect = error
        with patch.object(ets_dap.debug, "Image", return_value=self.image), \
                patch.object(ets_dap.debug, "Session", return_value=session):
            self.request("attach", {"mode": "boundedDebug"})
        output = messages(self.output)
        self.assertEqual(output[-1]["message"], error.summary)
        self.assertTrue(output[-1]["body"]["error"]["showUser"])
        self.assertEqual(output[-2]["event"], "output")
        self.assertIn("native diagnostic detail", output[-2]["body"]["output"])

    def test_launch_download_uses_fresh_image_and_normal_debug_configuration(self):
        self.request("initialize")
        self.image.sha256 = "a" * 64
        with patch.object(ets_dap.debug, "Image", return_value=self.image) as image, \
                patch.object(ets_dap.debug, "Session", return_value=self.session) as session, \
                patch.object(ets_dap.debug, "image_samples"), \
                patch.object(ets_dap.debug, "verify_image"):
            self.request("launch", {"mode": "boundedDebug", "download": True,
                                   "confirmDownload": True, "image": "new-build.exe", "port": "COM4",
                                   "stopOnEntry": True})
        image.assert_called_once_with("new-build.exe")
        session.assert_called_once_with("COM4", download_image=self.image)
        self.assertIs(self.adapter.image, self.image)
        self.request("configurationDone")
        self.assertTrue(any(item.get("event") == "stopped" for item in messages(self.output)))

    def test_vendor_backend_uses_vendor_process_and_keeps_existing_session_features(self):
        self.request("initialize")
        with patch.object(ets_dap.debug, "Image", return_value=self.image), \
                patch.object(ets_dap.debug, "Session", return_value=self.session) as session, \
                patch.object(ets_dap.debug, "verify_image") as verify:
            self.request("launch", {"mode": "boundedDebug", "download": False,
                                   "vendorBackend": True, "image": "rtsys.exe",
                                   "port": "COM4", "stopOnEntry": True})
        session.assert_called_once_with("COM4", vendor_image=self.image, vendor_download=False)
        verify.assert_not_called()
        self.request("configurationDone")
        self.assertTrue(any(item.get("event") == "stopped" for item in messages(self.output)))
        self.assertTrue(any("original vendor loader" in item.get("body", {}).get("output", "")
                            for item in messages(self.output)))

    def test_screen_reads_vga_text_and_supports_debug_console_expression(self):
        self.setup_bounded()
        lines = [("LINE %02d" % number).ljust(80) for number in range(25)]
        screen = b"".join(bytes((ord(character), 7))
                          for line in lines for character in line)
        self.session.read.side_effect = [
            screen[offset:offset + 400] for offset in range(0, 4000, 400)
        ]
        evaluated = self.adapter.evaluate_local({"expression": "$screen"})
        expected = "\n".join(line.rstrip() for line in lines)
        self.assertEqual(evaluated["result"], expected)
        self.session.read.side_effect = [
            screen[offset:offset + 400] for offset in range(0, 4000, 400)
        ]
        self.request("ets/screen")
        self.assertEqual(messages(self.output)[-1]["body"]["text"], expected)
        self.assertEqual(self.session.read.call_count, 20)

    def test_vendor_exception_and_selector_custom_requests(self):
        self.setup_bounded()
        self.session.exception_bytes.return_value = b"\x00\x13\x00\x00"
        self.request("ets/exceptionInfo", {"offset": 0, "count": 4})
        self.assertEqual(base64.b64decode(messages(self.output)[-1]["body"]["data"]),
                         b"\x00\x13\x00\x00")
        self.session.idt_bytes.return_value = b"\x01\x02"
        self.request("ets/idtInfo", {"offset": 0, "count": 2})
        self.assertEqual(base64.b64decode(messages(self.output)[-1]["body"]["data"]),
                         b"\x01\x02")
        self.session.selector_info.return_value = {
            "base": 0x1000, "limit": 0x1FFF, "attributes": 0x9A,
            "descriptor": b"\x43\x00\x1c\x51\x88\x92\x40\x00"}
        self.request("ets/selectorInfo", {"selector": "0x18"})
        body = messages(self.output)[-1]["body"]
        self.assertEqual(body["base"], 0x1000)
        self.assertEqual(base64.b64decode(body["descriptor"]),
                         b"\x43\x00\x1c\x51\x88\x92\x40\x00")

    def test_low_level_target_diagnostics_are_custom_requests(self):
        self.setup_bounded()
        self.session.target_info.return_value = {"cpu": 5, "process": 1}
        self.request("ets/targetInfo")
        self.assertEqual(messages(self.output)[-1]["body"]["cpu"], 5)
        self.session.io_read.return_value = 0xAA
        self.request("ets/ioRead", {"port": 0x378, "width": 1})
        self.assertEqual(messages(self.output)[-1]["body"]["value"], 0xAA)
        self.request("ets/ioWrite", {"port": 0x378, "width": 1, "value": 0x55})
        self.session.io_write.assert_called_once_with(0x378, 1, 0x55)
        self.session.real_read.return_value = b"\x01\x02"
        self.request("ets/realRead", {"address": 0x100, "count": 2})
        self.assertEqual(base64.b64decode(messages(self.output)[-1]["body"]["data"]),
                         b"\x01\x02")
        self.session.masked_register_bytes.return_value = b"\xAA" * 372
        self.request("ets/maskedRegisters", {"mask": 0x20})
        self.assertEqual(base64.b64decode(messages(self.output)[-1]["body"]["data"]),
                         b"\xAA" * 372)
        self.session.descriptor_info.return_value = {
            "base": 0x1000, "raw_limit": 0xFFFFF, "byte_limit": 0x100000,
            "descriptor": b"\x43\x00\x1c\x51\x88\x92\x40\x00"}
        self.request("ets/descriptorInfo", {"selector": "0x20"})
        self.assertEqual(messages(self.output)[-1]["body"]["byte_limit"], 0x100000)
        self.session.pointer_to_linear.return_value = 0x2100
        self.request("ets/pointerToLinear", {"selector": 0x20, "offset": 0x100})
        self.assertEqual(messages(self.output)[-1]["body"]["address"], 0x2100)
        self.session.bad_address.return_value = 0x461100
        self.request("ets/badAddress")
        self.assertEqual(messages(self.output)[-1]["body"]["address"], 0x461100)
        self.session.hardware_breakpoint_status.return_value = 4
        self.request("ets/hardwareBreakpointStatus")
        self.assertEqual(messages(self.output)[-1]["body"]["status"], 4)
        self.session.select_process.return_value = 1
        self.request("ets/selectProcess", {"process": 1})
        self.session.select_process.assert_called_once_with(1)

    def test_vendor_loader_entry_event_is_consumed_before_running_application(self):
        self.setup_bounded()
        self.session.vendor_startup_pending = True
        self.session.run_until.side_effect = [
            {"event": 3, "address": 0x337595, "reached": False, "watchdog_interrupted": False},
            {"event": 1, "watchdog_interrupted": True, "budget_expired": False, "address": 0x337600},
        ]
        self.adapter.run_execution("continue", {"threadId": self.adapter.thread})
        self.assertEqual(self.session.run_until.call_count, 2)
        self.assertFalse(self.session.vendor_startup_pending)
        self.assertTrue(any("loader-entry debug event" in item.get("body", {}).get("output", "")
                            for item in messages(self.output)))

    def test_vendor_loader_entry_applies_breakpoints_queued_during_startup(self):
        self.setup_bounded()
        self.session.vendor_startup_pending = True
        pending = ({"seq": 91, "type": "request", "command": "setBreakpoints"},
                   {"source": {"path": r"C:\2KLA\Sram.cpp"},
                    "breakpoints": [{"line": 409}]})
        self.adapter.pending_breakpoint_requests.append(pending)
        self.session.run_until.side_effect = [
            {"event": 3, "address": 0x337595, "reached": False, "watchdog_interrupted": False},
            {"event": 3, "address": 0x2C21A1, "reached": True, "watchdog_interrupted": False},
        ]
        self.adapter.run_execution("continue", {"threadId": self.adapter.thread})
        self.assertEqual(self.session.run_until.call_count, 2)
        self.assertEqual(self.adapter.breakpoint_addresses(), [0x2C21A1])
        self.assertFalse(self.adapter.pending_breakpoint_requests)

    def test_vendor_startup_does_not_consume_normal_breakpoint(self):
        self.setup_bounded()
        self.session.vendor_startup_pending = True
        self.session.run_until.return_value = {
            "event": 3, "address": 0x2C21A1, "reached": True,
            "watchdog_interrupted": False,
        }
        self.adapter.run_execution("continue", {"threadId": self.adapter.thread})
        self.session.run_until.assert_called_once()
        self.assertTrue(self.session.vendor_startup_pending)
        self.assertTrue(any(item.get("event") == "stopped" for item in messages(self.output)))

    def test_vendor_backend_restart_reuses_no_download_vendor_launch(self):
        self.setup_bounded()
        self.image.path = Path(r"C:\test\rtsys.exe")
        self.adapter.session_arguments["vendorBackend"] = True
        with patch.object(ets_dap.debug, "Image") as image:
            arguments = self.adapter.prepare_restart()
        self.assertTrue(arguments["vendorBackend"])
        self.assertFalse(arguments["download"])
        self.assertFalse(arguments["confirmDownload"])
        image.assert_not_called()
        self.assertNotIn("downloadVerification", arguments)

    def test_restart_reloads_target_and_reconfigures_breakpoints(self):
        self.setup_bounded()
        self.image.path = Path(r"C:\test\rtsys.exe")
        self.image.sha256 = "a" * 64
        self.adapter.breakpoints = {"test": [{"address": 0x2C21A1}]}
        self.adapter.frames = [{"index": 0}]
        self.adapter.session_arguments["stopOnEntry"] = True
        replacement = MagicMock()
        replacement.port = "COM4"
        replacement.command.return_value = "6 6"
        with patch.object(ets_dap.debug, "Image", return_value=self.image), \
                patch.object(ets_dap.debug, "Session", return_value=replacement) as session, \
                patch.object(ets_dap.debug, "image_samples"), \
                patch.object(ets_dap.debug, "verify_image"):
            self.request("restart")
        self.session.close.assert_called_once()
        session.assert_called_once_with("COM4", download_image=self.image)
        self.assertIs(self.adapter.session, replacement)
        self.assertFalse(self.adapter.configured)
        self.assertFalse(self.adapter.breakpoints)
        self.assertEqual(self.adapter.frames, [])
        self.assertEqual(messages(self.output)[-1]["event"], "initialized")
        self.assertTrue(any(message.get("command") == "restart" and message["success"]
                            for message in messages(self.output)))
        self.assertTrue(self.set_breakpoints([{"line": 409}])[0]["verified"])
        self.request("configurationDone")
        self.assertEqual(messages(self.output)[-1]["event"], "stopped")

    def test_initialize_advertises_restart(self):
        self.request("initialize")
        self.assertTrue(messages(self.output)[-1]["body"]["supportsRestartRequest"])

    def test_threads_response_uses_vendor_metadata(self):
        self.setup_bounded()
        self.session.thread_list.return_value = {
            "threads": [
                {"id": 6, "name": "Main", "priority": 8},
                {"id": 9, "name": "", "priority": None},
            ],
            "selected": 6, "event": 6}
        self.request("threads", {})
        self.assertEqual(messages(self.output)[-1]["body"], {"threads": [
            {"id": 6, "name": "Main [event] priority=8"},
            {"id": 9, "name": "Thread 9"},
        ]})

    def test_stack_trace_can_inspect_non_event_thread_and_restores_event_selection(self):
        self.setup_bounded()
        self.session.thread_list.return_value = {
            "threads": [
                {"id": 6, "name": "Main", "priority": 8},
                {"id": 7, "name": "Worker", "priority": 4},
            ],
            "selected": 6, "event": 6}
        with patch.object(ets_dap.debug, "backtrace", return_value={
                "frames": [{"index": 0, "ip": 0x2C21A1, "bp": 0x400000,
                            "location": {"address": "0x002C21A1", "function": "worker"}}]}) as trace:
            result = self.adapter.stack_trace({"threadId": 7})
        self.assertEqual(result["stackFrames"][0]["name"], "worker")
        self.assertEqual([call.args[0] for call in self.session.select_thread.call_args_list],
                         [7, 6])
        trace.assert_called_once()

    def test_explicit_terminate_uses_vendor_lifecycle_and_closes_pipes(self):
        self.setup_bounded()
        session = self.session
        self.request("terminate", {})
        session.terminate.assert_called_once()
        session.close.assert_called_once()
        self.assertIsNone(self.adapter.session)
        self.assertEqual(messages(self.output)[-1]["event"], "terminated")

    def test_explicit_thread_controls_are_custom_requests(self):
        self.setup_bounded()
        self.request("ets/suspendThread", {"threadId": 7})
        self.session.suspend_thread.assert_called_once_with(7)
        self.request("ets/resumeThread", {"threadId": 7})
        self.session.resume_thread.assert_called_once_with(7)
        self.request("ets/setThreadPriority", {"threadId": 7, "priority": 8})
        self.session.set_thread_priority.assert_called_once_with(7, 8)

    def test_restart_preflight_does_not_close_or_reload_target(self):
        for problem in ("breakpoint", "download", "probe", "image", "lpt", "inspect"):
            with self.subTest(problem=problem):
                self.setUp()
                self.setup_bounded()
                self.image.path = Path(r"C:\test\rtsys.exe")
                records = {"breakpoint": "EtsPendingBreakpoint.bin",
                           "download": "EtsPendingDownload.bin",
                           "probe": "EtsPendingDownloadProbe.bin"}
                if problem in records:
                    (ets_dap.debug.ROOT / records[problem]).write_bytes(b"retain")
                if problem == "lpt":
                    self.session.port = "LPT1"
                if problem == "inspect":
                    self.adapter.mode = "inspectStopped"
                with patch.object(ets_dap.debug, "Image", return_value=self.image), \
                        patch.object(ets_dap.debug, "Session") as session, \
                        patch.object(ets_dap.debug, "image_samples",
                                     side_effect=ValueError("Invalid image") if problem == "image" else None):
                    self.request("restart")
                self.assertFalse(messages(self.output)[-1]["success"])
                self.assertTrue(messages(self.output)[-1]["body"]["error"]["showUser"])
                self.session.close.assert_not_called()
                session.assert_not_called()
                self.assertFalse(self.adapter.state_unconfirmed)
                if problem in records:
                    self.assertEqual((ets_dap.debug.ROOT / records[problem]).read_bytes(), b"retain")

    def test_restart_preserves_transport_verification_setting(self):
        self.setup_bounded()
        self.image.path = Path(r"C:\test\rtsys.exe")
        self.image.sha256 = "a" * 64
        self.adapter.session_arguments["downloadVerification"] = "transport"
        replacement = MagicMock()
        replacement.port = "COM4"
        replacement.command.return_value = "6 6"
        with patch.object(ets_dap.debug, "Image", return_value=self.image), \
                patch.object(ets_dap.debug, "Session", return_value=replacement) as session, \
                patch.object(ets_dap.debug, "image_samples"), \
                patch.object(ets_dap.debug, "verify_image"):
            self.request("restart")
        session.assert_called_once_with("COM4", download_image=self.image,
                                        download_verification="transport")

    def test_restart_download_failure_terminates_without_retry(self):
        self.setup_bounded()
        self.image.path = Path(r"C:\test\rtsys.exe")
        self.image.sha256 = "a" * 64
        replacement = MagicMock()
        replacement.__enter__.side_effect = RuntimeError("loader failed")
        with patch.object(ets_dap.debug, "Image", return_value=self.image), \
                patch.object(ets_dap.debug, "Session", return_value=replacement) as session, \
                patch.object(ets_dap.debug, "image_samples"):
            self.request("restart")
        session.assert_called_once()
        self.session.close.assert_called_once()
        self.assertTrue(self.adapter.state_unconfirmed)
        self.assertEqual(messages(self.output)[-1]["event"], "terminated")
        self.assertIn("loader failed", messages(self.output)[-2]["body"]["output"])

    def test_restart_waits_for_running_execution_and_its_journal(self):
        self.setup_bounded()
        self.image.path = Path(r"C:\test\rtsys.exe")
        self.image.sha256 = "a" * 64
        journal = ets_dap.debug.ROOT / "EtsPendingBreakpoint.bin"
        journal.write_bytes(b"pending")
        release = threading.Event()
        stopped = threading.Event()

        def finish_execution():
            release.wait(5)
            journal.unlink()
            stopped.set()

        self.adapter.worker = threading.Thread(target=finish_execution)
        self.adapter.worker.start()
        replacement = MagicMock()
        replacement.port = "COM4"
        replacement.command.return_value = "6 6"
        with patch.object(ets_dap.debug, "Image", return_value=self.image), \
                patch.object(ets_dap.debug, "Session", return_value=replacement), \
                patch.object(ets_dap.debug, "image_samples"), \
                patch.object(ets_dap.debug, "verify_image"):
            self.request("restart", wait=False)
            restart = self.adapter.restart_worker
            try:
                self.assertTrue(self.adapter.pause_requested.is_set())
                self.assertTrue(restart.is_alive())
                self.session.close.assert_not_called()
                self.assertTrue(any(message.get("command") == "restart" and message["success"]
                                    for message in messages(self.output)))
            finally:
                release.set()
                restart.join(timeout=10)
            self.assertFalse(restart.is_alive())
        self.assertTrue(stopped.is_set())
        self.session.close.assert_called_once()
        self.assertIs(self.adapter.session, replacement)

    def test_restart_does_not_reload_if_running_worker_leaves_journal(self):
        self.setup_bounded()
        self.image.path = Path(r"C:\test\rtsys.exe")
        journal = ets_dap.debug.ROOT / "EtsPendingBreakpoint.bin"
        journal.write_bytes(b"retain")
        release = threading.Event()
        self.adapter.worker = threading.Thread(target=lambda: release.wait(5))
        self.adapter.worker.start()
        with patch.object(ets_dap.debug, "Image", return_value=self.image), \
                patch.object(ets_dap.debug, "Session") as session, \
                patch.object(ets_dap.debug, "image_samples"):
            self.request("restart", wait=False)
            restart = self.adapter.restart_worker
            release.set()
            restart.join(timeout=10)
        self.assertFalse(restart.is_alive())
        self.assertEqual(journal.read_bytes(), b"retain")
        self.session.close.assert_not_called()
        session.assert_not_called()
        self.assertTrue(self.adapter.state_unconfirmed)
        self.assertEqual(messages(self.output)[-1]["event"], "terminated")

    def test_restart_running_execution_suppresses_stale_stop_event(self):
        self.setup_bounded()
        self.image.path = Path(r"C:\test\rtsys.exe")
        self.image.sha256 = "a" * 64
        entered, release = threading.Event(), threading.Event()

        def run_until(address, seconds):
            entered.set()
            release.wait(5)
            return {"reached": False, "watchdog_interrupted": True, "event": 1}

        self.session.run_until.side_effect = run_until
        replacement = MagicMock()
        replacement.port = "COM4"
        replacement.command.return_value = "6 6"
        with patch.object(ets_dap.debug, "Image", return_value=self.image), \
                patch.object(ets_dap.debug, "Session", return_value=replacement), \
                patch.object(ets_dap.debug, "image_samples"), \
                patch.object(ets_dap.debug, "verify_image"):
            self.request("continue", {"threadId": 6}, wait=False)
            self.assertTrue(entered.wait(5))
            self.request("restart", wait=False)
            restart = self.adapter.restart_worker
            try:
                release.set()
                restart.join(timeout=10)
            finally:
                release.set()
            self.assertFalse(restart.is_alive())
        output = messages(self.output)
        restart_response = next(i for i, message in enumerate(output)
                                if message.get("command") == "restart")
        self.assertFalse(any(message.get("event") == "stopped"
                             for message in output[restart_response + 1:]))
        self.assertEqual(output[-1]["event"], "initialized")

    def test_launch_runs_after_configuration_to_first_breakpoint_across_slices(self):
        self.request("initialize")
        with patch.object(ets_dap.debug, "Image", return_value=self.image), \
                patch.object(ets_dap.debug, "Session", return_value=self.session), \
                patch.object(ets_dap.debug, "verify_image"):
            self.request("launch", {"mode": "boundedDebug", "download": False, "image": "test.exe"})
        self.image.resolve.return_value = 0x2C21A1
        self.image.bytes_at.return_value = self.session.read.return_value = b"x" * 64
        self.set_breakpoints([{"line": 409}])
        self.session.run_until.side_effect = [
            {"reached": False, "watchdog_interrupted": True, "event": 1},
            {"reached": True, "event": 3, "address": 0x2C21A1}]
        self.session.run_until.assert_not_called()
        self.request("configurationDone")
        self.assertEqual(self.session.run_until.call_count, 2)
        stops = [m["body"] for m in messages(self.output) if m.get("event") == "stopped"]
        self.assertEqual([stop["reason"] for stop in stops], ["breakpoint"])

    def test_run_to_cursor_preserves_user_sites_and_removes_temporary_site(self):
        self.setup_multi()
        self.set_breakpoints([{"line": 409}])
        self.session.registers.return_value = {"eip": 0x2C21C1}
        self.session.run_until_many.side_effect = [
            {"reached": False, "watchdog_interrupted": True, "event": 1},
            {"reached": True, "event": 3, "address": 0x2C21B1}]
        self.request("ets/runToCursor", {"source": {"path": r"C:\2KLA\Sram.cpp"}, "line": 410})
        self.assertEqual(self.session.run_until_many.call_count, 2)
        self.assertEqual(self.session.run_until_many.call_args.args, ([0x2C21A1, 0x2C21B1], 5))
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "breakpoint")
        self.assertEqual(self.adapter.breakpoint_addresses(), [0x2C21A1])
        self.assertIsNone(self.adapter.cursor_address)

    def test_run_to_cursor_stops_at_other_user_breakpoint_and_refuses_adjacent_site(self):
        self.setup_multi()
        self.set_breakpoints([{"line": 409}])
        self.session.registers.return_value = {"eip": 0x2C21C1}
        self.session.run_until_many.return_value = {"reached": True, "event": 3, "address": 0x2C21A1}
        self.request("ets/runToCursor", {"source": {"path": r"C:\2KLA\Sram.cpp"}, "line": 410})
        self.assertEqual(self.adapter.last_hit, (6, 0x2C21A1))
        self.image.resolve.return_value = 0x2C21A2
        self.image.resolve.side_effect = None
        self.request("ets/runToCursor", {"source": {"path": r"C:\2KLA\Sram.cpp"}, "line": 410})
        self.assertFalse(messages(self.output)[-1]["success"])
        self.assertIsNone(self.adapter.cursor_address)
        self.assertEqual(self.session.run_until_many.call_count, 1)

    def setup_goto(self, body=b"\x90\x90"):
        self.setup_writes()
        self.request("configurationDone")
        self.adapter.set_next_statement = True
        self.image._proc_addresses = [0x101000]
        self.image.procedures = [{"address": 0x101000, "size": 80, "flags": 1,
                                 "debug_start": 3, "debug_end": 79}]
        code = b"\x55\x8b\xec" + body + b"\x90" * 80
        self.image.bytes_at.side_effect = lambda address, count: code[address - 0x101000:address - 0x101000 + count]
        self.session.read_checked.side_effect = lambda selector, address, count: self.image.bytes_at(address, count)
        self.image.resolve.return_value = 0x101004
        self.session.registers.return_value["eip"] = 0x101003

    def test_set_next_statement_changes_only_validated_current_location_and_invalidates_refs(self):
        self.setup_goto()
        arguments = {"source": {"path": r"C:\src\test.cpp"}, "line": 11}
        self.request("gotoTargets", arguments)
        target = messages(self.output)[-1]["body"]["targets"][0]["id"]
        self.adapter.frames = [{"ip": 0x101003, "bp": 0x300080}]
        self.adapter.array_refs[123] = ()
        self.request("goto", {"threadId": 6, "targetId": target})
        self.session.set_instruction.assert_called_once_with(6, self.session.registers.return_value, 0x101004)
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "goto")
        self.assertFalse(self.adapter.frames or self.adapter.array_refs or self.adapter.goto_targets)
        self.request("goto", {"threadId": 6, "targetId": target})
        self.assertFalse(messages(self.output)[-1]["success"])
        self.assertEqual(self.session.set_instruction.call_count, 1)

    def test_set_next_statement_rejects_stack_changes_calls_and_middle_of_instruction(self):
        for body in (b"\x50\x90", b"\x83\xc4\x04", b"\xe8\x00\x00\x00\x00",
                     b"\xeb\x00", b"\xbc\x01\x00\x00\x00", b"\x89\xe5"):
            with self.subTest(body=body):
                self.setUp()
                self.setup_goto(body)
                self.image.resolve.return_value = 0x101003 + len(body)
                self.request("gotoTargets", {"source": {"path": r"C:\src\test.cpp"}, "line": 11})
                self.assertFalse(messages(self.output)[-1]["success"])
                self.session.set_instruction.assert_not_called()
        self.setUp()
        self.setup_goto(b"\xb8\x01\x00\x00\x00")
        self.request("gotoTargets", {"source": {"path": r"C:\src\test.cpp"}, "line": 11})
        self.assertFalse(messages(self.output)[-1]["success"])

    def test_set_next_statement_requires_opt_in_and_rejects_changed_context_or_code(self):
        self.setup_goto()
        arguments = {"source": {"path": r"C:\src\test.cpp"}, "line": 11}
        self.adapter.set_next_statement = False
        self.request("gotoTargets", arguments)
        self.assertIn("enableSetNextStatement", messages(self.output)[-1]["message"])
        self.adapter.set_next_statement = True
        self.request("gotoTargets", arguments)
        target = messages(self.output)[-1]["body"]["targets"][0]["id"]
        self.session.registers.return_value["eax"] = 42
        self.request("goto", {"threadId": 6, "targetId": target})
        self.assertIn("context changed", messages(self.output)[-1]["message"])
        self.session.set_instruction.assert_not_called()
        self.session.read_checked.side_effect = None
        self.session.read_checked.return_value = b"\xcc\xcc"
        self.request("gotoTargets", arguments)
        self.assertIn("differs", messages(self.output)[-1]["message"])

    def test_set_next_statement_uncertain_write_blocks_further_requests(self):
        self.setup_goto()
        self.request("gotoTargets", {"source": {"path": r"C:\src\test.cpp"}, "line": 11})
        target = messages(self.output)[-1]["body"]["targets"][0]["id"]
        self.session.set_instruction.side_effect = RuntimeError("register verification failed")
        self.request("goto", {"threadId": 6, "targetId": target})
        self.assertTrue(self.adapter.state_unconfirmed)
        self.request("threads")
        self.assertIn("unconfirmed", messages(self.output)[-1]["message"])

    def test_ineligible_symbol_image_is_rejected_before_download(self):
        self.request("initialize")
        with patch.object(ets_dap.debug, "Image", return_value=self.image), \
                patch.object(ets_dap.debug, "image_samples",
                             side_effect=ValueError("Need four distinct non-overlapping CodeView procedure samples")), \
                patch.object(ets_dap.debug, "Session") as session:
            self.request("launch", {"mode": "boundedDebug", "download": True,
                                   "confirmDownload": True, "image": "ineligible.exe"})
        self.assertIn("CodeView procedure samples", messages(self.output)[-1]["message"])
        session.assert_not_called()

    def test_launch_no_download_and_attach_never_imply_reset(self):
        self.request("initialize")
        with patch.object(ets_dap.debug, "Image", return_value=self.image), \
                patch.object(ets_dap.debug, "Session", return_value=self.session) as session, \
                patch.object(ets_dap.debug, "verify_image"):
            self.request("launch", {"mode": "boundedDebug", "download": False, "port": "COM3"})
        session.assert_called_once_with("COM3")
        self.assertTrue(next(item for item in messages(self.output)
                             if item.get("command") == "launch")["success"])
        separate = ets_dap.Adapter(io.BytesIO())
        with self.assertRaisesRegex(ValueError, "Attach never downloads"):
            separate.attach({"mode": "boundedDebug", "download": True, "confirmDownload": True})

    def test_fast_download_is_explicit_and_never_claims_full_verification(self):
        self.request("initialize")
        with patch.object(ets_dap.debug, "Image", return_value=self.image), \
                patch.object(ets_dap.debug, "image_samples"), \
                patch.object(ets_dap.debug, "Session", return_value=self.session) as session, \
                patch.object(ets_dap.debug, "verify_image"):
            self.request("launch", {"mode": "boundedDebug", "download": True,
                                   "confirmDownload": True, "image": "new.exe",
                                   "downloadVerification": "transport"})
        session.assert_called_once_with("COM4", download_image=self.image,
                                        download_verification="transport")
        output = "".join(m.get("body", {}).get("output", "") for m in messages(self.output))
        self.assertIn("bulk RAM unverified", output)
        self.assertNotIn("Verified download;", output)
        with self.assertRaisesRegex(ValueError, "downloadVerification"):
            ets_dap.Adapter(io.BytesIO()).attach({"mode": "boundedDebug",
                                                  "downloadVerification": "transport"})

    def test_empty_startup_requires_explicit_bounded_opt_in(self):
        separate = ets_dap.Adapter(io.BytesIO())
        for options in ({"mode": "inspectStopped", "emptyStartup": True},
                        {"mode": "boundedDebug", "emptyStartup": "yes"}):
            with self.subTest(options=options), self.assertRaisesRegex(ValueError, "emptyStartup"):
                separate.attach(options)
        with patch.object(ets_dap.debug, "Image", return_value=self.image), \
                patch.object(ets_dap.debug, "Session", return_value=self.session) as session, \
                patch.object(ets_dap.debug, "verify_image"):
            separate.attach({"mode": "boundedDebug", "port": "COM4", "emptyStartup": True})
        session.assert_called_once_with("COM4", empty_startup=True)

    def test_continue_until_pause_requires_bounded_opt_in(self):
        for options in ({"mode": "inspectStopped", "continueUntilPause": True},
                        {"mode": "boundedDebug", "continueUntilPause": "yes"}):
            with self.subTest(options=options), self.assertRaisesRegex(ValueError, "continueUntilPause"):
                self.adapter.attach(options)
        with patch.object(ets_dap.debug, "Image", return_value=self.image), \
                patch.object(ets_dap.debug, "Session", return_value=self.session), \
                patch.object(ets_dap.debug, "verify_image"):
            self.adapter.attach({"mode": "boundedDebug", "continueUntilPause": True})
        self.assertTrue(self.adapter.continue_until_pause)

    def request(self, command, arguments=None, seq=1, wait=True):
        result = self.adapter.handle({"seq": seq, "type": "request", "command": command,
                                      "arguments": arguments or {}})
        worker = self.adapter.worker
        if wait and worker is not None:
            worker.join(timeout=10)
            self.assertFalse(worker.is_alive(), "Execution worker did not finish")
        restart = self.adapter.restart_worker
        if wait and restart is not None:
            restart.join(timeout=10)
            self.assertFalse(restart.is_alive(), "Restart worker did not finish")
        return result

    def attach(self, mode="inspectStopped"):
        self.request("initialize")
        with patch.object(ets_dap.debug, "Image", return_value=self.image), \
                patch.object(ets_dap.debug, "Session", return_value=self.session), \
                patch.object(ets_dap.debug, "verify_image"):
            self.request("attach", {"mode": mode, "image": "test.exe"})

    def setup_writes(self):
        self.attach("boundedDebug")
        self.adapter.memory_writes = True
        self.adapter.write_ranges = [(0x300000, 0x300100)]
        self.image.base = 0x100000
        self.image.sections = [(0x1000, 0x100, 0, 0x100, b".text")]
        self.image.section_flags = [0x20000000]
        self.session.registers.return_value = dict.fromkeys(ets_dap.debug.REG_NAMES, 0)
        self.session.registers.return_value.update({
            "event": 1, "cs": 0x18, "eip": 0x101020, "ebp": 0x300080,
            "esp": 0x300000, "ss": 0x20, "protected": 1, "eflags": 0})

    def test_write_refused_by_default_and_in_inspection(self):
        self.attach()
        self.request("writeMemory", {"memoryReference": "0x300000", "data": "AQ=="})
        self.assertFalse(messages(self.output)[-1]["success"])
        self.session.write.assert_not_called()
        adapter = ets_dap.Adapter(io.BytesIO())
        with self.assertRaisesRegex(ValueError, "inspectStopped"):
            adapter.attach({"mode": "inspectStopped", "enableMemoryWrites": True})
        for config in ({"enableMemoryWrites": 1},
                       {"memoryWriteRanges": [{"start": "0x1000", "end": "0x1000"}]},
                       {"memoryWriteRanges": [{"start": "0x1000", "end": "0x100000000"}]},
                       {"memoryWriteRanges": [{"start": "0x1000", "end": "0x2000", "extra": 1}]}):
            with self.subTest(config=config), self.assertRaises(ValueError):
                adapter.attach(dict(mode="boundedDebug", **config))

    def test_raw_write_validation_and_success(self):
        self.setup_writes()
        self.adapter.write_ranges.append((0x101000, 0x101100))
        for args in (
                {"memoryReference": "0x3000ff", "data": "AQI="},
                {"memoryReference": "0xffffffff", "offset": 1, "data": "AQ=="},
                {"memoryReference": "0x1001010", "offset": -0xFF0000, "data": "AQ=="},
                {"memoryReference": "0x1010ff", "data": "AQI="},
                {"memoryReference": "0x300000", "data": "%%%"},
                {"memoryReference": "0x300000", "data": ""},
                {"memoryReference": "0x300000", "data": "AQ==", "allowPartial": True}):
            self.request("writeMemory", args)
            self.assertFalse(messages(self.output)[-1]["success"], args)
        self.session.write.assert_not_called()
        self.request("writeMemory", {"memoryReference": "0x2fffff", "offset": 1, "data": "AQI="})
        self.assertEqual(messages(self.output)[-1]["body"]["bytesWritten"], 2)
        self.session.write.assert_called_once()
        self.assertEqual(self.session.write.call_args.args[2:], (0x300000, b"\x01\x02"))

    def test_write_invalidation_requires_client_support_and_success(self):
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                self.setUp()
                self.setup_writes()
                self.adapter.supports_invalidated_event = enabled
                self.request("writeMemory", {"memoryReference": "0x300000", "data": "AQ=="})
                emitted = messages(self.output)
                response = next(item for item in reversed(emitted) if item.get("command") == "writeMemory")
                self.assertTrue(response["success"])
                invalidations = [item for item in emitted if item.get("event") == "invalidated"]
                self.assertEqual(len(invalidations), int(enabled))
                if enabled:
                    self.assertEqual(invalidations[0]["body"],
                                     {"areas": ["stacks", "variables"], "threadId": 6})
                    self.assertGreater(invalidations[0]["seq"], response["seq"])
                self.request("writeMemory", {"memoryReference": "0x101000", "data": "AQ=="})
                self.assertEqual(len([item for item in messages(self.output)
                                      if item.get("event") == "invalidated"]), int(enabled))

    def test_set_variable_notifies_client_after_success(self):
        self.setup_writes()
        self.adapter.supports_invalidated_event = True
        reference = self.prepare_variable_scope()
        local = {"name": "count", "address": "0x00300020", "value": 0,
                 "type_info": {"name": "int", "kind": "scalar", "size": 4, "signed": True}}
        with patch.object(ets_dap.debug, "local_values", return_value={"values": [local]}):
            self.request("setVariable", {"variablesReference": reference, "name": "count", "value": "1"})
        response, event = messages(self.output)[-2:]
        self.assertTrue(response["success"])
        self.assertEqual(event["event"], "invalidated")
        self.assertEqual(event["body"]["areas"], ["stacks", "variables"])

    def test_initialize_validates_invalidation_capability(self):
        self.request("initialize", {"supportsInvalidatedEvent": "yes"})
        self.assertFalse(messages(self.output)[-1]["success"])
        self.request("initialize", {"supportsInvalidatedEvent": True})
        self.assertTrue(messages(self.output)[-1]["success"])
        self.assertTrue(self.adapter.supports_invalidated_event)

    def test_code_overlap_and_pending_journal_refuse_before_write(self):
        self.setup_writes()
        self.adapter.write_ranges.append((0x100f00, 0x101200))
        self.request("writeMemory", {"memoryReference": "0x100fff", "data": "AQI="})
        self.assertIn("executable", messages(self.output)[-1]["message"])
        with patch.object(ets_dap.debug, "ROOT") as root:
            (root / "EtsPendingBreakpoint.bin").exists.return_value = True
            self.request("writeMemory", {"memoryReference": "0x300000", "data": "AQ=="})
        self.assertIn("journal", messages(self.output)[-1]["message"])
        self.session.write.assert_not_called()

    def test_write_failure_or_context_change_blocks_further_operations(self):
        for failure in ("write", "context"):
            with self.subTest(failure=failure):
                self.setUp()
                self.setup_writes()
                if failure == "write":
                    self.session.write.side_effect = RuntimeError("readback mismatch")
                else:
                    self.session.command.return_value = "7 7"
                self.request("writeMemory", {"memoryReference": "0x300000", "data": "AQ=="})
                self.assertIn("unconfirmed", messages(self.output)[-1]["message"])
                self.assertTrue(self.adapter.state_unconfirmed)
                self.request("threads")
                self.assertIn("unconfirmed", messages(self.output)[-1]["message"])
                self.request("setExceptionBreakpoints", {"filters": []})
                self.assertIn("unconfirmed", messages(self.output)[-1]["message"])
                if failure == "context":
                    self.session.write.assert_not_called()

    def test_set_variable_scalar_scope_const_and_stale_frame(self):
        self.setup_writes()
        context = self.adapter.write_context()
        self.adapter.frames = [{"ip": context["eip"], "bp": context["ebp"], "index": 0}]
        self.adapter.frame_context = context
        self.adapter.frame_ids[1] = 1
        self.request("scopes", {"frameId": 1})
        reference = messages(self.output)[-1]["body"]["scopes"][0]["variablesReference"]
        local = {"name": "count", "address": "0x00300020", "value": 0,
                 "type_info": {"name": "short", "kind": "scalar", "size": 2, "signed": True}}
        with patch.object(ets_dap.debug, "local_values", return_value={"values": [local]}):
            for value in ("32768", "-32769", "1.5", "1+2"):
                self.request("setVariable", {"variablesReference": reference, "name": "count", "value": value})
                self.assertFalse(messages(self.output)[-1]["success"])
            local["type_info"]["modifiers"] = 1
            self.request("setVariable", {"variablesReference": reference, "name": "count", "value": "3"})
            self.assertFalse(messages(self.output)[-1]["success"])
            local["type_info"]["modifiers"] = 0
            local["unavailable"] = "Out of lexical scope"
            self.request("setVariable", {"variablesReference": reference, "name": "count", "value": "3"})
            self.assertFalse(messages(self.output)[-1]["success"])
            del local["unavailable"]
            self.session.write.assert_not_called()
            self.request("setVariable", {"variablesReference": reference, "name": "count", "value": "-0x8000"})
            self.assertEqual(messages(self.output)[-1]["body"]["value"], "-32768")
            self.assertEqual(self.session.write.call_args.args[2:], (0x300020, b"\x00\x80"))
        self.assertFalse(self.adapter.frames)
        self.session.write.reset_mock()
        self.request("setVariable", {"variablesReference": reference, "name": "count", "value": "1"})
        self.session.write.assert_not_called()

    def test_set_variable_detects_changed_frame_before_write(self):
        self.setup_writes()
        self.adapter.frames = [{"ip": 0x101020, "bp": 0x300080, "index": 0}]
        self.adapter.frame_context = self.adapter.write_context()
        self.adapter.frame_ids[1] = 1
        self.request("scopes", {"frameId": 1})
        reference = messages(self.output)[-1]["body"]["scopes"][0]["variablesReference"]
        self.session.registers.return_value["eax"] += 1
        self.request("setVariable", {"variablesReference": reference, "name": "count", "value": "1"})
        self.assertIn("unconfirmed", messages(self.output)[-1]["message"])
        self.assertTrue(self.adapter.state_unconfirmed)
        self.session.write.assert_not_called()

    def test_set_variable_rechecks_context_before_native_write(self):
        self.setup_writes()
        reference = self.prepare_variable_scope()
        self.session.command.reset_mock()
        self.session.command.side_effect = ["6 6", "7 7"]
        local = {"name": "count", "address": "0x00300020", "value": 0,
                 "type_info": {"name": "int", "kind": "scalar", "size": 4,
                               "signed": True}}
        with patch.object(ets_dap.debug, "local_values", return_value={"values": [local]}):
            self.request("setVariable", {"variablesReference": reference,
                                         "name": "count", "value": "1"})
        self.assertIn("unconfirmed", messages(self.output)[-1]["message"])
        self.assertTrue(self.adapter.state_unconfirmed)
        self.session.write.assert_not_called()

    def prepare_variable_scope(self):
        context = self.adapter.write_context()
        self.adapter.frames = [{"ip": context["eip"], "bp": context["ebp"], "index": 0}]
        self.adapter.frame_context = context
        self.adapter.frame_ids[1] = 1
        self.request("scopes", {"frameId": 1})
        return messages(self.output)[-1]["body"]["scopes"][0]["variablesReference"]

    def test_set_variable_writes_fixed_array_integer_element(self):
        self.setup_writes()
        reference = self.prepare_variable_scope()
        local = {"name": "values", "type": 42, "address": "0x00300020",
                 "unavailable": "Aggregate/unsupported type; no speculative evaluation",
                 "type_info": {"name": "int[3]", "kind": "aggregate", "size": 12,
                               "element": 43}}
        element_type = {"name": "int", "kind": "scalar", "size": 4,
                        "signed": True}
        with patch.object(ets_dap.debug, "local_values", return_value={"values": [local]}):
            self.image.type_info.return_value = element_type
            self.request("variables", {"variablesReference": reference})
            array_reference = messages(self.output)[-1]["body"]["variables"][0]["variablesReference"]
            self.request("setVariable", {"variablesReference": array_reference,
                                         "name": "[2]", "value": "-7"})
        result = messages(self.output)[-1]
        self.assertTrue(result["success"], result)
        self.assertEqual(result["body"]["value"], "-7")
        self.assertEqual(self.session.write.call_args.args[2:], (0x300028, b"\xf9\xff\xff\xff"))

    def test_set_variable_writes_direct_struct_bool_member(self):
        self.setup_writes()
        reference = self.prepare_variable_scope()
        integer = {"name": "unsigned int", "kind": "scalar", "size": 4,
                   "signed": False}
        boolean = {"name": "bool", "kind": "scalar", "size": 1,
                   "signed": False}
        fields = [
            {"name": "count", "offset": 0, "type_info": integer},
            {"name": "enabled", "offset": 4, "type_info": boolean},
        ]
        local = {"name": "state", "type": 52, "address": "0x00300020",
                 "unavailable": "Aggregate/unsupported type; no speculative evaluation",
                 "type_info": {"name": "State", "kind": "aggregate", "size": 8,
                               "field_count": 2, "field_list": 53}}
        with patch.object(ets_dap.debug, "local_values", return_value={"values": [local]}):
            self.image.struct_fields.return_value = fields
            self.request("variables", {"variablesReference": reference})
            struct_reference = messages(self.output)[-1]["body"]["variables"][0]["variablesReference"]
            self.request("setVariable", {"variablesReference": struct_reference,
                                         "name": "enabled", "value": "2"})
            self.assertIn("out of range", messages(self.output)[-1]["message"])
            self.session.write.assert_not_called()
            self.request("setVariable", {"variablesReference": struct_reference,
                                         "name": "enabled", "value": "1"})
            self.assertTrue(messages(self.output)[-1]["success"])
            self.assertEqual(self.session.write.call_args.args[2:], (0x300024, b"\x01"))

    def test_set_variable_preserves_wchar_support(self):
        self.setup_writes()
        reference = self.prepare_variable_scope()
        local = {"name": "letter", "address": "0x00300020", "value": 0,
                 "type_info": {"name": "wchar_t", "kind": "scalar", "size": 2, "signed": False}}
        with patch.object(ets_dap.debug, "local_values", return_value={"values": [local]}):
            self.request("setVariable", {"variablesReference": reference, "name": "letter", "value": "65"})
        self.assertTrue(messages(self.output)[-1]["success"])
        self.assertEqual(self.session.write.call_args.args[2:], (0x300020, b"\x41\x00"))

    def test_set_variable_uses_real_nb11_struct_layout(self):
        self.setup_writes()
        self.adapter.image = ets_dap.debug.Image(ets_dap.debug.DEFAULT_IMAGE)
        proc = next(p for p in self.adapter.image.procedures
                    if p["name"] == "CFile::Open" and any(v["name"] == "sa" for v in p["locals"]))
        self.session.registers.return_value.update({
            "eip": proc["address"] + proc["debug_start"], "esp": 0x480000, "ebp": 0x480100})
        self.session.read.side_effect = lambda selector, address, count: bytes(count)
        reference = self.prepare_variable_scope()
        self.request("variables", {"variablesReference": reference})
        structure = next(item for item in messages(self.output)[-1]["body"]["variables"]
                         if item["name"] == "sa")
        self.assertGreater(structure["variablesReference"], 0)
        self.request("setVariable", {"variablesReference": structure["variablesReference"],
                                     "name": "nLength", "value": "12"})
        response = messages(self.output)[-1]
        self.assertTrue(response["success"], response)
        self.assertEqual(self.session.write.call_args.args[2:], (0x4800F4, b"\x0c\x00\x00\x00"))

    def test_set_variable_rejects_const_or_volatile_array_types(self):
        self.setup_writes()
        reference = self.prepare_variable_scope()
        local = {"name": "values", "type": 42, "address": "0x00300020",
                 "unavailable": "Aggregate/unsupported type; no speculative evaluation",
                 "type_info": {"name": "int[2]", "kind": "aggregate", "size": 8,
                               "element": 43}}
        for qualifiers in ({"modifiers": 1}, {"modifiers": 2}, {"modifiers": 0x80}):
            with self.subTest(qualifiers=qualifiers):
                self.adapter.array_refs.clear()
                element_type = dict(name="int", kind="scalar", size=4, signed=True,
                                    **qualifiers)
                with patch.object(ets_dap.debug, "local_values", return_value={"values": [local]}):
                    self.image.type_info.return_value = element_type
                    self.request("variables", {"variablesReference": reference})
                    array_reference = messages(self.output)[-1]["body"]["variables"][0]["variablesReference"]
                    self.request("setVariable", {"variablesReference": array_reference,
                                                 "name": "[0]", "value": "1"})
                self.assertFalse(messages(self.output)[-1]["success"])
                self.session.write.assert_not_called()
        local["type_info"]["modifiers"] = 1
        with patch.object(ets_dap.debug, "local_values", return_value={"values": [local]}):
            self.image.type_info.return_value = {"name": "int", "kind": "scalar",
                                                 "size": 4, "signed": True}
            self.request("variables", {"variablesReference": reference})
            array_reference = messages(self.output)[-1]["body"]["variables"][0]["variablesReference"]
            self.request("setVariable", {"variablesReference": array_reference,
                                         "name": "[0]", "value": "1"})
        self.assertFalse(messages(self.output)[-1]["success"])
        self.session.write.assert_not_called()

    def test_set_variable_rejects_const_containing_struct_and_caller_frame(self):
        self.setup_writes()
        reference = self.prepare_variable_scope()
        local = {"name": "state", "type": 52, "address": "0x00300020",
                 "unavailable": "Aggregate/unsupported type; no speculative evaluation",
                 "type_info": {"name": "State", "kind": "aggregate", "size": 8,
                               "field_count": 2, "field_list": 53}}
        fields = [
            {"name": "count", "offset": 0,
             "type_info": {"name": "int", "kind": "scalar", "size": 4,
                           "signed": True}},
            {"name": "constant", "offset": 4,
             "type_info": {"name": "const int", "kind": "scalar", "size": 4,
                           "signed": True, "modifiers": 1}},
        ]
        with patch.object(ets_dap.debug, "local_values", return_value={"values": [local]}):
            self.image.struct_fields.return_value = fields
            self.request("variables", {"variablesReference": reference})
            struct_reference = messages(self.output)[-1]["body"]["variables"][0]["variablesReference"]
            self.request("setVariable", {"variablesReference": struct_reference,
                                         "name": "count", "value": "1"})
            self.assertFalse(messages(self.output)[-1]["success"])
            self.adapter.frames.append({"ip": 0x101010, "bp": 0x300040, "index": 1})
            descriptor = (2, 0, local["name"], local["type"], local["address"],
                          local["type_info"]["size"])
            caller_reference = self.adapter.next_variable_ref
            self.adapter.next_variable_ref += 1
            self.adapter.struct_refs[caller_reference] = descriptor
            self.request("setVariable", {"variablesReference": caller_reference,
                                         "name": "count", "value": "1"})
        self.assertFalse(messages(self.output)[-1]["success"])
        self.session.write.assert_not_called()

    def test_set_variable_rejects_stale_child_reference_and_index(self):
        self.setup_writes()
        reference = self.prepare_variable_scope()
        local = {"name": "values", "type": 42, "address": "0x00300020",
                 "unavailable": "Aggregate/unsupported type; no speculative evaluation",
                 "type_info": {"name": "int[2]", "kind": "aggregate", "size": 8,
                               "element": 43}}
        with patch.object(ets_dap.debug, "local_values", return_value={"values": [local]}):
            self.image.type_info.return_value = {"name": "int", "kind": "scalar",
                                                 "size": 4, "signed": True}
            self.request("variables", {"variablesReference": reference})
            array_reference = messages(self.output)[-1]["body"]["variables"][0]["variablesReference"]
            local["address"] = "0x00300024"
            self.request("setVariable", {"variablesReference": array_reference,
                                         "name": "[0]", "value": "1"})
            self.assertFalse(messages(self.output)[-1]["success"])
            local["address"] = "0x00300020"
            self.request("setVariable", {"variablesReference": array_reference,
                                         "name": "[2]", "value": "1"})
        self.assertFalse(messages(self.output)[-1]["success"])
        self.session.write.assert_not_called()

    def test_stack_trace_preserves_array_reference_when_frame_is_unchanged(self):
        self.setup_writes()
        reference = self.prepare_variable_scope()
        local = {"name": "values", "type": 42, "address": "0x00300020",
                 "unavailable": "Aggregate/unsupported type; no speculative evaluation",
                 "type_info": {"name": "int[2]", "kind": "aggregate", "size": 8,
                               "element": 43}}
        trace = {"frames": [{"index": 0, "ip": 0x101020, "bp": 0x300080,
                             "location": {"address": "0x00101020", "function": "worker"}}]}
        with patch.object(ets_dap.debug, "local_values", return_value={"values": [local]}), \
                patch.object(ets_dap.debug, "backtrace", return_value=trace):
            self.image.type_info.return_value = {"name": "int", "kind": "scalar",
                                                 "size": 4, "signed": True}
            self.request("variables", {"variablesReference": reference})
            array_reference = messages(self.output)[-1]["body"]["variables"][0]["variablesReference"]
            self.request("stackTrace", {"threadId": 6})
            self.request("setVariable", {"variablesReference": array_reference,
                                         "name": "[0]", "value": "1"})
        self.assertTrue(messages(self.output)[-1]["success"])
        self.assertEqual(self.session.write.call_args.args[2:], (0x300020, b"\x01\x00\x00\x00"))

    def test_write_enabled_stack_refresh_preserves_unchanged_frame_and_scope(self):
        self.setup_writes()
        frame = {"index": 0, "bp": 0x300080, "ip": 0x101020,
                 "location": {"address": "0x101020"}}
        with patch.object(ets_dap.debug, "backtrace", return_value={"frames": [frame]}):
            self.request("stackTrace", {"threadId": 6})
            old_frame = messages(self.output)[-1]["body"]["stackFrames"][0]["id"]
            self.request("scopes", {"frameId": old_frame})
            old_scope = messages(self.output)[-1]["body"]["scopes"][0]["variablesReference"]
            self.request("stackTrace", {"threadId": 6})
            new_frame = messages(self.output)[-1]["body"]["stackFrames"][0]["id"]
        self.assertEqual(old_frame, new_frame)
        self.request("scopes", {"frameId": old_frame})
        self.assertTrue(messages(self.output)[-1]["success"])
        local = {"name": "count", "address": "0x00300020", "value": 0,
                 "type_info": {"name": "int", "kind": "scalar", "size": 4, "signed": True}}
        with patch.object(ets_dap.debug, "local_values", return_value={"values": [local]}):
            self.request("setVariable", {"variablesReference": old_scope, "name": "count", "value": "1"})
        self.assertTrue(messages(self.output)[-1]["success"])
        self.request("scopes", {"frameId": old_frame})
        self.assertFalse(messages(self.output)[-1]["success"])
        self.session.write.reset_mock()
        self.request("setVariable", {"variablesReference": old_scope, "name": "count", "value": "1"})
        self.assertFalse(messages(self.output)[-1]["success"])
        self.session.write.assert_not_called()

    def test_changed_stack_chain_invalidates_previous_references(self):
        self.setup_writes()
        frame = {"index": 0, "bp": 0x300080, "ip": 0x101020,
                 "location": {"address": "0x101020"}}
        caller = {"index": 1, "bp": 0x300100, "ip": 0x101030,
                  "location": {"address": "0x101030"}}
        with patch.object(ets_dap.debug, "backtrace", side_effect=[
                {"frames": [frame]}, {"frames": [frame, caller]}]):
            self.request("stackTrace", {"threadId": 6})
            old_frame = messages(self.output)[-1]["body"]["stackFrames"][0]["id"]
            self.request("scopes", {"frameId": old_frame})
            old_scope = messages(self.output)[-1]["body"]["scopes"][0]["variablesReference"]
            self.request("stackTrace", {"threadId": 6})
            self.assertNotEqual(old_frame, messages(self.output)[-1]["body"]["stackFrames"][0]["id"])
        self.request("setVariable", {"variablesReference": old_scope, "name": "count", "value": "1"})
        self.assertFalse(messages(self.output)[-1]["success"])
        self.session.write.assert_not_called()

    def test_attach_inspection_and_disconnect(self):
        self.attach()
        self.request("setBreakpoints", {"source": {"path": r"C:\2KLA\Sram.cpp"},
                                        "breakpoints": [{"line": 409}]})
        self.request("configurationDone")
        self.request("threads")
        self.assertFalse(self.request("disconnect"))
        output = messages(self.output)
        self.assertEqual([m.get("event") for m in output if m["type"] == "event"],
                         ["initialized", "output", "stopped", "terminated"])
        self.assertFalse(output[4]["body"]["breakpoints"][0]["verified"])
        self.assertEqual(output[7]["body"]["threads"][0]["id"], 6)
        self.session.close.assert_called_once()

    def test_stack_locals_and_source(self):
        self.attach()
        trace = {"frames": [
            {"index": 0, "ip": 0x2C21A1, "location": {
                "address": "0x002C21A1", "function": "CSRam::ShramRead",
                "source_candidates": [{"file": r"C:\2KLA\Sram.cpp", "line": 409}]}},
            {"index": 1, "ip": 0x300000, "location": {"address": "0x00300000"}},
        ], "stopped": "End/non-EBP frame"}
        values = {"values": [
            {"name": "this", "value": "0x00461100", "type_info": {"name": "CSRam *", "kind": "pointer"}},
            {"name": "other", "unavailable": "Out of lexical scope"},
        ]}
        with patch.object(ets_dap.debug, "backtrace", return_value=trace), \
                patch.object(ets_dap.debug, "local_values", return_value=values):
            self.request("stackTrace", {"threadId": 6})
            self.request("scopes", {"frameId": 1})
            self.request("variables", {"variablesReference": 1})
            self.request("scopes", {"frameId": 2})
        output = [item for item in messages(self.output)
                  if item["type"] != "event" or item["event"] != "output"
                  or not item["body"]["output"].startswith("Stack walk stopped:")]
        stack = output[4]["body"]["stackFrames"]
        self.assertEqual(stack[0]["line"], 409)
        self.assertEqual(stack[0]["source"]["path"], r"C:\2KLA\Sram.cpp")
        self.assertNotIn("source", stack[1])
        variables = output[6]["body"]["variables"]
        self.assertEqual(variables[0]["value"], "0x00461100")
        self.assertEqual(variables[0]["memoryReference"], "0x00461100")
        self.assertEqual(variables[1]["value"], "<Out of lexical scope>")
        self.assertEqual(output[7]["body"]["scopes"][0]["variablesReference"], 4)

    def test_stack_trace_reports_truncation_without_a_synthetic_frame(self):
        self.attach()
        frame = {"index": 0, "ip": 0x351CD0, "bp": 0x480100,
                 "location": {"address": "0x00351CD0"}}
        with patch.object(ets_dap.debug, "backtrace", return_value={
                "frames": [frame], "stopped": "No CodeView procedure for this instruction"}):
            self.request("stackTrace", {"threadId": 6})
        output = messages(self.output)
        self.assertIn("Stack walk stopped: No CodeView", output[-2]["body"]["output"])
        self.assertEqual(len(output[-1]["body"]["stackFrames"]), 1)
        self.assertEqual(output[-1]["body"]["totalFrames"], 1)

    def test_source_file_map_stack_and_real_image_breakpoint_round_trip(self):
        image = ets_dap.debug.Image(ets_dap.debug.DEFAULT_IMAGE)
        self.request("initialize")
        with patch.object(ets_dap.debug, "Image", return_value=image), \
                patch.object(ets_dap.debug, "Session", return_value=self.session), \
                patch.object(ets_dap.debug, "verify_image"):
            self.request("attach", {"mode": "boundedDebug", "sourceFileMap": {
                r"C:\2KLA\GUI": r"D:\checkout"}})
        trace = {"frames": [{
            "index": 0, "ip": 0x2C1DD6,
            "location": image.location(0x2C1DD6),
        }]}
        with patch.object(ets_dap.debug, "backtrace", return_value=trace):
            self.request("stackTrace", {"threadId": 6})
        frame = messages(self.output)[-1]["body"]["stackFrames"][0]
        self.assertEqual(frame["source"]["path"], r"D:\checkout\Guisys\Sram.cpp")
        self.assertEqual(frame["line"], 153)
        self.request("setBreakpoints", {"source": frame["source"],
                                         "breakpoints": [{"line": 153}]})
        breakpoint = messages(self.output)[-1]["body"]["breakpoints"][0]
        self.assertTrue(breakpoint["verified"])
        self.assertEqual(breakpoint["instructionReference"], "0x002C1DD6")

    def test_source_file_map_validation_precedes_session_open(self):
        self.request("initialize")
        invalid = [
            [],
            {"relative": r"C:\checkout"},
            {r"\rooted": r"C:\checkout"},
            {r"C:\original": r"D:\one", r"C:\original\nested": r"D:\two"},
            {r"C:\one": r"D:\checkout", r"C:\two": r"D:\checkout\nested"},
            {r"C:\one": r"D:\Checkout", r"C:\two": r"d:\checkout"},
            {r"C:\one": None},
        ]
        with patch.object(ets_dap.debug, "Session") as session:
            for value in invalid:
                self.request("attach", {"mode": "boundedDebug", "sourceFileMap": value})
                self.assertFalse(messages(self.output)[-1]["success"])
            session.assert_not_called()

    def test_source_file_map_rejects_mapped_and_unmapped_path_collision(self):
        self.attach("boundedDebug")
        self.adapter.source_map = ets_dap.source_mappings({r"C:\original": r"D:\checkout"})
        self.image.lines = [
            {"file": r"C:\original\a.cpp", "line": 12, "address": 0x401000},
            {"file": r"D:\checkout\a.cpp", "line": 12, "address": 0x402000},
        ]
        self.request("setBreakpoints", {"source": {"path": r"D:\checkout\a.cpp"},
                                         "breakpoints": [{"line": 12}]})
        breakpoint = messages(self.output)[-1]["body"]["breakpoints"][0]
        self.assertFalse(breakpoint["verified"])
        self.assertIn("2 addresses", breakpoint["message"])
        self.image.resolve.assert_not_called()

    def test_source_file_map_respects_path_boundaries_and_roots(self):
        mappings = ets_dap.source_mappings({r"C:\src": r"D:\checkout"})
        self.assertEqual(ets_dap.mapped_source_path(r"c:\SRC\part\a.cpp", mappings),
                         r"D:\checkout\part\a.cpp")
        self.assertEqual(ets_dap.mapped_source_path(r"C:\src2\a.cpp", mappings),
                         r"C:\src2\a.cpp")
        self.assertEqual(ets_dap.mapped_source_path(r"D:\checkout\part\a.cpp", mappings, True),
                         r"C:\src\part\a.cpp")
        root = ets_dap.source_mappings({"C:\\": r"\\server\share\checkout"})
        self.assertEqual(ets_dap.mapped_source_path(r"C:\part\a.cpp", root),
                         r"\\server\share\checkout\part\a.cpp")
        self.assertEqual(ets_dap.mapped_source_path(r"\\server\share\checkout\part\a.cpp",
                                                    root, True), r"C:\part\a.cpp")

    def test_registers_scope_shows_saved_context(self):
        self.attach()
        self.adapter.frames = [{"index": 0}]
        self.session.registers.return_value = {name: index for index, name in enumerate(ets_dap.debug.REG_NAMES)}
        self.request("scopes", {"frameId": 1})
        scopes = messages(self.output)[-1]["body"]["scopes"]
        self.assertEqual(scopes[1]["variablesReference"], 2)
        self.request("variables", {"variablesReference": 2})
        registers = messages(self.output)[-1]["body"]["variables"]
        self.assertEqual([v["name"] for v in registers], [name.upper() for name in ets_dap.debug.REG_NAMES])
        self.assertEqual(registers[4]["value"], "0x00000004")

    def test_real_array_locals_expand_with_paging_and_stale_reference_rejected(self):
        self.setup_bounded()
        self.adapter.image = ets_dap.debug.Image(ets_dap.debug.DEFAULT_IMAGE)
        self.adapter.frames = [{"index": 0}]
        self.session.registers.return_value = {
            "eip": 0x2C1DE0, "esp": 0x480000, "ebp": 0x480100, "ss": 0x20}

        def read(selector, address, count):
            self.assertEqual(selector, 0x20)
            if address == 0x4800F4 and count == 8:
                return struct.pack("<II", 0x1234, 0x5678)
            if address == 0x4800F4 and count == 4:
                return struct.pack("<I", 0x1234)
            self.assertEqual(count, 4)
            return bytes(count)
        self.session.read.side_effect = read
        self.request("variables", {"variablesReference": 1})
        local = next(v for v in messages(self.output)[-1]["body"]["variables"]
                     if v["name"] == "hHandles")
        self.assertEqual(local["value"], local["type"])
        self.assertEqual(local["indexedVariables"], 3)
        reference = local["variablesReference"]
        self.request("variables", {"variablesReference": reference, "start": 1,
                                   "count": 2, "filter": "indexed"})
        values = messages(self.output)[-1]["body"]["variables"]
        self.assertEqual([(v["name"], v["value"]) for v in values],
                         [("[1]", "0x00001234"), ("[2]", "0x00005678")])
        self.assertEqual(values[0]["memoryReference"], "0x00001234")
        self.request("evaluate", {"frameId": 1, "expression": "hHandles", "context": "watch"})
        watch_array = messages(self.output)[-1]["body"]
        self.assertEqual(watch_array["variablesReference"], reference)
        self.assertEqual(watch_array["indexedVariables"], 3)
        self.request("evaluate", {"frameId": 1, "expression": "hHandles[1]", "context": "watch"})
        evaluation = messages(self.output)[-1]["body"]
        self.assertIn("0x00001234", evaluation["result"])
        self.assertEqual(evaluation["result"], "0x00001234")
        self.assertEqual(evaluation["memoryReference"], "0x00001234")
        before = self.session.read.call_count
        self.request("evaluate", {"frameId": 1, "expression": "hHandles[3]"})
        self.assertIn("out of bounds", messages(self.output)[-1]["message"])
        self.assertEqual([call.args[2] for call in self.session.read.call_args_list[before:]], [4] * 4)
        self.request("variables", {"variablesReference": reference, "filter": "named"})
        self.assertEqual(messages(self.output)[-1]["body"]["variables"], [])
        self.request("variables", {"variablesReference": reference, "start": -1})
        self.assertFalse(messages(self.output)[-1]["success"])
        self.session.execute.return_value = {"watchdog_interrupted": False, "event": 1}
        self.request("stepIn", {"threadId": 6, "granularity": "instruction"})
        self.request("variables", {"variablesReference": reference})
        self.assertFalse(messages(self.output)[-1]["success"])

    def test_array_reference_rechecks_local_scope_and_frame(self):
        self.attach()
        self.adapter.image = ets_dap.debug.Image(ets_dap.debug.DEFAULT_IMAGE)
        self.adapter.frames = [{"index": 0}]
        self.session.registers.return_value = {
            "eip": 0x2C1DE0, "esp": 0x480000, "ebp": 0x480100, "ss": 0x20}
        self.session.read.return_value = b"\0" * 4
        self.request("variables", {"variablesReference": 1})
        reference = next(v for v in messages(self.output)[-1]["body"]["variables"]
                         if v["name"] == "hHandles")["variablesReference"]
        self.session.registers.return_value["esp"] = 0x4800FC
        self.request("variables", {"variablesReference": reference})
        self.assertFalse(messages(self.output)[-1]["success"])
        self.assertIn("no longer available", messages(self.output)[-1]["message"])

    def test_array_reads_are_chunked_and_element_count_bounded(self):
        self.attach()
        self.adapter.frames = [{"index": 0}]
        self.image.type_info.return_value = {"kind": "scalar", "name": "long long",
                                              "size": 8, "signed": True}
        self.session.registers.return_value = {"ss": 0x20}
        self.session.read.side_effect = lambda selector, address, count: bytes(count)
        local = {"name": "numbers", "type": 42, "address": "0x00480000",
                 "unavailable": "Aggregate/unsupported type; no speculative evaluation",
                 "type_info": {"name": "long long[]", "kind": "aggregate",
                               "size": 1024, "element": 43}}
        with patch.object(ets_dap.debug, "local_values", return_value={"values": [local]}):
            self.request("variables", {"variablesReference": 1})
            reference = messages(self.output)[-1]["body"]["variables"][0]["variablesReference"]
            self.request("variables", {"variablesReference": reference})
            values = messages(self.output)[-1]["body"]["variables"]
            self.assertEqual(len(values), 128)
            self.assertEqual(values[-1]["name"], "[127]")
            self.assertEqual([call.args[2] for call in self.session.read.call_args_list],
                             [400, 400, 224])
            local["type_info"]["size"] = 1032
            self.request("variables", {"variablesReference": 1})
            item = messages(self.output)[-1]["body"]["variables"][0]
            self.assertEqual(item["variablesReference"], 0)
            self.assertIn("unsupported", item["value"])

    def test_float_array_and_unsupported_aggregate_elements(self):
        self.attach()
        self.adapter.frames = [{"index": 0}]
        self.session.registers.return_value = {"ss": 0x20}
        self.session.read.return_value = struct.pack("<ff", 1.5, -2.0)
        local = {"name": "values", "type": 42, "address": "0x00480000",
                 "unavailable": "Aggregate/unsupported type; no speculative evaluation",
                 "type_info": {"name": "float[]", "kind": "aggregate",
                               "size": 8, "element": 43}}
        with patch.object(ets_dap.debug, "local_values", return_value={"values": [local]}):
            self.image.type_info.return_value = {"kind": "scalar", "name": "float",
                                                  "size": 4, "signed": "float"}
            self.request("variables", {"variablesReference": 1})
            reference = messages(self.output)[-1]["body"]["variables"][0]["variablesReference"]
            self.request("variables", {"variablesReference": reference})
            values = messages(self.output)[-1]["body"]["variables"]
            self.assertEqual([v["value"] for v in values], ["1.5", "-2.0"])
            self.image.type_info.return_value = {"kind": "aggregate", "name": "struct",
                                                  "size": 4}
            self.request("variables", {"variablesReference": 1})
            self.assertEqual(messages(self.output)[-1]["body"]["variables"][0]["variablesReference"], 0)

    def test_real_struct_locals_expand_bounded_members_and_invalidate_after_step(self):
        self.setup_bounded()
        self.adapter.image = ets_dap.debug.Image(ets_dap.debug.DEFAULT_IMAGE)
        self.adapter.frames = [{"index": 0}]
        proc = next(p for p in self.adapter.image.procedures
                    if p["name"] == "CFile::Open" and any(v["name"] == "sa" for v in p["locals"]))
        self.session.registers.return_value = {
            "eip": proc["address"] + proc["debug_start"],
            "esp": 0x480000, "ebp": 0x480100, "ss": 0x20}
        memory = {0x4800F4: 12, 0x4800F8: 0x1234, 0x4800FC: 0xFFFFFFFF}

        def read(selector, address, count):
            self.assertEqual(selector, 0x20)
            return memory.get(address, 0).to_bytes(count, "little")
        self.session.read.side_effect = read
        self.request("variables", {"variablesReference": 1})
        local = next(v for v in messages(self.output)[-1]["body"]["variables"] if v["name"] == "sa")
        self.assertEqual(local["value"], local["type"])
        self.assertEqual(local["namedVariables"], 3)
        reference = local["variablesReference"]
        self.session.read.reset_mock()
        self.request("variables", {"variablesReference": reference, "start": 1, "count": 2,
                                   "filter": "named"})
        values = messages(self.output)[-1]["body"]["variables"]
        self.assertEqual([(v["name"], v["value"]) for v in values],
                         [("lpSecurityDescriptor", "0x00001234"), ("bInheritHandle", "-1")])
        self.assertEqual(values[0]["memoryReference"], "0x00001234")
        self.assertNotIn((0x20, 0x1234, 4), [call.args for call in self.session.read.call_args_list])
        self.request("evaluate", {"frameId": 1, "expression": "sa", "context": "watch"})
        watch_struct = messages(self.output)[-1]["body"]
        self.assertEqual(watch_struct["variablesReference"], reference)
        self.assertEqual(watch_struct["namedVariables"], 3)
        self.request("evaluate", {"frameId": 1, "expression": "sa.lpSecurityDescriptor",
                                  "context": "watch"})
        watch = messages(self.output)[-1]["body"]
        self.assertEqual(watch["memoryReference"], "0x00001234")
        self.assertEqual(watch["result"], "0x00001234")
        self.request("evaluate", {"frameId": 1, "expression": "sa.missing", "context": "watch"})
        self.assertIn("member is unavailable", messages(self.output)[-1]["message"])
        self.request("variables", {"variablesReference": reference, "filter": "indexed"})
        self.assertEqual(messages(self.output)[-1]["body"]["variables"], [])
        self.request("variables", {"variablesReference": reference, "start": -1})
        self.assertFalse(messages(self.output)[-1]["success"])
        self.session.registers.return_value["esp"] = 0x4800F8
        self.session.read.reset_mock()
        self.request("variables", {"variablesReference": reference})
        self.assertIn("no longer available", messages(self.output)[-1]["message"])
        self.assertNotIn((0x20, 0x4800F4, 4), [call.args for call in self.session.read.call_args_list])
        self.session.registers.return_value["esp"] = 0x480000
        self.session.execute.return_value = {"watchdog_interrupted": False, "event": 1}
        self.request("stepIn", {"threadId": 6, "granularity": "instruction"})
        self.request("variables", {"variablesReference": reference})
        self.assertFalse(messages(self.output)[-1]["success"])

    def test_read_memory_flat_selector_and_limits(self):
        self.attach()
        self.session.read.return_value = b"\x01\xff"
        self.request("readMemory", {"memoryReference": "0x00461100", "offset": 4, "count": 2})
        self.session.read.assert_called_once_with(0x20, 0x461104, 2)
        self.assertEqual(messages(self.output)[-1]["body"], {"address": "0x00461104", "data": "Af8="})
        for memory, offset, count in (("bad", 0, 1), ("0x10", -17, 1), ("0xffffffff", 0, 1),
                                      ("0x100", 0, 65537), ("0x100", 0, -1), ("0x100", 0, True)):
            self.request("readMemory", {"memoryReference": memory, "offset": offset, "count": count})
            self.assertFalse(messages(self.output)[-1]["success"])
        self.session.read.assert_called_once()

    def test_read_memory_zero_byte_viewer_probe(self):
        self.attach()
        self.request("readMemory", {"memoryReference": "0x1000", "count": 0})
        result = messages(self.output)[-1]
        self.assertTrue(result["success"], result)
        self.assertEqual(result["body"], {"address": "0x00001000", "data": ""})
        self.session.read.assert_not_called()

    def test_read_memory_chunks_viewer_requests(self):
        self.attach()
        self.session.read.side_effect = lambda selector, address, size: bytes(
            (address + i) % 256 for i in range(size))
        for count in (401, 4096, 65536):
            with self.subTest(count=count):
                self.session.read.reset_mock()
                self.request("readMemory", {"memoryReference": "0x1000", "offset": 3, "count": count})
                result = messages(self.output)[-1]
                self.assertTrue(result["success"], result)
                self.assertEqual(result["body"]["address"], "0x00001003")
                self.assertEqual(base64.b64decode(result["body"]["data"]),
                                 bytes((0x1003 + i) % 256 for i in range(count)))
                self.assertEqual([call.args for call in self.session.read.call_args_list],
                                 [(0x20, 0x1003 + offset, min(400, count - offset))
                                  for offset in range(0, count, 400)])

    def test_read_memory_short_later_chunk_aborts(self):
        self.attach()
        self.session.read.side_effect = [b"\x00" * 400, b"\x00"]
        self.request("readMemory", {"memoryReference": "0x1000", "count": 801})
        result = messages(self.output)[-1]
        self.assertFalse(result["success"])
        self.assertIn("Short target memory", result["message"])
        self.assertNotIn("body", result)
        self.assertEqual([call.args for call in self.session.read.call_args_list],
                         [(0x20, 0x1000, 400), (0x20, 0x1190, 400)])

    def test_short_memory_response_is_error(self):
        self.attach()
        self.session.read.return_value = b"\x00"
        self.request("readMemory", {"memoryReference": "0x100", "count": 2})
        self.assertIn("Short target memory", messages(self.output)[-1]["message"])

    def test_evaluate_simple_pointer_local(self):
        self.attach()
        self.adapter.frames = [{"index": 0}]
        values = {"values": [
            {"name": "this", "unavailable": "Out of lexical scope"},
            {"name": "this", "value": "0x00461100",
             "type_info": {"name": "CSRam *", "kind": "pointer"}},
        ]}
        with patch.object(ets_dap.debug, "local_values", return_value=values):
            self.request("evaluate", {"frameId": 1, "expression": "this", "context": "hover"})
        response = messages(self.output)[-1]["body"]
        self.assertIn("0x00461100", response["result"])
        self.assertEqual(response["result"], "0x00461100")
        self.assertEqual(response["memoryReference"], "0x00461100")
        self.assertEqual(response["type"], "CSRam *")

    def test_hover_integer_displays_only_the_value(self):
        self.attach()
        self.adapter.frames = [{"index": 0}]
        values = {"values": [{"name": "i", "value": 2,
                               "type_info": {"name": "int", "kind": "scalar"}}]}
        with patch.object(ets_dap.debug, "local_values", return_value=values):
            self.request("evaluate", {"frameId": 1, "expression": "i", "context": "hover"})
        response = messages(self.output)[-1]["body"]
        self.assertEqual(response["result"], "2")
        self.assertEqual(response["type"], "int")

    def test_evaluate_address_of_real_local_without_stack_reads_or_writes(self):
        self.attach()
        self.adapter.image = ets_dap.debug.Image(ets_dap.debug.DEFAULT_IMAGE)
        self.adapter.frames = [{"index": 0}]
        self.session.registers.return_value = dict(eip=0x2C1DE0, ebp=0x480100,
                                                   esp=0x480000, ss=0x20)
        for expression, address in (("&this", "0x004800E4"),
                                    ("&hHandles", "0x004800F0"),
                                    ("&hHandles[0]", "0x004800F0"),
                                    ("&hHandles[2]", "0x004800F8")):
            self.request("evaluate", {"frameId": 1, "expression": expression})
            response = messages(self.output)[-1]
            self.assertTrue(response["success"], response)
            self.assertEqual(response["body"]["result"], address)
            self.assertEqual(response["body"]["memoryReference"], address)
        self.session.read.assert_not_called()
        self.session.write.assert_not_called()
        self.request("evaluate", {"frameId": 1, "expression": "&hHandles[3]"})
        self.assertIn("out of bounds", messages(self.output)[-1]["message"])
        for expression in ("&this[0]", "&hHandles.missing"):
            self.request("evaluate", {"frameId": 1, "expression": expression})
            self.assertFalse(messages(self.output)[-1]["success"])
        self.session.read.assert_not_called()
        self.session.registers.return_value["ss"] = 0x30
        self.request("evaluate", {"frameId": 1, "expression": "&hHandles[1]"})
        self.assertIn("flat stack selector", messages(self.output)[-1]["message"])
        self.session.registers.return_value["ss"] = 0x20
        self.session.registers.return_value["esp"] = 0x4800FC
        self.request("evaluate", {"frameId": 1, "expression": "&hHandles"})
        self.assertFalse(messages(self.output)[-1]["success"])

    def test_evaluate_address_of_real_struct_member_without_stack_reads(self):
        self.attach()
        self.adapter.image = ets_dap.debug.Image(ets_dap.debug.DEFAULT_IMAGE)
        self.adapter.frames = [{"index": 0}]
        proc = next(p for p in self.adapter.image.procedures
                    if p["name"] == "CFile::Open" and any(v["name"] == "sa" for v in p["locals"]))
        self.session.registers.return_value = {
            "eip": proc["address"] + proc["debug_start"],
            "esp": 0x480000, "ebp": 0x480100, "ss": 0x20}
        self.request("evaluate", {"frameId": 1, "expression": "&sa.lpSecurityDescriptor"})
        response = messages(self.output)[-1]
        self.assertTrue(response["success"], response)
        self.assertEqual(response["body"]["result"], "0x004800F8")
        self.assertEqual(response["body"]["memoryReference"], "0x004800F8")
        self.request("evaluate", {"frameId": 1, "expression": "&sa.missing"})
        self.assertIn("member is unavailable", messages(self.output)[-1]["message"])
        self.session.registers.return_value["esp"] = 0x4800F8
        self.request("evaluate", {"frameId": 1, "expression": "&sa.lpSecurityDescriptor"})
        self.assertFalse(messages(self.output)[-1]["success"])
        self.session.read.assert_not_called()
        self.session.write.assert_not_called()

    def test_evaluate_address_in_real_walked_caller(self):
        self.attach()
        self.adapter.image = ets_dap.debug.Image(ets_dap.debug.DEFAULT_IMAGE)
        self.session.registers.return_value = dict(eip=0x2C1DE0, ebp=0x480100,
                                                   esp=0x480000, ss=0x20)
        self.session.read.side_effect = lambda selector, address, count: {
            0x480100: struct.pack("<II", 0x480200, 0x2C21AB),
            0x480200: b"\0" * 8,
        }[address]
        self.request("stackTrace", {"threadId": 6})
        self.assertEqual(len(messages(self.output)[-1]["body"]["stackFrames"]), 2)
        self.session.read.reset_mock()
        self.request("evaluate", {"frameId": 2, "expression": "&this"})
        response = messages(self.output)[-1]
        self.assertTrue(response["success"], response)
        caller = self.adapter.image.procedure("CSRam::ShramRead")
        offset = next(local["offset"] for local in caller["locals"] if local["name"] == "this")
        self.assertEqual(response["body"]["result"], "0x%08X" % (0x480200 + offset))
        self.session.read.assert_not_called()
        self.session.write.assert_not_called()

    def test_evaluate_address_rejects_ambiguous_stale_and_complex_expressions(self):
        self.setup_writes()
        self.adapter.frames = [{"index": 0}]
        self.adapter.frame_ids[101] = 1
        local = {"name": "x", "address": "0x00300020"}
        with patch.object(ets_dap.debug, "local_values", return_value={"values": [local, local]}):
            self.request("evaluate", {"frameId": 101, "expression": "&x"})
            self.assertFalse(messages(self.output)[-1]["success"])
        with patch.object(ets_dap.debug, "local_values", return_value={
                "values": [{"name": "x", "unavailable": "Out of lexical scope"}]}):
            self.request("evaluate", {"frameId": 101, "expression": "&x"})
            self.assertFalse(messages(self.output)[-1]["success"])
        with patch.object(ets_dap.debug, "local_values") as values:
            for expression, frame in (("&x", 100), ("&&x", 101), ("&*x", 101)):
                self.request("evaluate", {"frameId": frame, "expression": expression})
                self.assertFalse(messages(self.output)[-1]["success"])
            values.assert_not_called()
        self.session.write.assert_not_called()

    def test_evaluate_rejects_expressions_and_invalid_frames(self):
        self.attach()
        self.adapter.frames = [{"index": 0}, {"index": 1}]
        with patch.object(ets_dap.debug, "local_values") as values:
            for expression, frame in (("x + 1", 1), ("**p", 1), ("*p->field", 1),
                                      ("x.y.z", 1), ("x[i]", 1), ("x[-1]", 1), ("x", 3), ("", 1)):
                self.request("evaluate", {"frameId": frame, "expression": expression})
                self.assertFalse(messages(self.output)[-1]["success"])
            values.assert_not_called()

    def test_evaluate_real_class_pointer_members(self):
        self.attach()
        self.adapter.image = ets_dap.debug.Image(ets_dap.debug.DEFAULT_IMAGE)
        self.adapter.frames = [{"index": 0}]
        self.session.registers.return_value = dict(eip=0x2C1DE0, ebp=0x480100,
                                                   esp=0x480000, ss=0x20)
        memory = {0x4800E4: 0x461100, 0x461180: 0x12345678, 0x46118C: 0xFFFFFFFD}
        self.session.read.side_effect = lambda selector, address, size: memory.get(address, 0).to_bytes(size, "little")
        for expression, expected in (("this->m_hStopEvent", "0x12345678"),
                                     ("this->m_bNotBooted", "-3"),
                                     ("m_bNotBooted", "-3")):
            with self.subTest(expression=expression):
                self.request("evaluate", {"frameId": 1, "expression": expression, "context": "hover"})
                response = messages(self.output)[-1]
                self.assertTrue(response["success"], response)
                self.assertEqual(response["body"]["result"], expected)
        self.assertEqual(messages(self.output)[-1]["body"]["type"], "int")
        self.session.read.reset_mock()
        self.request("evaluate", {"frameId": 1, "expression": "&this->m_bNotBooted"})
        self.assertEqual(messages(self.output)[-1]["body"]["result"], "0x0046118C")
        self.assertNotIn((0x20, 0x46118C, 4), [call.args for call in self.session.read.call_args_list])
        self.request("evaluate", {"frameId": 1, "expression": "&m_bNotBooted"})
        self.assertEqual(messages(self.output)[-1]["body"]["result"], "0x0046118C")
        self.request("evaluate", {"frameId": 1, "expression": "this->missing"})
        self.assertIn("unavailable", messages(self.output)[-1]["message"])
        self.session.write.assert_not_called()

    def test_evaluate_scalar_pointer_and_invalid_targets(self):
        self.attach()
        self.adapter.image = ets_dap.debug.Image(ets_dap.debug.DEFAULT_IMAGE)
        self.adapter.frames = [{"index": 0}]
        self.session.registers.return_value = {"ss": 0x20}
        local = {"name": "p", "value": "0x00461100",
                 "type_info": self.adapter.image.type_info(0x474)}
        with patch.object(ets_dap.debug, "local_values", return_value={"values": [local]}):
            self.session.read.return_value = struct.pack("<i", -42)
            self.request("evaluate", {"frameId": 1, "expression": "*p", "context": "watch"})
            self.assertIn("-42", messages(self.output)[-1]["body"]["result"])
            self.assertEqual(messages(self.output)[-1]["body"]["type"], "int")
            self.session.read.assert_called_once_with(0x20, 0x461100, 4)
            for value, error in (("0x00000000", "null"), ("0xFFFFFFFE", "out of range")):
                local["value"] = value
                self.session.read.reset_mock()
                self.request("evaluate", {"frameId": 1, "expression": "*p"})
                self.assertIn(error, messages(self.output)[-1]["message"])
                self.session.read.assert_not_called()
            local["value"] = "0x00461100"
            self.session.read.return_value = b"\x01"
            self.request("evaluate", {"frameId": 1, "expression": "*p"})
            self.assertIn("Short target memory", messages(self.output)[-1]["message"])
            self.session.registers.return_value["ss"] = 0x30
            self.session.read.reset_mock()
            self.request("evaluate", {"frameId": 1, "expression": "*p"})
            self.assertIn("flat data selector", messages(self.output)[-1]["message"])
            self.session.read.assert_not_called()
        self.session.write.assert_not_called()

    def test_evaluate_pointer_index_and_address(self):
        self.attach()
        self.adapter.image = ets_dap.debug.Image(ets_dap.debug.DEFAULT_IMAGE)
        self.adapter.frames = [{"index": 0}]
        self.session.registers.return_value = {"ss": 0x20}
        local = {"name": "p", "value": "0x00461100",
                 "type_info": self.adapter.image.type_info(0x474)}
        with patch.object(ets_dap.debug, "local_values", return_value={"values": [local]}):
            self.session.read.return_value = struct.pack("<i", -42)
            self.request("evaluate", {"frameId": 1, "expression": "p[2]"})
            self.assertEqual(messages(self.output)[-1]["body"]["result"], "-42")
            self.session.read.assert_called_once_with(0x20, 0x461108, 4)
            self.session.read.reset_mock()
            self.request("evaluate", {"frameId": 1, "expression": "&p[2]"})
            self.assertEqual(messages(self.output)[-1]["body"]["result"], "0x00461108")
            self.session.read.assert_not_called()
            local["value"] = "0xFFFFFFF0"
            self.request("evaluate", {"frameId": 1, "expression": "p[4]"})
            self.assertIn("out of range", messages(self.output)[-1]["message"])
            self.session.read.assert_not_called()
            local["value"] = "0x00000000"
            self.request("evaluate", {"frameId": 1, "expression": "&p[0]"})
            self.assertIn("null", messages(self.output)[-1]["message"])
        self.session.write.assert_not_called()

    def test_hover_local_shadows_implicit_this_member(self):
        self.attach()
        self.adapter.frames = [{"index": 0}]
        locals_ = {"values": [
            {"name": "this", "value": "0x00461100",
             "type_info": {"name": "CSRam *", "kind": "pointer", "target": 178507}},
            {"name": "m_bNotBooted", "value": 7,
             "type_info": {"name": "int", "kind": "scalar"}},
        ]}
        with patch.object(ets_dap.debug, "local_values", return_value=locals_):
            self.request("evaluate", {"frameId": 1, "expression": "m_bNotBooted", "context": "hover"})
        self.assertIn("7", messages(self.output)[-1]["body"]["result"])
        self.session.read.assert_not_called()

    def test_caller_frame_locals_and_evaluation_use_caller_context(self):
        self.attach()
        caller = {"index": 1, "bp": 0x480200, "ip": 0x2C21AA}
        self.adapter.frames = [{"index": 0}, caller]
        values = {"values": [{"name": "x", "value": 7, "type_info": {"name": "int", "kind": "scalar"}}]}
        with patch.object(ets_dap.debug, "local_values", return_value=values) as locals_:
            self.request("scopes", {"frameId": 2})
            scopes = messages(self.output)[-1]["body"]["scopes"]
            self.assertEqual(len(scopes), 1)
            self.request("variables", {"variablesReference": scopes[0]["variablesReference"]})
            self.assertEqual(messages(self.output)[-1]["body"]["variables"][0]["value"], "7")
            self.request("evaluate", {"frameId": 2, "expression": "x"})
            self.assertIn("7", messages(self.output)[-1]["body"]["result"])
            self.assertEqual(locals_.call_count, 2)
            for call in locals_.call_args_list:
                self.assertEqual(call.args[2], caller)

    def test_evaluate_out_of_scope_unsupported_and_ambiguous(self):
        self.attach()
        self.adapter.frames = [{"index": 0}]
        for values in (
            [{"name": "x", "unavailable": "Out of lexical scope"}],
            [{"name": "x", "unavailable": "Aggregate/unsupported type; no speculative evaluation"}],
            [{"name": "x", "value": 1}, {"name": "x", "value": 2}],
        ):
            with self.subTest(values=values), \
                    patch.object(ets_dap.debug, "local_values", return_value={"values": values}):
                self.request("evaluate", {"frameId": 1, "expression": "x"})
                self.assertFalse(messages(self.output)[-1]["success"])

    def test_unknown_mode_does_not_open_session(self):
        self.request("initialize")
        with patch.object(ets_dap.debug, "Session") as session:
            self.request("attach", {"mode": "download"})
            session.assert_not_called()
        self.assertFalse(messages(self.output)[1]["success"])

    def test_requested_port_passes_to_session(self):
        self.request("initialize")
        self.session.port = "COM2"
        with patch.object(ets_dap.debug, "Image", return_value=self.image), \
                patch.object(ets_dap.debug, "Session", return_value=self.session) as session, \
                patch.object(ets_dap.debug, "verify_image"):
            self.request("attach", {"mode": "inspectStopped", "port": "COM2"})
            session.assert_called_once_with("COM2")
        self.assertTrue(messages(self.output)[1]["success"])
        self.assertIn("Debugger port: COM2", messages(self.output)[3]["body"]["output"])

    def test_requested_lpt_port_passes_through_and_reports_unverified_driver(self):
        self.request("initialize")
        self.session.port = "LPT2"
        with patch.object(ets_dap.debug, "Image", return_value=self.image), \
                patch.object(ets_dap.debug, "Session", return_value=self.session) as session, \
                patch.object(ets_dap.debug, "verify_image"):
            self.request("attach", {"mode": "inspectStopped", "port": "LPT2"})
            session.assert_called_once_with("LPT2")
        output = messages(self.output)[3]["body"]["output"]
        self.assertIn("Debugger port: LPT2", output)
        self.assertIn("compatible vendor I/O driver", output)
        self.assertIn("offline-probed", output)
        self.assertIn("actual LPT/driver operation is unverified", output)

    def test_invalid_port_refused_before_opening_session(self):
        self.request("initialize")
        with patch.object(ets_dap.debug.Session, "__enter__") as enter:
            self.request("attach", {"mode": "boundedDebug", "port": "COM5"})
            enter.assert_not_called()
        self.assertIn("COM1..COM4 or LPT1..LPT3", messages(self.output)[-1]["message"])

    def test_pending_journal_blocks_attach_before_connection(self):
        self.request("initialize")
        with patch.object(ets_dap.debug.Path, "exists", return_value=True), \
                patch.object(ets_dap.debug, "Session") as session:
            self.request("attach", {"mode": "boundedDebug"})
            session.assert_not_called()
        self.assertIn("recover", messages(self.output)[-1]["message"])
        self.assertIn("interrupted-step", messages(self.output)[-1]["message"])

    def test_failed_verification_closes_session(self):
        self.request("initialize")
        with patch.object(ets_dap.debug, "Image", return_value=self.image), \
                patch.object(ets_dap.debug, "Session", return_value=self.session), \
                patch.object(ets_dap.debug, "verify_image", side_effect=RuntimeError("mismatch")):
            self.request("attach", {"mode": "inspectStopped"})
        self.session.close.assert_called_once()
        self.assertIn("mismatch", messages(self.output)[1]["message"])
        self.assertIsNone(self.adapter.session)

    def test_thread_mismatch_closes_session(self):
        self.session.command.return_value = "5 6"
        self.attach()
        self.session.close.assert_called_once()
        self.assertFalse(messages(self.output)[1]["success"])

    def test_execution_and_termination_never_run(self):
        self.attach()
        for command in ("launch", "continue", "next", "stepIn", "stepOut", "pause", "restart",
                        "terminate"):
            self.request(command)
        self.request("disconnect", {"terminateDebuggee": True})
        self.request("setExceptionBreakpoints", {"filters": ["all"]})
        output = messages(self.output)[4:]
        self.assertTrue(all(not response["success"] for response in output))
        self.session.execute.assert_not_called()
        self.session.close.assert_not_called()

    def test_invalid_thread_and_frame_ranges(self):
        self.attach()
        self.request("stackTrace", {"threadId": 99})
        with patch.object(ets_dap.debug, "backtrace", return_value={"frames": [], "stopped": "end"}):
            self.request("stackTrace", {"threadId": 6, "startFrame": -1})
        self.assertTrue(all(not message["success"] for message in messages(self.output)[4:]))

    def setup_bounded(self):
        self.attach("boundedDebug")
        self.request("configurationDone")
        self.image.resolve.return_value = 0x2C21A1
        self.image.bytes_at.return_value = b"x" * 64
        self.image._proc_addresses = [0x2C1D8D]
        self.image.procedures = [{"address": 0x2C1D8D, "size": 263,
                                  "debug_start": 9, "debug_end": 259}]
        self.session.read.return_value = b"x" * 64

    def set_breakpoints(self, lines, path=r"C:\2KLA\Sram.cpp"):
        self.request("setBreakpoints", {"source": {"path": path}, "breakpoints": lines})
        return messages(self.output)[-1]["body"]["breakpoints"]

    def setup_multi(self):
        self.setup_bounded()
        sites = {409: 0x2C21A1, 410: 0x2C21B1, 10: 0x2C21C1}
        self.image.resolve.side_effect = lambda text: (
            int(text, 16) if text.startswith("0x") else sites[int(text.rsplit(":", 1)[1])])
        self.image.procedure.side_effect = lambda name: {"address": sites[409 if name == "Read" else 410]}

    def test_multi_source_and_category_replacement_preserves_other_sites(self):
        self.setup_multi()
        self.assertTrue(all(item["verified"] for item in self.set_breakpoints([{"line": 409}, {"line": 410}])))
        self.assertTrue(self.set_breakpoints([{"line": 10}], r"C:\src\other.cpp")[0]["verified"])
        self.request("setFunctionBreakpoints", {"breakpoints": [{"name": "Read"}]})
        self.request("setInstructionBreakpoints", {"breakpoints": [{"instructionReference": "0x2C21D1"}]})
        self.assertEqual(self.adapter.breakpoint_addresses(), [0x2C21A1, 0x2C21B1, 0x2C21C1, 0x2C21D1])
        self.set_breakpoints([{"line": 410}], r"c:\2kla\SRAM.cpp")
        self.request("setFunctionBreakpoints", {"breakpoints": []})
        self.assertEqual(self.adapter.breakpoint_addresses(), [0x2C21B1, 0x2C21C1, 0x2C21D1])
        self.set_breakpoints([], r"C:\src\other.cpp")
        self.assertEqual(self.adapter.breakpoint_addresses(), [0x2C21B1, 0x2C21D1])
        self.request("setInstructionBreakpoints", {"breakpoints": []})
        self.set_breakpoints([])
        self.assertFalse(self.adapter.breakpoints)

    def test_alias_removal_retains_hit_and_rearms_only_unique_sites(self):
        self.setup_multi()
        self.set_breakpoints([{"line": 409}])
        self.request("setFunctionBreakpoints", {"breakpoints": [{"name": "Read"}]})
        self.request("setInstructionBreakpoints", {"breakpoints": [
            {"instructionReference": "0x2C21A0", "offset": 1}, {"instructionReference": "0x2C21B1"}]})
        self.adapter.last_hit = (6, 0x2C21A1)
        self.set_breakpoints([])
        self.assertEqual(self.adapter.last_hit, (6, 0x2C21A1))
        self.session.execute.return_value = {"event": 1, "watchdog_interrupted": False}
        self.session.registers.return_value = {"eip": 0x2C21A3}
        self.session.run_until_many.return_value = {"reached": True, "event": 3, "address": 0x2C21B1}
        self.request("continue", {"threadId": 6})
        self.session.run_until_many.assert_called_once_with([0x2C21A1, 0x2C21B1], 5)
        self.assertEqual(self.adapter.last_hit, (6, 0x2C21B1))
        self.request("setInstructionBreakpoints", {"breakpoints": []})
        self.assertIsNone(self.adapter.last_hit)
        self.assertEqual(self.adapter.breakpoint_addresses(), [0x2C21A1])

    def test_distinct_site_cap_allows_aliases_and_replacement_frees_capacity(self):
        self.setup_multi()
        with patch.object(ets_dap.debug, "BREAKPOINT_MAX_COUNT", 2):
            self.set_breakpoints([{"line": 409}, {"line": 410}])
            self.request("setFunctionBreakpoints", {"breakpoints": [{"name": "Read"}]})
            self.assertTrue(messages(self.output)[-1]["body"]["breakpoints"][0]["verified"])
            rejected = self.set_breakpoints([{"line": 10}], r"C:\src\other.cpp")[0]
            self.assertFalse(rejected["verified"])
            self.assertIn("2 distinct", rejected["message"])
            self.set_breakpoints([{"line": 409}])
            self.assertTrue(self.set_breakpoints([{"line": 10}], r"C:\src\other.cpp")[0]["verified"])
            self.assertEqual(self.adapter.breakpoint_addresses(), [0x2C21A1, 0x2C21C1])

    def test_adjacent_sites_rejected_but_same_site_aliases_allowed(self):
        self.setup_multi()
        self.set_breakpoints([{"line": 409}])
        self.request("setInstructionBreakpoints", {"breakpoints": [
            {"instructionReference": "0x2C21A0"}, {"instructionReference": "0x2C21A2"},
            {"instructionReference": "0x2C21A1"}, {"instructionReference": "0x2C21B1"},
            {"instructionReference": "0x2C21B2"}]})
        entries = messages(self.output)[-1]["body"]["breakpoints"]
        self.assertEqual([entry["verified"] for entry in entries], [False, False, True, True, False])
        self.assertTrue(all("Adjacent" in entries[index]["message"] for index in (0, 1, 4)))
        self.set_breakpoints([])
        self.assertEqual(self.adapter.breakpoint_addresses(), [0x2C21A1, 0x2C21B1])
        self.image.procedure.return_value = {"address": 0x2C21A2}
        self.image.procedure.side_effect = None
        self.request("setFunctionBreakpoints", {"breakpoints": [{"name": "Adjacent"}]})
        self.assertIn("Adjacent", messages(self.output)[-1]["body"]["breakpoints"][0]["message"])
        self.image.resolve.side_effect = None
        self.image.resolve.return_value = 0x2C21B0
        self.assertIn("Adjacent", self.set_breakpoints([{"line": 410}])[0]["message"])

    def test_running_cursor_site_counts_for_breakpoint_safety(self):
        self.setup_multi()
        self.adapter.cursor_address = 0x2C21A2
        entry = self.set_breakpoints([{"line": 409}])[0]
        self.assertFalse(entry["verified"])
        self.assertIn("Adjacent", entry["message"])

    def test_empty_conditions_and_logpoints_rejected_in_all_categories(self):
        self.setup_multi()
        for command, item in (("setBreakpoints", {"line": 409}),
                              ("setFunctionBreakpoints", {"name": "Read"}),
                              ("setInstructionBreakpoints", {"instructionReference": "0x2C21A1"})):
            for field in ("condition", "hitCondition", "logMessage"):
                with self.subTest(command=command, field=field):
                    args = {"breakpoints": [dict(item, **{field: ""})]}
                    if command == "setBreakpoints":
                        args["source"] = {"path": r"C:\2KLA\Sram.cpp"}
                    self.request(command, args)
                    self.assertFalse(messages(self.output)[-1]["body"]["breakpoints"][0]["verified"])
        self.assertFalse(self.adapter.breakpoints)

    def test_multi_continue_validates_every_site_before_execution(self):
        self.setup_multi()
        self.set_breakpoints([{"line": 409}, {"line": 410}])
        self.session.read.side_effect = lambda selector, address, count: (
            b"y" * count if address == 0x2C21B1 else b"x" * count)
        self.adapter.last_hit = (6, 0x2C21A1)
        self.request("continue", {"threadId": 6})
        self.session.execute.assert_not_called()
        self.session.run_until_many.assert_not_called()
        self.session.run_until.assert_not_called()
        self.assertTrue(self.adapter.state_unconfirmed)
        self.assertEqual([call.args[1] for call in self.session.read.call_args_list], [0x2C21A1, 0x2C21B1])

    def test_multi_hit_records_actual_address_and_cross_thread_resume(self):
        self.setup_multi()
        self.set_breakpoints([{"line": 409}, {"line": 410}])
        self.session.run_until_many.return_value = {"reached": True, "address": 0x2C21B1, "event": 3}
        self.session.command.side_effect = ["MODE", "7 7"]
        self.request("continue", {"threadId": 6})
        self.assertEqual(messages(self.output)[-1]["body"]["threadId"], 7)
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "breakpoint")
        self.assertEqual(self.adapter.last_hit, (7, 0x2C21B1))
        self.session.command.side_effect = None
        self.session.command.return_value = "7 7"
        self.session.registers.return_value = {"eip": 0x2C21B3}
        self.session.execute.return_value = {"event": 1, "watchdog_interrupted": False}
        self.session.run_until_many.return_value = {"budget_expired": True, "reached": False}
        self.request("continue", {"threadId": 7})
        self.session.execute.assert_called_once()
        self.assertEqual(self.session.run_until_many.call_count, 2)
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "pause")
        self.assertIsNone(self.adapter.last_hit)

    def test_multi_resume_stops_on_other_breakpoint_events_and_thread_switch(self):
        for kind in ("site", "event", "thread", "watchdog", "monitor"):
            with self.subTest(kind=kind):
                self.setUp()
                self.setup_multi()
                self.set_breakpoints([{"line": 409}, {"line": 410}])
                self.adapter.last_hit = (6, 0x2C21A1)
                result = {"event": 3 if kind == "event" else 1, "watchdog_interrupted": kind == "watchdog"}
                if kind == "monitor":
                    result["unsupported_monitor_call"] = 99
                self.session.execute.return_value = result
                self.session.registers.return_value = {"eip": 0x2C21B1}
                self.session.command.side_effect = ["MODE", "7 7", "7 7"] if kind == "thread" else None
                self.request("continue", {"threadId": 6})
                self.session.run_until_many.assert_not_called()
                self.session.run_until.assert_not_called()
                stopped = messages(self.output)[-1]["body"]
                self.assertEqual(stopped["reason"], "breakpoint" if kind == "site" else
                                 "exception" if kind in ("event", "monitor") else "pause")

    def test_multi_unknown_or_missing_hit_is_not_reported_as_breakpoint(self):
        for address in (None, 0x2C21D1):
            with self.subTest(address=address):
                self.setUp()
                self.setup_multi()
                self.set_breakpoints([{"line": 409}, {"line": 410}])
                self.session.run_until_many.return_value = {"reached": True, "event": 3}
                if address is not None:
                    self.session.run_until_many.return_value["address"] = address
                self.request("continue", {"threadId": 6})
                self.assertEqual(messages(self.output)[-1]["event"], "terminated")
                self.assertIsNone(self.adapter.last_hit)

    def test_multi_watchdog_and_timeout_do_not_claim_hit(self):
        for timeout in (False, True):
            with self.subTest(timeout=timeout):
                self.setUp()
                self.setup_multi()
                self.set_breakpoints([{"line": 409}, {"line": 410}])
                if timeout:
                    self.session.run_until_many.side_effect = TimeoutError("unconfirmed")
                else:
                    self.session.run_until_many.return_value = {
                        "reached": False, "address": 0x2C21B1, "event": 1, "watchdog_interrupted": True}
                self.request("continue", {"threadId": 6})
                self.assertEqual(messages(self.output)[-1].get("event"), "terminated" if timeout else "stopped")
                self.assertEqual(self.adapter.state_unconfirmed, timeout)
                self.assertIsNone(self.adapter.last_hit)

    def test_zero_and_one_site_keep_legacy_continue_path(self):
        self.setup_multi()
        self.session.run_until.return_value = {"reached": False, "budget_expired": True}
        self.request("continue", {"threadId": 6})
        self.session.run_until.assert_called_once_with(0, 5)
        self.set_breakpoints([{"line": 409}])
        self.request("setFunctionBreakpoints", {"breakpoints": [{"name": "Read"}]})
        self.session.run_until.return_value = {"reached": True}
        self.request("continue", {"threadId": 6})
        self.session.run_until.assert_called_with(0x2C21A1, 5)
        self.session.run_until_many.assert_not_called()
        self.assertEqual(self.adapter.last_hit, (6, 0x2C21A1))

    def test_step_in_checks_all_sites_at_both_granularities(self):
        for granularity in ("instruction", "line"):
            with self.subTest(granularity=granularity):
                self.setUp()
                self.setup_multi()
                self.set_breakpoints([{"line": 409}, {"line": 410}])
                self.session.registers.return_value = {"eip": 0x2C21B1}
                self.image.location.return_value = {"source_candidates": [{"file": r"C:\src\a.cpp", "line": 1}]}
                self.session.execute.return_value = {"event": 1, "watchdog_interrupted": False}
                self.request("stepIn", {"threadId": 6, "granularity": granularity})
                self.assertEqual(messages(self.output)[-1]["body"]["reason"], "breakpoint")
                self.assertEqual(self.adapter.last_hit, (6, 0x2C21B1))

    def setup_next(self, code, states):
        self.setup_bounded()
        memory = dict(code)
        original = dict(code)
        regs = {"protected": 1, "cs": 0x18, "ss": 0x20, "eflags": 0x202,
                "event": 1, "eip": 0x1000, "esp": 0x8000, "ebp": 0x8100}
        pending = iter(states)
        self.session.registers.side_effect = lambda: dict(regs)
        self.image.bytes_at.side_effect = lambda address, size: bytes(
            original.get(address + i, 0x90) for i in range(size))

        def read(selector, address, size):
            return bytes(memory.get(address + i, 0) if selector == 0x20
                         else memory.get(address + i, 0x90) for i in range(size))

        def execute():
            state = next(pending)
            result = state.pop("_result", {"event": 1, "watchdog_interrupted": False})
            stack = state.pop("_stack", None)
            if stack is not None:
                memory.update({0x7FFC + i: byte for i, byte in enumerate(struct.pack("<I", stack))})
            regs.update(state)
            return result

        self.session.read.side_effect = read
        self.session.execute.side_effect = execute
        self.image.location.side_effect = lambda ip: {"source_candidates": [
            {"file": r"C:\src\main.cpp", "line": 1 if ip < 0x1006 else 2}]}
        return memory, regs

    def test_next_direct_call_and_source_step(self):
        call = b"\xe8\xfb\x00\x00\x00"
        code = {0x1000 + i: b for i, b in enumerate(call)}
        code.update({0x1100: 0x90, 0x1101: 0xC3, 0x1005: 0x90})
        for granularity in ("instruction", "line"):
            with self.subTest(granularity=granularity):
                self.setUp()
                self.setup_next(code, [{"eip": 0x1100, "esp": 0x7FFC, "_stack": 0x1005},
                                       {"eip": 0x1101},
                                       {"eip": 0x1005, "esp": 0x8000},
                                       {"eip": 0x1006}])
                self.request("next", {"threadId": 6, "granularity": granularity})
                self.assertEqual(messages(self.output)[-1]["body"]["reason"], "step")
                self.assertEqual(self.session.execute.call_count, 3 if granularity == "instruction" else 4)
                self.session.run_until.assert_not_called()

    def test_next_direct_call_with_frame_uses_return_and_user_breakpoints(self):
        code = {0x1000 + i: byte for i, byte in enumerate(b"\xe8\xfb\x00\x00\x00")}
        for with_breakpoint in (False, True):
            with self.subTest(with_breakpoint=with_breakpoint):
                self.setUp()
                states = ([{"eip": 0x1100, "esp": 0x7FFC, "_stack": 0x1005}]
                          if with_breakpoint else [])
                _, regs = self.setup_next(code, states)
                if with_breakpoint:
                    self.adapter.breakpoints = {"test": [{"address": 0x1000}, {"address": 0x2C21A1}]}
                    self.session.execute_atomic_step.side_effect = self.session.execute.side_effect

                def returned(sites, seconds):
                    self.assertEqual(sites, [0x1000, 0x1005, 0x2C21A1] if with_breakpoint else 0x1005)
                    regs.update(eip=0x1005, esp=0x8000, event=3)
                    return {"reached": True, "event": 3, "address": 0x1005}

                (self.session.run_until_many if with_breakpoint else self.session.run_until).side_effect = returned
                with patch.object(ets_dap.debug, "frame_procedure"), \
                        patch.object(ets_dap.debug, "BREAKPOINT_MIN_ADDRESS", 0x1000):
                    self.request("next", {"threadId": 6, "granularity": "instruction"})
                self.assertEqual(messages(self.output)[-1]["body"]["reason"], "step")
                if with_breakpoint:
                    self.session.execute_atomic_step.assert_called_once()
                    self.session.run_until_many.assert_called_once()
                else:
                    self.session.execute.assert_not_called()
                    self.session.run_until.assert_called_once()

    def test_next_direct_call_validates_atomic_entry_target(self):
        code = {0x1000 + i: byte for i, byte in enumerate(b"\xe8\xfb\x00\x00\x00")}
        self.setup_next(code, [{"eip": 0x2000, "esp": 0x7FFC, "_stack": 0x1005}])
        self.adapter.breakpoints = {"test": [{"address": 0x1000}]}
        self.session.execute_atomic_step.side_effect = self.session.execute.side_effect
        with patch.object(ets_dap.debug, "frame_procedure"), \
                patch.object(ets_dap.debug, "BREAKPOINT_MIN_ADDRESS", 0x1000):
            self.request("next", {"threadId": 6, "granularity": "instruction"})
        self.assertIn("expected frame", messages(self.output)[-1]["body"]["description"])
        self.session.run_until_many.assert_not_called()

    def test_next_direct_call_with_real_sram_symbols(self):
        self.setup_bounded()
        image = ets_dap.debug.Image(ets_dap.debug.DEFAULT_IMAGE)
        self.adapter.image = image
        regs = {"protected": 1, "cs": 0x18, "ss": 0x20, "eflags": 0x202,
                "event": 1, "eip": 0x2C1E39, "esp": 0x480000, "ebp": 0x480100}
        self.session.registers.side_effect = lambda: dict(regs)
        self.session.read.side_effect = lambda selector, address, count: (
            image.bytes_at(address, count) if selector == 0x18 else b"\0" * count)

        def returned(address, seconds):
            regs.update(eip=address, event=3)
            return {"reached": True, "event": 3, "address": address}

        self.session.run_until.side_effect = returned
        self.request("next", {"threadId": 6, "granularity": "instruction"})
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "step")
        self.assertEqual(self.session.run_until.call_args.args[0], 0x2C1E3E)
        self.session.execute.assert_not_called()

    def test_next_indirect_call_waits_for_verified_return(self):
        code = {0x1000 + i: byte for i, byte in enumerate(b"\xff\x15\x00\x45\x00\x00")}
        for granularity in ("line", "instruction"):
            with self.subTest(granularity=granularity):
                self.setUp()
                memory, regs = self.setup_next(code, [])
                memory.update({0x8100 + i: byte for i, byte in enumerate(b"abcdefgh")})
                def returned(address, seconds):
                    self.assertEqual(address, 0x1006)
                    regs.update(eip=address, esp=0x8010, event=3)
                    return {"reached": True, "event": 3, "address": address}
                responses = iter([
                    {"reached": False, "watchdog_interrupted": True, "event": 1},
                    returned,
                ])
                def run_until(address, seconds):
                    response = next(responses)
                    return response(address, seconds) if callable(response) else response
                self.session.run_until.side_effect = run_until
                with patch.object(ets_dap.debug, "frame_procedure"):
                    self.request("next", {"threadId": 6, "granularity": granularity})
                self.assertEqual(messages(self.output)[-1]["body"]["reason"], "step")
                self.assertEqual(self.session.run_until.call_count, 2)
                self.session.execute.assert_not_called()

    def test_next_indirect_register_and_indexed_calls_use_return_breakpoint(self):
        for call in (b"\xff\xd0", b"\xff\x50\x04", b"\xff\x14\x85\x00\x45\x00\x00"):
            with self.subTest(call=call):
                self.setUp()
                memory, regs = self.setup_next({0x1000 + i: byte for i, byte in enumerate(call)}, [])
                memory.update({0x8100 + i: byte for i, byte in enumerate(b"abcdefgh")})
                return_site = 0x1000 + len(call)

                def returned(address, seconds):
                    self.assertEqual(address, return_site)
                    regs.update(eip=address, esp=0x8000, event=3)
                    return {"reached": True, "event": 3, "address": address}

                self.session.run_until.side_effect = returned
                with patch.object(ets_dap.debug, "frame_procedure"):
                    self.request("next", {"threadId": 6, "granularity": "instruction"})
                self.assertEqual(messages(self.output)[-1]["body"]["reason"], "step")
                self.session.execute.assert_not_called()
                self.session.run_until.assert_called_once()

    def test_next_rejects_far_calls_and_indirect_jumps(self):
        for modrm in (0xD8, 0xE0, 0xE8):
            with self.subTest(modrm=modrm):
                self.setUp()
                self.setup_next({0x1000: 0xFF, 0x1001: modrm}, [])
                self.request("next", {"threadId": 6, "granularity": "instruction"})
                self.assertFalse(messages(self.output)[-1]["success"])
                self.session.run_until.assert_not_called()
                self.session.execute.assert_not_called()

    def test_next_indirect_call_refuses_other_frames_and_pause(self):
        code = {0x1000 + i: byte for i, byte in enumerate(b"\xff\x15\x00\x45\x00\x00")}
        for change in ("thread", "ebp", "esp", "frame", "pause"):
            with self.subTest(change=change):
                self.setUp()
                memory, regs = self.setup_next(code, [])
                def run_until(address, seconds):
                    if change == "pause":
                        self.adapter.pause_requested.set()
                        return {"reached": False, "watchdog_interrupted": True, "event": 1}
                    regs.update(eip=address, esp=0x8010, event=3)
                    if change == "thread":
                        self.session.command.return_value = "7 7"
                    elif change == "ebp":
                        regs["ebp"] += 4
                    elif change == "esp":
                        regs["esp"] = 0x7FFC
                    elif change == "frame":
                        memory[0x8100] = 1
                    return {"reached": True, "event": 3, "address": address}
                self.session.run_until.side_effect = run_until
                with patch.object(ets_dap.debug, "frame_procedure"):
                    self.request("next", {"threadId": 6})
                stop = messages(self.output)[-1]["body"]
                self.assertEqual(stop["reason"], "pause")
                self.assertIn("Pause requested" if change == "pause" else "another thread or stack frame",
                              stop["description"])
                self.session.run_until.assert_called_once()

    def test_next_indirect_call_completes_same_source_line(self):
        code = {0x1000 + i: byte for i, byte in enumerate(b"\xff\x15\x00\x45\x00\x00")}
        _, regs = self.setup_next(code, [{"eip": 0x1007, "event": 1}])
        self.image.location.side_effect = lambda ip: {"source_candidates": [
            {"file": r"C:\src\main.cpp", "line": 1 if ip < 0x1007 else 2}]}
        def returned(address, seconds):
            regs.update(eip=address, esp=0x8010, event=3)
            return {"reached": True, "event": 3, "address": address}
        self.session.run_until.side_effect = returned
        with patch.object(ets_dap.debug, "frame_procedure"):
            self.request("next", {"threadId": 6})
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "step")
        self.session.run_until.assert_called_once()
        self.session.execute.assert_called_once()

    def test_next_indirect_call_timeout_leaves_confirmed_pause(self):
        code = {0x1000 + i: byte for i, byte in enumerate(b"\xff\x15\x00\x45\x00\x00")}
        self.setup_next(code, [])
        self.session.run_until.return_value = {"reached": False, "watchdog_interrupted": True, "event": 1}
        with patch.object(ets_dap.debug, "frame_procedure"), \
                patch.object(ets_dap.time, "monotonic", side_effect=[0, 0, 0, 0, 0, 31]):
            self.request("next", {"threadId": 6})
        self.session.run_until.assert_called_once()
        stop = messages(self.output)[-1]["body"]
        self.assertEqual(stop["reason"], "pause")
        self.assertIn("30 seconds", stop["description"])
        self.assertFalse(self.adapter.state_unconfirmed)

    def test_next_indirect_call_refuses_modified_bytes(self):
        code = {0x1000 + i: byte for i, byte in enumerate(b"\xff\x15\x00\x45\x00\x00")}
        for offset in (2, 6):
            with self.subTest(offset=offset):
                self.setUp()
                memory, _ = self.setup_next(code, [])
                memory[0x1000 + offset] = 0xCC
                with patch.object(ets_dap.debug, "frame_procedure"):
                    self.request("next", {"threadId": 6})
                self.assertFalse(messages(self.output)[-1]["success"])
                self.session.run_until.assert_not_called()
                self.session.execute.assert_not_called()

    def test_next_indirect_call_preserves_output_and_stops_on_monitor_event(self):
        code = {0x1000 + i: byte for i, byte in enumerate(b"\xff\x15\x00\x45\x00\x00")}
        self.setup_next(code, [])
        self.session.run_until.side_effect = [
            {"reached": False, "watchdog_interrupted": True, "event": 1, "console": "first\n"},
            {"reached": False, "event": 255, "unsupported_monitor_call": 42, "console": "second\n"},
        ]
        with patch.object(ets_dap.debug, "frame_procedure"):
            self.request("next", {"threadId": 6})
        events = messages(self.output)
        output = [event["body"]["output"] for event in events
                  if event.get("event") == "output" and event["body"]["category"] == "stdout"]
        self.assertEqual(output, ["first\n", "second\n"])
        self.assertEqual(events[-1]["body"]["reason"], "exception")
        self.assertIn("42", events[-1]["body"]["description"])
        self.assertEqual(self.session.run_until.call_count, 2)

    def test_next_indirect_call_rechecks_return_site_after_watchdog(self):
        code = {0x1000 + i: byte for i, byte in enumerate(b"\xff\x15\x00\x45\x00\x00")}
        memory, _ = self.setup_next(code, [])

        def interrupted(address, seconds):
            memory[address] = 0xCC
            return {"reached": False, "watchdog_interrupted": True, "event": 1}

        self.session.run_until.side_effect = interrupted
        with patch.object(ets_dap.debug, "frame_procedure"):
            self.request("next", {"threadId": 6})
        self.session.run_until.assert_called_once()
        self.assertEqual(messages(self.output)[-1]["event"], "terminated")
        self.assertTrue(self.adapter.state_unconfirmed)

    def test_next_indirect_call_real_nb11_wait_site(self):
        self.setup_bounded()
        image = ets_dap.debug.Image(ets_dap.debug.DEFAULT_IMAGE)
        self.adapter.image = image
        regs = {"protected": 1, "cs": 0x18, "ss": 0x20, "eflags": 0x202,
                "event": 1, "eip": 0x2C1DEF, "esp": 0x494F80, "ebp": 0x494FC0}
        self.session.registers.side_effect = lambda: dict(regs)
        self.session.read.side_effect = lambda selector, address, count: (
            image.bytes_at(address, count) if selector == 0x18 else b"\x00" * count)
        def returned(address, seconds):
            regs.update(eip=address, esp=0x494F90, event=3)
            return {"reached": True, "event": 3, "address": address}
        def step():
            regs.update(eip=0x2C1DF8, event=1)
            return {"event": 1, "watchdog_interrupted": False}
        self.session.run_until.side_effect = returned
        self.session.execute.side_effect = step
        self.request("next", {"threadId": 6})
        self.session.run_until.assert_called_once()
        self.assertEqual(self.session.run_until.call_args.args[0], 0x2C1DF5)
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "step")
        self.assertEqual(regs["eip"], 0x2C1DF8)

    def test_next_non_call_and_unsupported_forms(self):
        self.setup_next({0x1000: 0x90}, [{"eip": 0x1001}])
        self.request("next", {"threadId": 6, "granularity": "instruction"})
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "step")
        for opcode in (0x9A, 0x66, 0xF3, 0xCD):
            with self.subTest(opcode=opcode):
                self.setUp()
                self.setup_next({0x1000: opcode}, [])
                self.request("next", {"threadId": 6, "granularity": "instruction"})
                self.assertIn("Unsupported", messages(self.output)[-1]["message"])
                self.session.execute.assert_not_called()
                self.assertFalse(self.adapter.state_unconfirmed)
        self.setUp()
        self.setup_next({0x1000: 0xC7, 0x1001: 0xF8}, [])
        self.request("next", {"threadId": 6, "granularity": "instruction"})
        self.assertIn("Unsupported", messages(self.output)[-1]["message"])
        self.session.execute.assert_not_called()

    def test_next_two_byte_ordinary_instructions(self):
        for code, with_breakpoint in ((b"\x0f\xb6\x44\x08\x10", False),
                                      (b"\x0f\xaf\xc1", True),
                                      (b"\x0f\x94\xc1", True)):
            with self.subTest(code=code, with_breakpoint=with_breakpoint):
                self.setUp()
                self.setup_next({0x1000 + i: byte for i, byte in enumerate(code)},
                                [{"eip": 0x1000 + len(code)}])
                if with_breakpoint:
                    self.adapter.breakpoints = {"test": [{"address": 0x1000}]}
                    self.session.execute_atomic_step.side_effect = self.session.execute.side_effect
                self.request("next", {"threadId": 6, "granularity": "instruction"})
                self.assertEqual(messages(self.output)[-1]["body"]["reason"], "step")
                (self.session.execute_atomic_step if with_breakpoint else self.session.execute).assert_called_once()

    def test_next_two_byte_ordinary_rejects_modified_instruction(self):
        code = b"\x0f\xb6\x44\x08\x10"
        for offset in (1, 4):
            with self.subTest(offset=offset):
                self.setUp()
                memory, _ = self.setup_next({0x1000 + i: byte for i, byte in enumerate(code)}, [])
                memory[0x1000 + offset] ^= 1
                self.request("next", {"threadId": 6, "granularity": "instruction"})
                self.assertIn("differs", messages(self.output)[-1]["message"])
                self.session.execute.assert_not_called()

    def test_next_reports_partial_progress_before_unsupported_instruction(self):
        self.setup_next({0x1000: 0x90, 0x1001: 0xFF, 0x1002: 0xE0}, [{"eip": 0x1001}])
        self.request("next", {"threadId": 6})
        stop = messages(self.output)[-1]["body"]
        self.assertEqual(stop["reason"], "pause")
        self.assertIn("before the next instruction", stop["description"])
        self.assertIn("Earlier instructions may have executed", stop["description"])
        self.assertIn("0xFF", stop["description"])
        self.session.execute.assert_called_once()

    def test_source_steps_honor_pause_between_instructions(self):
        for command in ("stepIn", "next"):
            with self.subTest(command=command):
                self.setUp()
                self.setup_next({0x1000: 0x90, 0x1001: 0x90}, [{"eip": 0x1001}])
                execute = self.session.execute.side_effect
                entered, release = threading.Event(), threading.Event()

                def blocked_step():
                    entered.set()
                    if not release.wait(5):
                        raise TimeoutError("test execution not released")
                    return execute()

                self.session.execute.side_effect = blocked_step
                try:
                    self.request(command, {"threadId": 6}, wait=False)
                    self.assertTrue(entered.wait(5))
                    self.request("pause", {"threadId": 6}, wait=False)
                    self.assertTrue(messages(self.output)[-1]["success"])
                finally:
                    release.set()
                    worker = self.adapter.worker
                    if worker:
                        worker.join(timeout=5)
                self.session.execute.assert_called_once()
                stop = messages(self.output)[-1]["body"]
                self.assertEqual(stop["reason"], "pause")
                self.assertIn("confirmed execution boundary", stop["description"])

    def setup_next_branch(self, code, states, ip=0x1000):
        memory, regs = self.setup_next({0x1000 + i: byte for i, byte in enumerate(code)}, states)
        regs["eip"] = ip
        self.image.base = 0x1000
        self.image.sections = [(0, len(code), 1, len(code), b".text")]
        self.image.section_flags = [0x20000000]
        self.image.procedures = [{"address": 0x1000, "size": len(code)}]
        self.image._proc_addresses = [0x1000]
        return memory, regs

    def test_next_direct_conditional_destinations(self):
        for code, destination in ((b"\x75\x01\x90\xc3", 0x1002),
                                  (b"\x75\x01\x90\xc3", 0x1003),
                                  (b"\x0f\x85\x01\x00\x00\x00\x90\xc3", 0x1007),
                                  (b"\xe2\x01\x90\xc3", 0x1002),
                                  (b"\x90\x75\xfd\xc3", 0x1000)):
            with self.subTest(code=code, destination=destination):
                self.setUp()
                self.setup_next_branch(code, [{"eip": destination}],
                                       ip=0x1001 if code.startswith(b"\x90") else 0x1000)
                self.request("next", {"threadId": 6, "granularity": "instruction"})
                self.assertEqual(messages(self.output)[-1]["body"]["reason"], "step")
                self.session.execute.assert_called_once()

    def test_next_direct_unconditional_and_loop_bounds(self):
        # The conditional also proves the jump's otherwise unreachable fall-through.
        code = b"\x75\x02\xeb\x01\x90\xc3"
        self.setup_next_branch(code, [{"eip": 0x1005}], ip=0x1002)
        self.request("next", {"threadId": 6, "granularity": "instruction"})
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "step")
        self.setUp()
        self.setup_next_branch(b"\x75\x05\xe9\x01\x00\x00\x00\x90\xc3",
                               [{"eip": 0x1008}], ip=0x1002)
        self.request("next", {"threadId": 6, "granularity": "instruction"})
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "step")
        for clock, count in ((None, 64), ([0, 0, 0, 6], 1)):
            with self.subTest(count=count):
                self.setUp()
                self.setup_next_branch(b"\x75\x02\xeb\xfe\x90\xc3",
                                       [{"eip": 0x1002} for _ in range(count)], ip=0x1002)
                self.image.location.side_effect = lambda ip: {"source_candidates": [
                    {"file": r"C:\src\main.cpp", "line": 1}]}
                with patch.object(ets_dap.time, "monotonic",
                                  **({"return_value": 0} if clock is None else {"side_effect": clock})):
                    self.request("next", {"threadId": 6})
                self.assertEqual(self.session.execute.call_count, count)
                self.assertIn("limit", messages(self.output)[-1]["body"]["description"])

    def test_next_branch_line_step_and_preflight_deadline(self):
        self.setup_next_branch(b"\x75\x01\x90\xc3", [{"eip": 0x1002}, {"eip": 0x1003}])
        self.image.location.side_effect = lambda ip: {"source_candidates": [
            {"file": r"C:\src\main.cpp", "line": 2 if ip == 0x1003 else 1}]}
        self.request("next", {"threadId": 6})
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "step")
        self.assertEqual(self.session.execute.call_count, 2)
        self.setUp()
        self.setup_next_branch(b"\x75\x01\x90\xc3", [])
        with patch.object(ets_dap.time, "monotonic", side_effect=[0, 6]):
            self.request("next", {"threadId": 6, "granularity": "instruction"})
        self.assertIn("limit", messages(self.output)[-1]["body"]["description"])
        self.session.execute.assert_not_called()

    def test_next_branch_checks_executed_instruction_only(self):
        for code in (b"\x75", b"\x0f", b"\x0f\x84\x00"):
            with self.subTest(code=code):
                self.setUp()
                self.setup_next_branch(code, [])
                self.request("next", {"threadId": 6, "granularity": "instruction"})
                self.assertFalse(messages(self.output)[-1]["success"])
                self.session.execute.assert_not_called()
        self.setUp()
        self.setup_next_branch(b"\x75\x01\xff\xc3", [{"eip": 0x1003}])
        self.request("next", {"threadId": 6, "granularity": "instruction"})
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "step")
        self.session.execute.assert_called_once()

    def test_next_cfg_instruction_lengths_and_invalid_encodings(self):
        decode = ets_dap.Adapter.next_cfg_instruction
        for data, length in (
                (b"\x8b\x04\x8d\x11\x22\x33\x44", 7),
                (b"\x89\x84\x24\x11\x22\x33\x44", 7),
                (b"\x83\x7d\xfc\x01", 4),
                (b"\xc7\x44\x24\x04\x11\x22\x33\x44", 8),
                (b"\x0f\xb6\x44\x08\x10", 5),
                (b"\x0f\x94\xc1", 3),
                (b"\xff\xd0", 2),
                (b"\xff\x14\x85\x11\x22\x33\x44", 7),
                (b"\x68\x11\x22\x33\x44", 5),
                (b"\xc2\x04\x00", 3)):
            with self.subTest(data=data):
                self.assertEqual(decode(data, 0)[0], length)
                for end in range(1, length):
                    with self.assertRaises(ValueError):
                        decode(data[:end], 0)
        for data in (b"\xc7\xf8\x00\x00\x00\x00", b"\xc6\xf8\x00",
                     b"\x8d\xc0", b"\x0f\x94\xc9", b"\xff\xe0",
                     b"\x66\x8b\xc0", b"\x8b\x04", b"\x8b\x04\x25\x00"):
            with self.subTest(data=data), self.assertRaises(ValueError):
                decode(data, 0)

    def test_next_branch_real_nb11_cstring_getdata(self):
        image = ets_dap.debug.Image(ets_dap.debug.DEFAULT_IMAGE)
        proc = next(p for p in image.procedures
                    if p["address"] == 0x10097C and p["name"] == "CString::GetData")
        code = image.bytes_at(proc["address"], proc["size"])
        self.assertEqual(code[0x0F:0x11], b"\x74\x09")
        for destination in (0x10098D, 0x100996):
            with self.subTest(destination=destination):
                self.setUp()
                _, regs = self.setup_next({}, [{"eip": destination}])
                regs["eip"] = 0x10098B
                self.adapter.image = image
                self.session.read.side_effect = lambda selector, address, count: image.bytes_at(address, count)
                self.assertEqual(self.adapter.next_instruction(regs),
                                 ("branch", frozenset((0x10098D, 0x100996))))
                self.request("next", {"threadId": 6, "granularity": "instruction"})
                self.assertEqual(messages(self.output)[-1]["body"]["reason"], "step")
                self.session.execute.assert_called_once()

    def test_next_branch_rejects_modified_or_non_executable_instruction(self):
        for failure in ("modified", "non-executable"):
            with self.subTest(failure=failure):
                self.setUp()
                memory, _ = self.setup_next_branch(b"\x75\x01\x90\xc3", [])
                if failure == "modified":
                    memory[0x1001] = 0xCC
                else:
                    self.image.section_flags = [0]
                self.request("next", {"threadId": 6, "granularity": "instruction"})
                self.assertFalse(messages(self.output)[-1]["success"])
                self.session.execute.assert_not_called()

    def test_next_branch_can_jump_to_another_procedure(self):
        self.setup_next_branch(b"\xe9\x0b\x00\x00\x00\x90\xc3", [{"eip": 0x1010}])
        self.request("next", {"threadId": 6, "granularity": "instruction"})
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "step")
        self.session.execute.assert_called_once()

    def test_next_branch_real_sram_switch(self):
        image = ets_dap.debug.Image(ets_dap.debug.DEFAULT_IMAGE)
        _, regs = self.setup_next({}, [])
        regs["eip"] = 0x2C1E02
        self.adapter.image = image
        self.session.read.side_effect = lambda selector, address, count: image.bytes_at(address, count)
        self.assertEqual(self.adapter.next_instruction(regs),
                         ("branch", frozenset((0x2C1E04, 0x2C1E15))))

    def test_next_branch_stops_on_unexpected_destination_or_context(self):
        for state in ({"eip": 0x1001}, {"eip": 0x1003, "esp": 0x7FFC},
                      {"eip": 0x1003, "event": 3}, {"eip": 0x1003, "cs": 0x20}):
            with self.subTest(state=state):
                self.setUp()
                self.setup_next_branch(b"\x75\x01\x90\xc3", [state])
                self.request("next", {"threadId": 6, "granularity": "instruction"})
                stop = messages(self.output)[-1]["body"]
                self.assertEqual(stop["reason"], "pause")
                self.session.execute.assert_called_once()
        self.setUp()
        self.setup_next_branch(b"\x75\x02\xeb\x01\x90\xc3",
                               [{"eip": 0x1004}], ip=0x1002)
        self.request("next", {"threadId": 6, "granularity": "instruction"})
        self.assertIn("expected destination", messages(self.output)[-1]["body"]["description"])

    def test_next_branch_inside_direct_call(self):
        code = {0x1000 + i: b for i, b in enumerate(b"\xe8\xfb\x00\x00\x00")}
        code.update({0x1100 + i: b for i, b in enumerate(b"\x75\x01\x90\xc3")})
        self.setup_next(code, [{"eip": 0x1100, "esp": 0x7FFC, "_stack": 0x1005},
                               {"eip": 0x1103}, {"eip": 0x1005, "esp": 0x8000}])
        self.image.base = 0x1000
        self.image.sections = [(0, 0x104, 1, 0x104, b".text")]
        self.image.section_flags = [0x20000000]
        self.image.procedures = [{"address": 0x1000, "size": 6},
                                 {"address": 0x1100, "size": 4}]
        self.request("next", {"threadId": 6, "granularity": "instruction"})
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "step")
        self.assertEqual(self.session.execute.call_count, 3)

    def test_next_branch_event_and_thread_switch_stop(self):
        for result, switched in (({"event": 3, "watchdog_interrupted": False}, False),
                                  ({"event": 1, "watchdog_interrupted": True}, False),
                                  ({"event": 1, "watchdog_interrupted": False}, True)):
            with self.subTest(result=result, switched=switched):
                self.setUp()
                self.setup_next_branch(b"\x75\x01\x90\xc3",
                                       [{"eip": 0x1003, "_result": result}])
                if switched:
                    self.session.command.side_effect = ["MODE", "7 7", "7 7"]
                self.request("next", {"threadId": 6, "granularity": "instruction"})
                self.assertIn(messages(self.output)[-1]["body"]["reason"], ("pause", "exception"))
                self.session.execute.assert_called_once()

    def test_next_refuses_breakpoint_bad_state_and_modified_code(self):
        self.setup_next({0x1000: 0x90}, [])
        self.session.registers.return_value = {}
        self.session.registers.side_effect = lambda: {"eip": 0x1000}
        self.request("next", {"threadId": 6, "granularity": "instruction"})
        self.assertIn("protected-mode", messages(self.output)[-1]["message"])
        self.session.registers.side_effect = lambda: {"protected": 1, "cs": 0x18, "ss": 0x20,
            "eflags": 0x202, "event": 1, "eip": 0x1000, "esp": 0x8000, "ebp": 0x8100}
        self.session.read.side_effect = lambda selector, address, size: b"\xcc" * size
        self.request("next", {"threadId": 6, "granularity": "instruction"})
        self.assertIn("differs", messages(self.output)[-1]["message"])
        self.request("next", {"threadId": 6, "singleThread": True})
        self.assertIn("Single-thread", messages(self.output)[-1]["message"])
        self.session.execute.assert_not_called()

    def test_next_with_breakpoints_uses_atomic_step_and_reports_new_hit(self):
        for destination, reason in ((0x1001, "step"), (0x2C21A1, "breakpoint")):
            with self.subTest(destination=destination):
                self.setUp()
                self.setup_next({0x1000: 0x90}, [{"eip": destination}])
                self.adapter.breakpoints = {"test": [{"address": 0x1000}, {"address": 0x2C21A1}]}
                self.adapter.last_hit = (6, 0x1000)
                self.session.execute_atomic_step.side_effect = self.session.execute.side_effect
                self.request("next", {"threadId": 6, "granularity": "instruction"})
                self.assertEqual(messages(self.output)[-1]["body"]["reason"], reason)
                self.session.execute_atomic_step.assert_called_once()
                self.session.execute.assert_not_called()
                self.session.run_until.assert_not_called()
                self.assertFalse(self.adapter.state_unconfirmed)

    def test_next_with_breakpoints_allows_slow_serial_instruction_steps(self):
        self.setup_next({0x1000: 0x90}, [{"eip": 0x1001}])
        self.adapter.breakpoints = {"test": [{"address": 0x1000}]}
        self.session.execute_atomic_step.side_effect = self.session.execute.side_effect
        with patch.object(ets_dap.time, "monotonic", side_effect=[0, 6, 6]):
            self.request("next", {"threadId": 6, "granularity": "instruction"})
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "step")
        self.session.execute_atomic_step.assert_called_once()

    def test_next_indirect_call_arms_user_sites_and_reports_other_thread_hit(self):
        code = {0x1000 + i: byte for i, byte in enumerate(b"\xff\x15\x00\x45\x00\x00")}
        for hit in (0x1006, 0x2C21A1):
            with self.subTest(hit=hit):
                self.setUp()
                _, regs = self.setup_next(code, [{"eip": 0x2000, "esp": 0x7FFC, "_stack": 0x1006}])
                self.adapter.breakpoints = {"test": [{"address": 0x1000}, {"address": 0x2C21A1}]}
                self.session.execute_atomic_step.side_effect = self.session.execute.side_effect
                def run_many(sites, seconds):
                    self.assertEqual(sites, [0x1000, 0x1006, 0x2C21A1])
                    regs.update(eip=hit, esp=0x8010, event=3)
                    if hit != 0x1006:
                        self.session.command.return_value = "7 7"
                    return {"reached": True, "event": 3, "address": hit}
                self.session.run_until_many.side_effect = run_many
                with patch.object(ets_dap.debug, "frame_procedure"), \
                        patch.object(ets_dap.debug, "BREAKPOINT_MIN_ADDRESS", 0x1000):
                    self.request("next", {"threadId": 6, "granularity": "instruction"})
                stop = messages(self.output)[-1]["body"]
                self.assertEqual(stop["reason"], "step" if hit == 0x1006 else "breakpoint")
                if hit != 0x1006:
                    self.assertEqual(stop["threadId"], 7)
                self.session.execute_atomic_step.assert_called_once()
                self.session.run_until_many.assert_called_once()

    def test_next_stops_on_nested_call_or_unvalidated_return(self):
        call = b"\xe8\xfb\x00\x00\x00"
        for callee, states, description in (
                (0xE8, [{"eip": 0x1100, "esp": 0x7FFC, "_stack": 0x1005}], "Unsupported"),
                (0xC3, [{"eip": 0x1100, "esp": 0x7FFC, "_stack": 0x9999}], "expected frame"),
                (0x90, [{"eip": 0x1100, "esp": 0x7FFC, "_stack": 0x1005},
                        {"eip": 0x1005}], "without a validated return")):
            with self.subTest(callee=callee, description=description):
                self.setUp()
                code = {0x1000 + i: b for i, b in enumerate(call)}
                code[0x1100] = callee
                self.setup_next(code, states)
                self.request("next", {"threadId": 6, "granularity": "instruction"})
                stop = messages(self.output)[-1]["body"]
                self.assertEqual(stop["reason"], "pause")
                self.assertIn(description, stop["description"])
                self.assertEqual(self.session.execute.call_count, len(states))

    def test_next_call_return_frame_and_return_site_validation(self):
        call = b"\xe8\xfb\x00\x00\x00"
        code = {0x1000 + i: b for i, b in enumerate(call)}
        code[0x1100] = 0xC3
        for states, description in (
                ([{"eip": 0x1100, "esp": 0x7FFC, "_stack": 0x1005},
                  {"eip": 0x1005, "esp": 0x8004}], "expected call frame"),
                ([{"eip": 0x1100, "esp": 0x7FFC, "_stack": 0x1005, "ebp": 0x8120}],
                 "expected frame")):
            with self.subTest(description=description):
                self.setUp()
                self.setup_next(code, states)
                self.request("next", {"threadId": 6, "granularity": "instruction"})
                stop = messages(self.output)[-1]["body"]
                self.assertEqual(stop["reason"], "pause")
                self.assertIn(description, stop["description"])
        self.setUp()
        memory, _ = self.setup_next(code, [])
        memory[0x1005] = 0xCC
        self.request("next", {"threadId": 6, "granularity": "instruction"})
        self.assertIn("return site differs", messages(self.output)[-1]["message"])
        self.session.execute.assert_not_called()

    def test_next_call_bounded_and_intermediate_output(self):
        code = {0x1000 + i: b for i, b in enumerate(b"\xe8\xfb\x00\x00\x00")}
        code[0x1100] = 0x90
        states = [{"eip": 0x1100, "esp": 0x7FFC, "_stack": 0x1005,
                   "_result": {"event": 1, "watchdog_interrupted": False, "console": "hello"}}]
        states.extend({"eip": 0x1100} for _ in range(63))
        self.setup_next(code, states)
        with patch.object(ets_dap.time, "monotonic", return_value=0):
            self.request("next", {"threadId": 6, "granularity": "instruction"})
        output = messages(self.output)
        self.assertEqual(self.session.execute.call_count, 64)
        self.assertEqual(output[-1]["body"]["reason"], "pause")
        self.assertIn("limit", output[-1]["body"]["description"])
        self.assertTrue(any(m.get("event") == "output" and m["body"]["output"] == "hello" for m in output))

    def test_next_surfaces_event_and_thread_switch_inside_call(self):
        code = {0x1000 + i: b for i, b in enumerate(b"\xe8\xfb\x00\x00\x00")}
        code[0x1100] = 0x90
        for result, switched, reason in (
                ({"event": 255, "watchdog_interrupted": False}, False, "exception"),
                ({"event": 1, "watchdog_interrupted": False}, True, "pause")):
            with self.subTest(switched=switched):
                self.setUp()
                self.setup_next(code, [{"eip": 0x1100, "esp": 0x7FFC, "_stack": 0x1005},
                                       {"eip": 0x1101, "_result": result}])
                if switched:
                    self.session.command.side_effect = ["MODE", "6 6", "7 7", "7 7"]
                self.request("next", {"threadId": 6, "granularity": "instruction"})
                stop = messages(self.output)[-1]["body"]
                self.assertEqual(stop["reason"], reason)
                self.assertEqual(self.session.execute.call_count, 2)
                if switched:
                    self.assertEqual(stop["threadId"], 7)
                    self.assertIn("thread changed", stop["description"])

    def test_next_watchdog_monitor_and_thread_switch(self):
        for result, switched, reason in (({"event": 1, "watchdog_interrupted": True}, False, "pause"),
                                          ({"event": 3, "watchdog_interrupted": False}, False, "exception"),
                                          ({"event": 1, "watchdog_interrupted": False}, True, "pause")):
            with self.subTest(result=result, switched=switched):
                self.setUp()
                self.setup_next({0x1000: 0x90}, [{"_result": result, "eip": 0x1001}])
                if switched:
                    self.session.command.side_effect = ["MODE", "7 7", "7 7"]
                self.request("next", {"threadId": 6, "granularity": "instruction"})
                stop = messages(self.output)[-1]["body"]
                self.assertEqual(stop["reason"], reason)
                if switched:
                    self.assertEqual(stop["threadId"], 7)
                    self.assertIn("thread changed", stop["description"])
                self.session.execute.assert_called_once()

    def test_next_instruction_and_time_budgets(self):
        for clock, count in (([0] * 130, 64), ([0, 0, 0, 6], 1)):
            with self.subTest(count=count):
                self.setUp()
                self.setup_next({0x1000: 0x90}, [{"eip": 0x1000} for _ in range(count)])
                with patch.object(ets_dap.time, "monotonic", side_effect=clock):
                    self.request("next", {"threadId": 6})
                self.assertEqual(self.session.execute.call_count, count)
                self.assertIn("limit", messages(self.output)[-1]["body"]["description"])

    def test_step_out_returns_to_validated_caller_with_temporary_breakpoint(self):
        self.setup_bounded()
        trace = {"frames": [{"bp": 0x480100, "ip": 0x2C1DE0},
                             {"bp": 0x480200, "ip": 0x2C21A1}], "stopped": "Frame limit reached"}
        self.session.registers.side_effect = [
            {"ebp": 0x480100, "esp": 0x480000, "eip": 0x2C1DE0},
            {"ebp": 0x480200, "esp": 0x480108, "eip": 0x2C21A1},
        ]
        self.session.run_until.return_value = {"reached": True, "event": 3}
        with patch.object(ets_dap.debug, "backtrace", return_value=trace):
            self.request("stepOut", {"threadId": 6})
        self.session.run_until.assert_called_once_with(0x2C21A1, 5)
        stop = messages(self.output)[-1]["body"]
        self.assertEqual(stop["reason"], "step")
        self.assertIn("caller", stop["description"])
        self.assertIsNone(self.adapter.last_hit)

    def test_step_out_rejects_invalid_stack_before_execution(self):
        self.setup_bounded()
        start = {"ebp": 0x480100, "esp": 0x480000, "eip": 0x2C1DE0}
        self.session.registers.return_value = start
        for caller in ({"bp": 0x480080, "ip": 0x2C21A1},
                       {"bp": 0x480104, "ip": 0x2C21A1},
                       {"bp": 0x480201, "ip": 0x2C21A1},
                       {"bp": 0x480200, "ip": 0x2C1DE0}):
            trace = {"frames": [{"bp": start["ebp"], "ip": start["eip"]}, caller], "stopped": "limit"}
            with patch.object(ets_dap.debug, "backtrace", return_value=trace):
                self.request("stepOut", {"threadId": 6})
            self.assertFalse(messages(self.output)[-1]["success"])
        self.image.procedures[0]["debug_end"] = 20
        trace = {"frames": [{"bp": start["ebp"], "ip": start["eip"]},
                             {"bp": 0x480200, "ip": 0x2C21A1}], "stopped": "limit"}
        with patch.object(ets_dap.debug, "backtrace", return_value=trace):
            self.request("stepOut", {"threadId": 6})
        self.assertIn("valid frame", messages(self.output)[-1]["message"])
        self.session.run_until.assert_not_called()
        self.assertFalse(self.adapter.state_unconfirmed)

    def test_step_out_preserves_user_breakpoints_and_prioritizes_hits(self):
        trace = {"frames": [{"bp": 0x480100, "ip": 0x2C1DE0},
                             {"bp": 0x480200, "ip": 0x2C21A1}], "stopped": "limit"}
        for user_sites, hit, thread, reason in (
                ([0x2C21B1], 0x2C21A1, 6, "step"),
                ([0x2C21B1], 0x2C21B1, 7, "breakpoint"),
                ([0x2C21A1], 0x2C21A1, 6, "breakpoint")):
            with self.subTest(user_sites=user_sites, hit=hit):
                self.setUp()
                self.setup_bounded()
                self.adapter.breakpoints = {"test": [{"address": site} for site in user_sites]}
                self.session.registers.side_effect = [
                    {"ebp": 0x480100, "esp": 0x480000, "eip": 0x2C1DE0},
                    {"ebp": 0x480200, "esp": 0x480108, "eip": hit},
                ]
                self.session.run_until_many.return_value = {"reached": True, "event": 3, "address": hit}
                self.session.run_until.return_value = {"reached": True, "event": 3, "address": hit}
                self.session.command.side_effect = lambda *args: "MODE" if args[0] == "debugmode" else (
                    "%X %X" % (thread, thread))
                with patch.object(ets_dap.debug, "backtrace", return_value=trace):
                    self.request("stepOut", {"threadId": 6})
                sites = sorted(set(user_sites + [0x2C21A1]))
                if len(sites) > 1:
                    self.session.run_until_many.assert_called_once_with(sites, 5)
                else:
                    self.session.run_until.assert_called_once_with(sites[0], 5)
                stop = messages(self.output)[-1]["body"]
                self.assertEqual((stop["reason"], stop["threadId"]), (reason, thread))
                self.assertEqual(self.adapter.last_hit, (thread, hit) if reason == "breakpoint" else None)

    def test_step_out_steps_past_current_breakpoint_and_rearms_sites(self):
        trace = {"frames": [{"bp": 0x8100, "ip": 0x1000},
                             {"bp": 0x8200, "ip": 0x1100}], "stopped": "limit"}
        for stepped_ip, hit, expected in ((0x1001, 0x1200, "breakpoint"),
                                          (0x1100, None, "step")):
            with self.subTest(stepped_ip=stepped_ip):
                self.setUp()
                self.setup_next({0x1000: 0xC3 if stepped_ip == 0x1100 else 0x90}, [
                    {"eip": stepped_ip, "esp": 0x8108 if stepped_ip == 0x1100 else 0x8000,
                     "ebp": 0x8200 if stepped_ip == 0x1100 else 0x8100}])
                self.image._proc_addresses = [0x1000]
                self.image.procedures = [{"address": 0x1000, "size": 0x100,
                                          "debug_start": 0, "debug_end": 0x100}]
                self.adapter.breakpoints = {"test": [{"address": 0x1000}, {"address": 0x1200}]}
                self.adapter.last_hit = (6, 0x1000)
                self.session.execute_atomic_step.side_effect = self.session.execute.side_effect
                self.session.run_until_many.return_value = {"reached": True, "event": 3, "address": hit}
                with patch.object(ets_dap.debug, "backtrace", return_value=trace), \
                        patch.object(ets_dap.debug, "BREAKPOINT_MIN_ADDRESS", 0x1000):
                    self.request("stepOut", {"threadId": 6})
                self.session.execute_atomic_step.assert_called_once()
                if hit is None:
                    self.session.run_until_many.assert_not_called()
                else:
                    self.session.run_until_many.assert_called_once_with([0x1000, 0x1100, 0x1200], 5)
                self.assertEqual(messages(self.output)[-1]["body"]["reason"], expected)

    def test_step_out_stops_on_breakpoint_during_resume_step(self):
        trace = {"frames": [{"bp": 0x8100, "ip": 0x1000},
                             {"bp": 0x8200, "ip": 0x1100}], "stopped": "limit"}
        self.setup_next({0x1000: 0xEB, 0x1001: 0x1E}, [{"eip": 0x1020}])
        self.image.base = 0x1000
        self.image.sections = [(0, 0x100, 1, 0x100, b".text")]
        self.image.section_flags = [0x20000000]
        self.image._proc_addresses = [0x1000]
        self.image.procedures = [{"address": 0x1000, "size": 0x100,
                                  "debug_start": 0, "debug_end": 0x100}]
        self.adapter.breakpoints = {"test": [{"address": 0x1000}, {"address": 0x1020}]}
        self.session.execute_atomic_step.side_effect = self.session.execute.side_effect
        with patch.object(ets_dap.debug, "backtrace", return_value=trace), \
                patch.object(ets_dap.debug, "BREAKPOINT_MIN_ADDRESS", 0x1000):
            self.request("stepOut", {"threadId": 6})
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "breakpoint")
        self.session.run_until_many.assert_not_called()

    def test_step_out_rejects_incompatible_return_site_before_execution(self):
        self.setup_bounded()
        self.adapter.breakpoints = {"test": [{"address": 0x2C21A2}]}
        self.session.registers.return_value = {"ebp": 0x480100, "esp": 0x480000, "eip": 0x2C1DE0}
        trace = {"frames": [{"bp": 0x480100, "ip": 0x2C1DE0},
                             {"bp": 0x480200, "ip": 0x2C21A1}], "stopped": "limit"}
        with patch.object(ets_dap.debug, "backtrace", return_value=trace):
            self.request("stepOut", {"threadId": 6})
        self.assertIn("Adjacent", messages(self.output)[-1]["message"])
        self.session.run_until_many.assert_not_called()
        self.assertFalse(self.adapter.state_unconfirmed)

    def test_step_out_stops_explicitly_for_other_thread_or_frame(self):
        for event_thread, caller_bp, esp in ((7, 0x480200, 0x480108),
                                              (6, 0x480300, 0x480108),
                                              (6, 0x480200, 0x480104)):
            with self.subTest(thread=event_thread, bp=caller_bp, esp=esp):
                self.setUp()
                self.setup_bounded()
                trace = {"frames": [{"bp": 0x480100, "ip": 0x2C1DE0},
                                     {"bp": 0x480200, "ip": 0x2C21A1}], "stopped": "limit"}
                self.session.registers.side_effect = [
                    {"ebp": 0x480100, "esp": 0x480000, "eip": 0x2C1DE0},
                    {"ebp": caller_bp, "esp": esp, "eip": 0x2C21A1},
                ]
                self.session.command.side_effect = ["MODE", "%X %X" % (event_thread, event_thread),
                                                    "%X %X" % (event_thread, event_thread)]
                self.session.run_until.return_value = {"reached": True, "event": 3}
                with patch.object(ets_dap.debug, "backtrace", return_value=trace):
                    self.request("stepOut", {"threadId": 6})
                stop = messages(self.output)[-1]["body"]
                self.assertEqual(stop["reason"], "pause")
                self.assertEqual(stop["threadId"], event_thread)
                self.assertIn("another thread or stack frame", stop["description"])

    def test_step_out_timeout_and_return_site_mismatch(self):
        self.setup_bounded()
        trace = {"frames": [{"bp": 0x480100, "ip": 0x2C1DE0},
                             {"bp": 0x480200, "ip": 0x2C21A1}], "stopped": "limit"}
        self.session.registers.return_value = {"ebp": 0x480100, "esp": 0x480000, "eip": 0x2C1DE0}
        self.session.read.return_value = b"y" * 64
        with patch.object(ets_dap.debug, "backtrace", return_value=trace):
            self.request("stepOut", {"threadId": 6})
            self.assertIn("differs", messages(self.output)[-1]["message"])
            self.session.run_until.assert_not_called()
            self.session.read.return_value = b"x" * 64
            self.session.run_until.return_value = {"reached": False, "watchdog_interrupted": True, "event": 1}
            self.request("stepOut", {"threadId": 6})
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "pause")

    def test_breakpoints_replace_only_their_own_source(self):
        self.setup_bounded()
        entries = self.set_breakpoints([{"line": 409}, {"line": 410}])
        self.assertTrue(entries[0]["verified"])
        self.assertTrue(entries[1]["verified"])
        other = self.set_breakpoints([{"line": 10}], r"C:\2KLA\Other.cpp")
        self.assertTrue(other[0]["verified"])
        self.set_breakpoints([], r"C:\2KLA\Other.cpp")
        self.assertTrue(self.adapter.breakpoints)
        self.set_breakpoints([])
        self.assertFalse(self.adapter.breakpoints)
        self.assertTrue(self.set_breakpoints([{"line": 10}], r"C:\2KLA\Other.cpp")[0]["verified"])

    def test_breakpoint_rejects_conditions_and_unresolved_lines(self):
        self.setup_bounded()
        entries = self.set_breakpoints([{"line": 409, "condition": "x"}, {"line": 0}])
        self.assertTrue(all(not entry["verified"] for entry in entries))
        self.image.resolve.side_effect = ValueError("ambiguous")
        self.assertIn("ambiguous", self.set_breakpoints([{"line": 409}])[0]["message"])
        self.assertFalse(self.adapter.breakpoints)

    def test_function_breakpoint_category_replacement_and_validation(self):
        self.setup_bounded()
        self.image.procedure.return_value = {"address": 0x2C21A1}
        self.request("setFunctionBreakpoints", {"breakpoints": [
            {"name": "CSRam::ShramRead"}, {"name": "CSRam::Write"}]})
        entries = messages(self.output)[-1]["body"]["breakpoints"]
        self.assertTrue(entries[0]["verified"])
        self.assertTrue(entries[1]["verified"])
        self.assertEqual(len(self.adapter.breakpoints["@function"]), 2)
        self.assertTrue(self.set_breakpoints([{"line": 409}])[0]["verified"])
        self.request("setFunctionBreakpoints", {"breakpoints": []})
        self.assertNotIn("@function", self.adapter.breakpoints)
        self.assertTrue(self.set_breakpoints([{"line": 409}])[0]["verified"])
        self.request("setFunctionBreakpoints", {"breakpoints": []})
        self.assertTrue(self.adapter.breakpoints)

    def test_function_breakpoint_real_nb11_and_unknown_symbol(self):
        self.attach("boundedDebug")
        self.adapter.image = ets_dap.debug.Image(ets_dap.debug.DEFAULT_IMAGE)
        self.request("setFunctionBreakpoints", {"breakpoints": [{"name": "CSRam::ShramRead"}]})
        entry = messages(self.output)[-1]["body"]["breakpoints"][0]
        self.assertTrue(entry["verified"])
        self.assertEqual(entry["instructionReference"], "0x002C21A1")
        self.request("setFunctionBreakpoints", {"breakpoints": [{"name": "NotAFunction"}]})
        self.assertFalse(messages(self.output)[-1]["body"]["breakpoints"][0]["verified"])

    def test_conditional_function_breakpoint_is_unverified(self):
        self.setup_bounded()
        self.request("setFunctionBreakpoints", {"breakpoints": [
            {"name": "CSRam::Write", "condition": "x"},
            {"name": "CSRam::Write", "hitCondition": "4"}]})
        self.assertTrue(all(not item["verified"] for item in messages(self.output)[-1]["body"]["breakpoints"]))
        self.image.procedure.assert_not_called()

    def test_instruction_breakpoint_validation_and_aliases(self):
        self.setup_bounded()
        self.request("setInstructionBreakpoints", {"breakpoints": [
            {"instructionReference": "0x2C21A0", "offset": 1},
            {"instructionReference": "0x2C21A1"}]})
        entries = messages(self.output)[-1]["body"]["breakpoints"]
        self.assertTrue(entries[0]["verified"])
        self.assertTrue(entries[1]["verified"])
        self.image.resolve.assert_called_with("0x2C21A1")
        self.assertEqual(len(self.adapter.breakpoints["@instruction"]), 2)
        self.request("setInstructionBreakpoints", {"breakpoints": [
            {"instructionReference": "invalid"}, {"instructionReference": "0x1", "offset": -2},
            {"instructionReference": "0x2C21A1", "condition": "x"}]})
        self.assertTrue(all(not item["verified"] for item in messages(self.output)[-1]["body"]["breakpoints"]))
        self.assertFalse(self.adapter.breakpoints)

    def test_real_image_instruction_breakpoint_in_idle_loop(self):
        self.attach("boundedDebug")
        self.adapter.image = ets_dap.debug.Image(ets_dap.debug.DEFAULT_IMAGE)
        self.request("setInstructionBreakpoints", {"breakpoints": [{"instructionReference": "0x362295"}]})
        entry = messages(self.output)[-1]["body"]["breakpoints"][0]
        self.assertTrue(entry["verified"])
        self.assertEqual(entry["instructionReference"], "0x00362295")

    def test_continue_hit_and_resume_steps_past_breakpoint(self):
        self.setup_bounded()
        self.set_breakpoints([{"line": 409}])
        self.session.run_until.side_effect = [
            {"reached": True, "console": "Hello"},
            {"reached": False, "watchdog_interrupted": True, "event": 1},
        ]
        self.session.execute.return_value = {"watchdog_interrupted": False, "event": 1}
        self.request("continue", {"threadId": 6})
        output = messages(self.output)
        self.assertEqual(output[-1]["body"]["reason"], "breakpoint")
        self.assertTrue(any(m.get("event") == "output" and m["body"]["output"] == "Hello" for m in output))
        self.set_breakpoints([{"line": 409}])
        self.request("continue", {"threadId": 6})
        self.session.execute.assert_called_once_with()
        self.assertEqual(self.session.run_until.call_count, 2)
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "pause")

    def test_interrupted_step_past_does_not_resume(self):
        self.setup_bounded()
        self.set_breakpoints([{"line": 409}])
        self.adapter.last_hit = (6, 0x2C21A1)
        self.session.execute.return_value = {"watchdog_interrupted": True, "event": 1}
        self.request("continue", {"threadId": 6})
        self.session.run_until.assert_not_called()
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "pause")

    def test_watchdog_at_breakpoint_address_reports_pause_not_hit(self):
        self.setup_bounded()
        self.set_breakpoints([{"line": 409}])
        protocol = ets_dap.debug.Session()
        protocol.command = Mock(return_value="1 1 1 2C21A1 0")
        self.session.run_until.return_value = protocol.execute(0x2C21A1)
        self.request("continue", {"threadId": 6})
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "pause")
        self.assertIsNone(self.adapter.last_hit)

    def test_watchdog_racing_verified_int3_keeps_hit_for_resume(self):
        self.setup_multi()
        self.set_breakpoints([{"line": 409}, {"line": 410}])
        protocol = ets_dap.debug.Session()
        protocol.command = Mock(return_value="1 1 3 2C21A1 1")
        hit = protocol.execute_many([0x2C21A1, 0x2C21B1], 5)
        self.session.run_until_many.side_effect = [
            hit, {"reached": False, "watchdog_interrupted": True, "event": 1}]
        self.session.execute.return_value = {"watchdog_interrupted": False, "event": 1}
        self.session.registers.return_value = {"eip": 0x2C21A3}
        self.request("continue", {"threadId": 6})
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "breakpoint")
        self.assertEqual(self.adapter.last_hit, (6, 0x2C21A1))
        self.request("continue", {"threadId": 6})
        self.session.execute.assert_called_once_with()
        self.assertEqual(self.session.run_until_many.call_count, 2)

    def test_thread_switch_while_stepping_past_does_not_resume(self):
        self.setup_bounded()
        self.set_breakpoints([{"line": 409}])
        self.adapter.last_hit = (6, 0x2C21A1)
        self.session.execute.return_value = {"watchdog_interrupted": False, "event": 1}
        self.session.command.side_effect = ["MODE", "7 7", "7 7"]
        self.request("continue", {"threadId": 6})
        self.session.run_until.assert_not_called()
        stopped = messages(self.output)[-1]["body"]
        self.assertEqual(stopped["threadId"], 7)
        self.assertIn("thread changed", stopped["description"])

    def test_real_image_resolves_absolute_source_breakpoint_offline(self):
        image = ets_dap.debug.Image(ets_dap.debug.DEFAULT_IMAGE)
        location = image.location(0x2C21A1)["source_candidates"][0]
        self.adapter.image = image
        self.adapter.mode = "boundedDebug"
        self.adapter.session = self.session
        entries = self.set_breakpoints([{"line": location["line"]}], location["file"])
        self.assertTrue(entries[0]["verified"])
        self.assertEqual(entries[0]["instructionReference"], "0x002C21A1")

    def test_instruction_step_and_unsupported_granularity(self):
        self.setup_bounded()
        self.session.execute.return_value = {"watchdog_interrupted": False, "event": 1}
        self.request("stepIn", {"threadId": 6, "granularity": "statement"})
        self.assertFalse(messages(self.output)[-1]["success"])
        self.request("stepIn", {"threadId": 6, "granularity": "instruction"})
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "step")
        self.session.execute.assert_called_once_with()

    def test_source_step_stops_on_next_line(self):
        self.setup_bounded()
        self.session.execute.return_value = {"watchdog_interrupted": False, "event": 1}
        self.session.registers.side_effect = [{"eip": 10}, {"eip": 10}, {"eip": 11}, {"eip": 12}]
        self.image.location.side_effect = lambda ip: {
            "source_candidates": [{"file": r"C:\2KLA\Sram.cpp", "line": 409 if ip < 12 else 410}]}
        self.request("stepIn", {"threadId": 6})
        self.assertEqual(self.session.execute.call_count, 2)
        stopped = messages(self.output)[-1]["body"]
        self.assertEqual(stopped["reason"], "step")
        self.assertIn("different source line", stopped["description"])

    def test_source_step_stops_on_configured_breakpoint(self):
        self.setup_bounded()
        self.set_breakpoints([{"line": 409}])
        self.session.execute.return_value = {"watchdog_interrupted": False, "event": 1}
        self.session.registers.side_effect = [{"eip": 10}, {"eip": 10}, {"eip": 0x2C21A1}]
        self.image.location.return_value = {"source_candidates": [{"file": r"C:\2KLA\Sram.cpp", "line": 409}]}
        self.request("stepIn", {"threadId": 6})
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "breakpoint")
        self.assertEqual(self.adapter.last_hit, (6, 0x2C21A1))

    def test_source_step_budget_stops_after_64_instructions(self):
        self.setup_bounded()
        self.session.execute.return_value = {"watchdog_interrupted": False, "event": 1}
        self.session.registers.return_value = {"eip": 10}
        self.image.location.return_value = {"source_candidates": [{"file": r"C:\2KLA\Sram.cpp", "line": 409}]}
        with patch.object(ets_dap.time, "monotonic", return_value=0):
            self.request("stepIn", {"threadId": 6})
        self.assertEqual(self.session.execute.call_count, 64)
        self.assertIn("limit", messages(self.output)[-1]["body"]["description"])

    def test_source_step_time_budget_stops_without_another_instruction(self):
        self.setup_bounded()
        self.session.execute.return_value = {"watchdog_interrupted": False, "event": 1}
        self.session.registers.return_value = {"eip": 10}
        self.image.location.return_value = {"source_candidates": [{"file": r"C:\2KLA\Sram.cpp", "line": 409}]}
        with patch.object(ets_dap.time, "monotonic", side_effect=[0, 0, 6]):
            self.request("stepIn", {"threadId": 6})
        self.session.execute.assert_called_once()
        self.assertIn("limit", messages(self.output)[-1]["body"]["description"])

    def test_source_step_stops_on_non_step_event(self):
        self.setup_bounded()
        self.session.execute.return_value = {"watchdog_interrupted": False, "event": 3}
        self.session.registers.return_value = {"eip": 10}
        self.image.location.return_value = {"source_candidates": [{"file": r"C:\2KLA\Sram.cpp", "line": 409}]}
        self.request("stepIn", {"threadId": 6})
        self.session.execute.assert_called_once()
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "exception")

    def test_source_step_unavailable_start_does_not_execute(self):
        self.setup_bounded()
        self.session.registers.return_value = {"eip": 10}
        self.image.location.return_value = {"source_candidates": []}
        self.session.command.reset_mock()
        self.request("stepIn", {"threadId": 6})
        self.session.execute.assert_not_called()
        self.assertIn("unavailable", messages(self.output)[-1]["message"])
        self.assertFalse(self.adapter.state_unconfirmed)
        self.session.command.assert_not_called()

    def test_source_step_thread_switch_does_not_keep_stepping(self):
        self.setup_bounded()
        self.session.execute.return_value = {"watchdog_interrupted": False, "event": 1}
        self.session.registers.return_value = {"eip": 10}
        self.image.location.return_value = {"source_candidates": [{"file": r"C:\2KLA\Sram.cpp", "line": 409}]}
        self.session.command.side_effect = ["MODE", "7 7", "7 7"]
        self.request("stepIn", {"threadId": 6})
        self.session.execute.assert_called_once()
        stopped = messages(self.output)[-1]["body"]
        self.assertEqual(stopped["threadId"], 7)
        self.assertIn("thread changed", stopped["description"])

    def test_source_step_unknown_line_is_explicit_pause(self):
        self.setup_bounded()
        self.session.execute.return_value = {"watchdog_interrupted": False, "event": 1}
        self.session.registers.side_effect = [{"eip": 10}, {"eip": 10}, {"eip": 11}]
        self.image.location.side_effect = [
            {"source_candidates": [{"file": r"C:\2KLA\Sram.cpp", "line": 409}]},
            {"source_candidates": [{"file": r"C:\2KLA\Sram.cpp", "line": 409}]},
            {"source_candidates": []}]
        self.request("stepIn", {"threadId": 6})
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "pause")
        self.assertIn("unavailable", messages(self.output)[-1]["body"]["description"])

    def test_execution_failure_blocks_further_operations(self):
        self.setup_bounded()
        self.adapter.continue_until_pause = True
        self.session.run_until.side_effect = TimeoutError("target state unconfirmed")
        self.request("continue", {"threadId": 6})
        self.assertTrue(any("unconfirmed" in message.get("body", {}).get("output", "")
                            for message in messages(self.output)))
        self.request("threads")
        self.assertIn("unconfirmed", messages(self.output)[-1]["message"])
        self.request("continue", {"threadId": 6})
        self.session.run_until.assert_called_once()

    def test_breakpoint_mismatch_refuses_execution(self):
        self.setup_bounded()
        self.set_breakpoints([{"line": 409}])
        self.session.read.return_value = b"y" * 64
        self.request("continue", {"threadId": 6})
        self.assertTrue(any("differs" in message.get("body", {}).get("output", "")
                            for message in messages(self.output)))
        self.session.run_until.assert_not_called()

    def test_running_execution_responds_immediately_and_blocks_other_requests(self):
        self.setup_bounded()
        entered, release = threading.Event(), threading.Event()
        def run_until(address, seconds):
            entered.set()
            if not release.wait(5):
                raise TimeoutError("test execution not released")
            return {"reached": False, "watchdog_interrupted": True, "event": 1}
        self.session.run_until.side_effect = run_until
        try:
            self.request("continue", {"threadId": 6}, wait=False)
            self.assertTrue(entered.wait(5))
            output = messages(self.output)
            self.assertEqual(output[-2]["command"], "continue")
            self.assertTrue(output[-2]["success"])
            self.assertEqual(output[-1]["event"], "continued")
            self.request("threads", wait=False)
            self.assertIn("in progress", messages(self.output)[-1]["message"])
        finally:
            release.set()
            worker = self.adapter.worker
            if worker:
                worker.join(timeout=5)
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "pause")

    def test_running_breakpoint_changes_apply_at_next_confirmed_boundary(self):
        self.setup_multi()
        self.adapter.continue_until_pause = True
        entered, release = threading.Event(), threading.Event()
        def run_slice(address, seconds):
            if address == 0:
                entered.set()
                if not release.wait(5):
                    raise TimeoutError("test execution not released")
                return {"reached": False, "watchdog_interrupted": True, "event": 1}
            return {"reached": True, "event": 3, "address": address}
        self.session.run_until.side_effect = run_slice
        try:
            self.request("continue", {"threadId": 6}, wait=False)
            self.assertTrue(entered.wait(5))
            self.request("setBreakpoints", {"source": {"path": r"C:\2KLA\Sram.cpp"},
                                            "breakpoints": [{"line": 409}]}, seq=101, wait=False)
            self.request("setBreakpoints", {"source": {"path": r"C:\2KLA\Sram.cpp"},
                                            "breakpoints": [{"line": 410}]}, seq=102, wait=False)
            self.assertFalse(any(m.get("request_seq") in (101, 102) for m in messages(self.output)))
        finally:
            worker = self.adapter.worker
            release.set()
            if worker:
                worker.join(timeout=5)
                self.assertFalse(worker.is_alive())
        replies = [m for m in messages(self.output) if m.get("request_seq") in (101, 102)]
        self.assertEqual([m["request_seq"] for m in replies], [101, 102])
        self.assertTrue(all(m["body"]["breakpoints"][0]["verified"] for m in replies))
        self.assertEqual(self.session.run_until.call_args_list[-1].args, (0x2C21B1, 5))
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "breakpoint")

    def test_pending_breakpoint_change_fails_if_execution_state_unconfirmed(self):
        self.setup_bounded()
        entered, release = threading.Event(), threading.Event()
        def fail_slice(address, seconds):
            entered.set()
            if not release.wait(5):
                raise TimeoutError("test execution not released")
            raise TimeoutError("target state unconfirmed")
        self.session.run_until.side_effect = fail_slice
        try:
            self.request("continue", {"threadId": 6}, wait=False)
            self.assertTrue(entered.wait(5))
            self.request("setBreakpoints", {"source": {"path": r"C:\2KLA\Sram.cpp"},
                                            "breakpoints": [{"line": 409}]}, seq=103, wait=False)
        finally:
            worker = self.adapter.worker
            release.set()
            if worker:
                worker.join(timeout=5)
                self.assertFalse(worker.is_alive())
        reply = next(m for m in messages(self.output) if m.get("request_seq") == 103)
        self.assertFalse(reply["success"])
        self.assertIn("unconfirmed", reply["message"])
        self.assertFalse(self.adapter.breakpoints)

    def test_pending_function_breakpoint_applied_when_pause_stops_execution(self):
        self.setup_multi()
        self.adapter.continue_until_pause = True
        entered, release = threading.Event(), threading.Event()
        def run_slice(address, seconds):
            entered.set()
            if not release.wait(5):
                raise TimeoutError("test execution not released")
            return {"reached": False, "watchdog_interrupted": True, "event": 1}
        self.session.run_until.side_effect = run_slice
        try:
            self.request("continue", {"threadId": 6}, wait=False)
            self.assertTrue(entered.wait(5))
            self.request("setFunctionBreakpoints", {"breakpoints": [{"name": "Read"}]},
                         seq=104, wait=False)
            self.request("pause", {"threadId": 6}, wait=False)
        finally:
            worker = self.adapter.worker
            release.set()
            if worker:
                worker.join(timeout=5)
                self.assertFalse(worker.is_alive())
        reply = next(m for m in messages(self.output) if m.get("request_seq") == 104)
        self.assertTrue(reply["body"]["breakpoints"][0]["verified"])
        self.assertEqual(self.adapter.breakpoint_addresses(), [0x2C21A1])
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "pause")

    def test_continuous_run_hides_time_slices_and_follows_event_thread(self):
        self.setup_bounded()
        self.adapter.continue_until_pause = True
        self.session.run_until.side_effect = [
            {"reached": False, "watchdog_interrupted": True, "event": 1},
            {"reached": False, "budget_expired": True},
            {"reached": False, "event": 255, "unsupported_monitor_call": 209}]
        self.session.command.side_effect = ["MODE", "7 7", "MODE", "8 8", "MODE", "8 8"]
        self.request("continue", {"threadId": 6})
        self.assertEqual(self.session.run_until.call_count, 3)
        stops = [m["body"] for m in messages(self.output) if m.get("event") == "stopped"]
        self.assertEqual(len(stops), 2)  # Initial attach and the unsupported callback.
        self.assertEqual(stops[-1]["reason"], "exception")
        self.assertEqual(stops[-1]["threadId"], 8)

    def test_continuous_run_stops_on_verified_breakpoint(self):
        self.setup_bounded()
        self.adapter.continue_until_pause = True
        self.set_breakpoints([{"line": 409}])
        self.session.run_until.side_effect = [
            {"reached": False, "watchdog_interrupted": True, "event": 1},
            {"reached": True, "event": 3, "address": 0x2C21A1}]
        self.request("continue", {"threadId": 6})
        self.assertEqual(self.session.run_until.call_count, 2)
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "breakpoint")

    def test_execution_failure_surfaces_recovery_guidance_and_blocks_requests(self):
        self.setup_bounded()
        self.session.run_until.side_effect = TimeoutError("monitor did not confirm stop")
        self.request("continue", {"threadId": 6})
        events = messages(self.output)
        error = next(item["body"]["output"] for item in events
                     if item.get("event") == "output" and item["body"]["category"] == "stderr")
        self.assertIn("monitor did not confirm stop", error)
        self.assertIn("Preserve any recovery records", error)
        self.assertIn("do not retry", error)
        self.assertEqual(events[-1]["event"], "terminated")
        self.assertTrue(self.adapter.state_unconfirmed)
        self.request("threads")
        self.assertIn("unconfirmed", messages(self.output)[-1]["message"])

    def test_continuous_run_does_not_hide_interrupted_breakpoint_step(self):
        self.setup_bounded()
        self.adapter.continue_until_pause = True
        self.set_breakpoints([{"line": 409}])
        self.adapter.last_hit = (6, 0x2C21A1)
        self.session.execute.return_value = {"watchdog_interrupted": True, "event": 1}
        self.request("continue", {"threadId": 6})
        self.session.execute.assert_called_once()
        self.session.run_until.assert_not_called()
        self.assertEqual(messages(self.output)[-1]["body"]["reason"], "pause")

    def test_continuous_run_pause_waits_for_confirmed_slice_stop(self):
        self.setup_bounded()
        self.adapter.continue_until_pause = True
        entered, release = threading.Event(), threading.Event()
        def run_until(address, seconds):
            entered.set()
            if not release.wait(5):
                raise TimeoutError("test execution not released")
            return {"reached": False, "watchdog_interrupted": True, "event": 1}
        self.session.run_until.side_effect = run_until
        try:
            self.request("continue", {"threadId": 6}, wait=False)
            self.assertTrue(entered.wait(5))
            self.request("pause", {"threadId": 6}, wait=False)
            self.assertTrue(messages(self.output)[-1]["success"])
            self.assertTrue(self.adapter.worker.is_alive())
        finally:
            release.set()
            worker = self.adapter.worker
            if worker:
                worker.join(timeout=5)
        self.session.run_until.assert_called_once()
        self.assertIn("Pause requested", messages(self.output)[-1]["body"]["description"])

    def test_disconnect_waits_for_bounded_execution(self):
        self.setup_bounded()
        self.adapter.continue_until_pause = True
        entered, release, disconnect_done = threading.Event(), threading.Event(), threading.Event()
        def run_until(address, seconds):
            entered.set()
            if not release.wait(5):
                raise TimeoutError("test execution not released")
            return {"reached": False, "watchdog_interrupted": True, "event": 1}
        self.session.run_until.side_effect = run_until
        self.request("continue", {"threadId": 6}, wait=False)
        self.assertTrue(entered.wait(5))
        def disconnect():
            try:
                self.request("disconnect", wait=False)
            finally:
                disconnect_done.set()
        thread = threading.Thread(target=disconnect)
        thread.start()
        try:
            self.assertFalse(disconnect_done.wait(0.1))
            self.session.close.assert_not_called()
        finally:
            release.set()
            thread.join(timeout=5)
        self.assertTrue(disconnect_done.is_set())
        self.session.close.assert_called_once()
        events = [m["event"] for m in messages(self.output) if m["type"] == "event"]
        self.assertEqual(events[-2:], ["stopped", "terminated"])

    def test_event_thread_updates_after_stop(self):
        self.setup_bounded()
        self.session.run_until.return_value = {"reached": False, "event": 3}
        self.session.command.side_effect = ["MODE", "7 7"]
        self.request("continue", {"threadId": 6})
        self.assertEqual(messages(self.output)[-1]["body"]["threadId"], 7)
        self.session.thread_list.return_value = {
            "threads": [{"id": 7, "name": "", "priority": None}],
            "selected": 7, "event": 7}
        self.request("threads")
        self.assertEqual(messages(self.output)[-1]["body"]["threads"][0]["id"], 7)

    def test_framing_rejects_bad_data(self):
        for data in (b"Content-Length: nope\r\n\r\n", b"Content-Length: 3\r\n\r\n{}",
                     b"Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
                     b"Content-Length: 2\r\n\r\n[]"):
            with self.subTest(data=data), self.assertRaises(ets_dap.ProtocolError):
                ets_dap.read_message(io.BytesIO(data))

    def test_subprocess_protocol_never_connects(self):
        requests = b"".join(wire(message) for message in (
            {"seq": 1, "type": "request", "command": "initialize"},
            {"seq": 2, "type": "request", "command": "launch"},
            {"seq": 3, "type": "request", "command": "disconnect"},
        ))
        process = subprocess.run([sys.executable, "-B", "ets_dap.py"], input=requests,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
        self.assertEqual(process.returncode, 0, process.stderr.decode())
        output = messages(io.BytesIO(process.stdout))
        self.assertTrue(output[0]["success"])
        self.assertFalse(output[1]["success"])
        self.assertTrue(output[2]["success"])
        self.assertEqual(output[3]["event"], "terminated")

    def test_subprocess_fake_lpt_attach_is_offline_and_warns_about_driver(self):
        requests = [
            {"seq": 1, "type": "request", "command": "initialize"},
            {"seq": 2, "type": "request", "command": "attach", "arguments": {
                "mode": "inspectStopped", "port": "LPT1"}},
            {"seq": 3, "type": "request", "command": "configurationDone"},
            {"seq": 4, "type": "request", "command": "disconnect"},
        ]
        fixture = Path("vscode-extension") / "test" / "fake-bridge" / "ets_dap.py"
        process = subprocess.run([sys.executable, "-B", str(fixture)],
                                 input=b"".join(wire(item) for item in requests),
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
        self.assertEqual(process.returncode, 0, process.stderr.decode())
        output = messages(io.BytesIO(process.stdout))
        responses = [item for item in output if item["type"] == "response"]
        self.assertTrue(all(item["success"] for item in responses), responses)
        diagnostic = next(item["body"]["output"] for item in output
                          if item["type"] == "event" and item["event"] == "output")
        self.assertIn("Debugger port: LPT1", diagnostic)
        self.assertIn("compatible vendor I/O driver", diagnostic)
        self.assertIn("offline-probed", diagnostic)
        self.assertIn("actual LPT/driver operation is unverified", diagnostic)

    def test_subprocess_fake_memory_write_and_readback(self):
        requests = [
            {"seq": 1, "type": "request", "command": "initialize"},
            {"seq": 2, "type": "request", "command": "attach", "arguments": {
                "mode": "boundedDebug", "enableMemoryWrites": True,
                "memoryWriteRanges": [{"start": "0x480000", "end": "0x480100"}]}},
            {"seq": 3, "type": "request", "command": "writeMemory", "arguments": {
                "memoryReference": "0x480020", "data": "qrs="}},
            {"seq": 4, "type": "request", "command": "readMemory", "arguments": {
                "memoryReference": "0x480020", "count": 2}},
            {"seq": 5, "type": "request", "command": "disconnect"},
        ]
        fixture = Path("vscode-extension") / "test" / "fake-bridge" / "ets_dap.py"
        process = subprocess.run([sys.executable, "-B", str(fixture)],
                                 input=b"".join(wire(item) for item in requests),
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
        self.assertEqual(process.returncode, 0, process.stderr.decode())
        responses = {item["request_seq"]: item for item in messages(io.BytesIO(process.stdout))
                     if item["type"] == "response"}
        self.assertTrue(all(item["success"] for item in responses.values()), responses)
        self.assertEqual(responses[3]["body"]["bytesWritten"], 2)
        self.assertEqual(responses[4]["body"]["data"], "qrs=")

    def test_subprocess_fake_typed_local_write(self):
        fixture = Path("vscode-extension") / "test" / "fake-bridge" / "ets_dap.py"
        process = subprocess.Popen([sys.executable, "-B", str(fixture)],
                                   env=dict(os.environ, ETS_FAKE_LOCAL_FRAME="1"),
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE)
        sequence = 0

        def request(command, arguments=None):
            nonlocal sequence
            sequence += 1
            process.stdin.write(wire({"seq": sequence, "type": "request", "command": command,
                                      "arguments": arguments or {}}))
            process.stdin.flush()
            while True:
                message = ets_dap.read_message(process.stdout)
                self.assertIsNotNone(message)
                if message.get("request_seq") == sequence:
                    self.assertTrue(message["success"], message)
                    return message.get("body", {})

        try:
            request("initialize")
            request("attach", {"mode": "boundedDebug", "enableMemoryWrites": True})
            trace = request("stackTrace", {"threadId": 6})
            frame = trace["stackFrames"][0]["id"]
            scopes = request("scopes", {"frameId": frame})
            reference = scopes["scopes"][0]["variablesReference"]
            result = request("setVariable", {"variablesReference": reference, "name": "nSize", "value": "123"})
            self.assertEqual(result["value"], "123")
            result = request("readMemory", {"memoryReference": "0x4800fc", "count": 4})
            self.assertEqual(result["data"], "ewAAAA==")
            request("disconnect")
            process.stdin.close()
            process.wait(timeout=20)
            self.assertEqual(process.returncode, 0, process.stderr.read().decode())
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            if not process.stdin.closed:
                process.stdin.close()
            process.stdout.close()
            process.stderr.close()

    def test_subprocess_fake_backend_full_debug_session(self):
        requests = [
            {"seq": 1, "type": "request", "command": "initialize"},
            {"seq": 2, "type": "request", "command": "attach",
             "arguments": {"mode": "boundedDebug", "port": "COM2", "sourceFileMap": {
                 r"C:\2KLA\GUI": r"D:\checkout"}}},
            {"seq": 3, "type": "request", "command": "setBreakpoints",
             "arguments": {"source": {"path": r"D:\checkout\Guisys\Sram.cpp"},
                           "breakpoints": [{"line": 409}, {"line": 410}]}},
            {"seq": 4, "type": "request", "command": "configurationDone"},
            {"seq": 5, "type": "request", "command": "continue",
             "arguments": {"threadId": 6}},
            {"seq": 6, "type": "request", "command": "stackTrace",
             "arguments": {"threadId": 6}},
            {"seq": 7, "type": "request", "command": "stepIn",
             "arguments": {"threadId": 6, "granularity": "line"}},
            {"seq": 8, "type": "request", "command": "stackTrace",
             "arguments": {"threadId": 6}},
            {"seq": 9, "type": "request", "command": "disconnect"},
        ]
        fixture = Path("vscode-extension") / "test" / "fake-bridge" / "ets_dap.py"
        process = subprocess.Popen([sys.executable, "-B", str(fixture)],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE)
        output = []
        try:
            for request in requests:
                process.stdin.write(wire(request))
                process.stdin.flush()
                response_seen = False
                stopped_seen = request["command"] not in ("configurationDone", "continue", "stepIn")
                while not (response_seen and stopped_seen):
                    message = ets_dap.read_message(process.stdout)
                    self.assertIsNotNone(message, "Adapter closed before responding")
                    output.append(message)
                    if message.get("request_seq") == request["seq"]:
                        self.assertTrue(message["success"], message)
                        response_seen = True
                    if message.get("event") == "stopped":
                        stopped_seen = True
            process.stdin.close()
            process.wait(timeout=20)
            self.assertEqual(process.returncode, 0, process.stderr.read().decode())
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            if not process.stdin.closed:
                process.stdin.close()
            process.stdout.close()
            process.stderr.close()
        responses = {message["request_seq"]: message for message in output
                     if message["type"] == "response"}
        self.assertTrue(all(response["success"] for response in responses.values()))
        entries = responses[3]["body"]["breakpoints"]
        self.assertTrue(entries[0]["verified"])
        self.assertTrue(entries[1]["verified"])
        self.assertEqual(responses[6]["body"]["stackFrames"][0]["line"], 409)
        self.assertEqual(responses[6]["body"]["stackFrames"][0]["source"]["path"],
                         r"D:\checkout\Guisys\Sram.cpp")
        self.assertEqual(responses[8]["body"]["stackFrames"][0]["line"], 410)
        self.assertTrue(any(message.get("event") == "stopped" and
                            message["body"]["reason"] == "breakpoint" for message in output))
        self.assertTrue(any(message.get("event") == "output" and
                            "Debugger port: COM2" in message["body"]["output"] for message in output))

    def test_subprocess_array_locals_use_real_symbols_and_simulated_stack(self):
        fixture = Path("vscode-extension") / "test" / "fake-bridge" / "ets_dap.py"
        env = dict(os.environ, ETS_FAKE_ARRAY_FRAME="1")
        process = subprocess.Popen([sys.executable, "-B", str(fixture)], env=env,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE)
        sequence = 0

        def request(command, arguments=None, wait_for_stop=False):
            nonlocal sequence
            sequence += 1
            process.stdin.write(wire({"seq": sequence, "type": "request",
                                      "command": command, "arguments": arguments or {}}))
            process.stdin.flush()
            response, stopped = None, False
            while response is None or (wait_for_stop and not stopped):
                message = ets_dap.read_message(process.stdout)
                self.assertIsNotNone(message, "Adapter closed before responding")
                if message.get("request_seq") == sequence:
                    self.assertTrue(message["success"], message)
                    response = message.get("body", {})
                if message.get("event") == "stopped":
                    if command == "stepOut":
                        self.assertEqual(message["body"]["reason"], "step")
                    stopped = True
            return response

        try:
            request("initialize")
            request("attach", {"mode": "boundedDebug"})
            request("configurationDone", wait_for_stop=True)
            trace = request("stackTrace", {"threadId": 6})
            self.assertEqual(trace["stackFrames"][0]["line"], 156)
            request("scopes", {"frameId": 1})
            locals_ = request("variables", {"variablesReference": 1})["variables"]
            handles = next(value for value in locals_ if value["name"] == "hHandles")
            self.assertEqual(handles["indexedVariables"], 3)
            elements = request("variables", {"variablesReference": handles["variablesReference"]})
            self.assertEqual([item["value"] for item in elements["variables"]],
                             ["0x00000100", "0x00000200", "0x00000300"])
            watch = request("evaluate", {"frameId": 1, "expression": "hHandles[1]",
                                         "context": "watch"})
            self.assertEqual(watch["memoryReference"], "0x00000200")
            request("stepOut", {"threadId": 6}, wait_for_stop=True)
            trace = request("stackTrace", {"threadId": 6})
            self.assertEqual(trace["stackFrames"][0]["instructionPointerReference"], "0x002C21AB")
            request("disconnect")
            process.stdin.close()
            process.wait(timeout=20)
            self.assertEqual(process.returncode, 0, process.stderr.read().decode())
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            if not process.stdin.closed:
                process.stdin.close()
            process.stdout.close()
            process.stderr.close()

    def test_subprocess_struct_locals_use_real_symbols_and_simulated_stack(self):
        fixture = Path("vscode-extension") / "test" / "fake-bridge" / "ets_dap.py"
        env = dict(os.environ, ETS_FAKE_STRUCT_FRAME="1")
        process = subprocess.Popen([sys.executable, "-B", str(fixture)], env=env,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE)
        sequence = 0

        def request(command, arguments=None, wait_for_stop=False):
            nonlocal sequence
            sequence += 1
            process.stdin.write(wire({"seq": sequence, "type": "request",
                                      "command": command, "arguments": arguments or {}}))
            process.stdin.flush()
            response, stopped = None, False
            while response is None or (wait_for_stop and not stopped):
                message = ets_dap.read_message(process.stdout)
                self.assertIsNotNone(message, "Adapter closed before responding")
                if message.get("request_seq") == sequence:
                    self.assertTrue(message["success"], message)
                    response = message.get("body", {})
                if message.get("event") == "stopped":
                    stopped = True
            return response

        try:
            request("initialize")
            request("attach", {"mode": "inspectStopped"})
            request("configurationDone", wait_for_stop=True)
            trace = request("stackTrace", {"threadId": 6})
            self.assertEqual(trace["stackFrames"][0]["name"], "CFile::Open")
            locals_ = request("variables", {"variablesReference": 1})["variables"]
            structure = next(value for value in locals_ if value["name"] == "sa")
            self.assertEqual(structure["namedVariables"], 3)
            members = request("variables", {"variablesReference": structure["variablesReference"]})
            self.assertEqual([(v["name"], v["value"]) for v in members["variables"]],
                             [("nLength", "12"), ("lpSecurityDescriptor", "0x00001234"),
                              ("bInheritHandle", "-1")])
            watch = request("evaluate", {"frameId": 1, "expression": "sa.nLength", "context": "watch"})
            self.assertEqual(watch["result"], "12")
            request("disconnect")
            process.stdin.close()
            process.wait(timeout=20)
            self.assertEqual(process.returncode, 0, process.stderr.read().decode())
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            if not process.stdin.closed:
                process.stdin.close()
            process.stdout.close()
            process.stderr.close()


if __name__ == "__main__":
    unittest.main()
