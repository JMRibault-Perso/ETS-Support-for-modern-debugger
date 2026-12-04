"""Offline tests running the installed loader with every transport import replaced."""

import hashlib
import os
from pathlib import Path
import struct
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import ets_debug


def fixture_image():
    data = bytearray(0x600)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x14C, 3, 0, 0, 0, 224, 0x102)
    optional = 0x98
    struct.pack_into("<H", data, optional, 0x10B)
    struct.pack_into("<IIIIII", data, optional + 4, 512, 512, 4096, 0x1000, 0x1000, 0x2000)
    struct.pack_into("<III", data, optional + 28, 0x100000, 0x1000, 0x200)
    struct.pack_into("<II", data, optional + 56, 0x4000, 0x200)
    struct.pack_into("<H", data, optional + 68, 0x82)
    struct.pack_into("<IIIIII", data, optional + 72, 0x1000, 0x1000, 0x1000, 0x1000, 0, 16)
    for index, (name, virtual_size, rva, raw_size, raw, flags) in enumerate((
        (b"CODE", 512, 0x1000, 512, 0x200, 0x60000020),
        (b"DATA", 512, 0x2000, 512, 0x400, 0xC0000040),
        (b".stack", 4096, 0x3000, 0, 0, 0xC0000080),
    )):
        struct.pack_into("<8sIIIIIIHHI", data, optional + 224 + index * 40,
                         name, virtual_size, rva, raw_size, raw, 0, 0, 0, 0, flags)
    data[0x200:0x400] = b"\xEB\x0C" + b"ETS-TEST-ONLY"[:12] + b"\xEB\xFE" + b"\x90" * 496
    data[0x400:0x600] = bytes(range(256)) * 2
    return bytes(data)


@unittest.skipUnless(os.environ.get("ETS_LOADER_FIXTURE"), "requires compiled offline-only native fixture")
class LoaderTests(unittest.TestCase):
    def setUp(self):
        self.helper = Path(os.environ["ETS_LOADER_FIXTURE"]).resolve()
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.image = Path(self.temporary.name) / "fixture.exe"
        self.image.write_bytes(fixture_image())
        self.assertFalse((self.helper.parent / "EtsPendingDownload.bin").exists())
        self.addCleanup(self.cleanup_simulated_record)

    def cleanup_simulated_record(self):
        probe = self.helper.parent / "EtsPendingDownloadProbe.bin"
        if probe.exists():
            record = probe.read_bytes()
            self.assertEqual(record[:20], struct.pack("<IIIII", 0x45544450, 1, 1, 0x300000, 0x380000))
            self.assertEqual(record[20:84].decode(), hashlib.sha256(self.image.read_bytes()).hexdigest())
            self.assertIn(b"\xCC" * 32 + b"\x11" * 32, record)
            self.assertIn(b"\xCC" * 32 + b"\x22" * 32, record)
            probe.unlink()
        marker = self.helper.parent / "EtsPendingDownload.bin"
        if marker.exists():
            record = marker.read_text().splitlines()
            self.assertEqual(record[:2], ["ETS-DOWNLOAD-1", hashlib.sha256(self.image.read_bytes()).hexdigest()])
            snapshot = Path(record[2])
            self.assertEqual(snapshot.parent, self.helper.parent)
            self.assertEqual(snapshot.read_bytes(), self.image.read_bytes())
            snapshot.unlink()
            marker.unlink()

    def run_loader(self, *arguments, success=True):
        result = subprocess.run([str(self.helper), str(self.image), *arguments],
                                cwd=self.helper.parent, stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
        self.assertIn("OFFLINE loader audit", result.stdout)
        return result.stdout + result.stderr

    def test_initialized_sections_and_entry_jump(self):
        output = self.run_loader("guarded", hashlib.sha256(self.image.read_bytes()).hexdigest())
        self.assertIn("BRIDGE DOWNLOADED", output)
        self.assertIn("snapshot is pinned", output)
        self.assertIn("BRIDGE STOP 1 0 1 10100E 0", output)
        self.assertFalse((self.helper.parent / "EtsPendingDownload.bin").exists())
        self.assertFalse((self.helper.parent / "EtsPendingBreakpoint.bin").exists())
        self.assertEqual(list(self.helper.parent.glob("ets????.tmp")), [])

    def test_file_alignment_padding_is_not_initialized_target_data(self):
        data = bytearray(self.image.read_bytes())
        struct.pack_into("<I", data, 0x98 + 224 + 8, 510)
        data[0x3FE:0x400] = b"\xDE\xAD"
        self.image.write_bytes(data)
        self.assertIn("BRIDGE DOWNLOADED",
                      self.run_loader("guarded", hashlib.sha256(data).hexdigest()))

    def test_console_image_with_ets_entry_signature(self):
        data = bytearray(self.image.read_bytes())
        struct.pack_into("<H", data, 0x98 + 68, 3)
        data[0x202:0x206] = b"INT3"
        code, initialized_data = data[0x200:0x400], data[0x400:0x600]
        data[0x200:] = b"\0" * (0x1400 - 0x200)
        struct.pack_into("<I", data, 0x98 + 224 + 20, 0x1000)
        struct.pack_into("<I", data, 0x98 + 224 + 40 + 20, 0x1200)
        data[0x1000:0x1200], data[0x1200:0x1400] = code, initialized_data
        self.image.write_bytes(data)
        self.assertIn("BRIDGE DOWNLOADED",
                      self.run_loader("guarded", hashlib.sha256(data).hexdigest()))

    def test_failed_or_omitted_writes_are_detected(self):
        for fault in ("verified-fail-write", "verified-omit-write", "verified-fail-register"):
            with self.subTest(fault=fault):
                output = self.run_loader(fault, "2")
                self.assertIn("Loader verification failed", output)
                self.assertIn("injected=1", output)

    def test_protocol_boundary_refuses_further_traffic(self):
        result = subprocess.run([str(self.helper), "--protocol-tests"],
                                cwd=self.helper.parent, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("latched refusal", result.stdout)

    def test_failed_guarded_download_preserves_record_and_blocks_access(self):
        digest = hashlib.sha256(self.image.read_bytes()).hexdigest()
        output = self.run_loader("guarded", digest, "omit-write", "2", success=False)
        self.assertIn("Loader verification failed", output)
        marker = self.helper.parent / "EtsPendingDownload.bin"
        record = marker.read_text().splitlines()
        self.assertEqual(record[:2], ["ETS-DOWNLOAD-1", digest])
        snapshot = Path(record[2])
        self.assertEqual(snapshot.parent, self.helper.parent)
        self.assertEqual(snapshot.read_bytes(), self.image.read_bytes())
        blocked = subprocess.run([str(self.helper), str(self.image), "guarded", digest],
                                 cwd=self.helper.parent, capture_output=True, text=True, timeout=10)
        self.assertNotEqual(blocked.returncode, 0)
        self.assertIn("download record", blocked.stderr)
        self.assertNotIn("OFFLINE loader audit", blocked.stdout)

    def test_bootstrap_register_corruption_preserves_record(self):
        digest = hashlib.sha256(self.image.read_bytes()).hexdigest()
        output = self.run_loader("guarded", digest, "corrupt-jump", "1", success=False)
        self.assertIn("register or event-thread verification", output)
        self.assertNotIn("BRIDGE DOWNLOADED", output)
        self.assertTrue((self.helper.parent / "EtsPendingDownload.bin").exists())

    def test_changed_input_hash_is_refused_before_backend_initialization(self):
        result = subprocess.run([str(self.helper), str(self.image), "guarded", "0" * 64],
                                cwd=self.helper.parent, capture_output=True, text=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SHA256 mismatch", result.stderr)
        self.assertNotIn("OFFLINE loader audit", result.stdout)
        self.assertFalse((self.helper.parent / "EtsPendingDownload.bin").exists())

    def test_read_only_diagnosis_is_record_bound_and_preserves_failed_transfer(self):
        digest = hashlib.sha256(self.image.read_bytes()).hexdigest()
        self.run_loader("guarded", digest, "omit-write", "2", success=False)
        marker = self.helper.parent / "EtsPendingDownload.bin"
        before = marker.read_bytes()
        snapshot = marker.read_text().splitlines()[2]
        for path in (str(self.image), snapshot):
            result = subprocess.run([str(self.helper), "diagnose-download-com4", path, digest],
                                    cwd=self.helper.parent, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            if path == snapshot:
                self.assertIn("retained record", result.stdout)
            else:
                self.assertNotIn("OFFLINE loader audit", result.stdout)
                self.assertIn("exact recorded snapshot path", result.stderr)
            self.assertEqual(marker.read_bytes(), before)

    def test_python_download_session_protocol_end_to_end(self):
        image = SimpleNamespace(path=self.image, sha256=hashlib.sha256(self.image.read_bytes()).hexdigest())
        popen = subprocess.Popen

        def offline_helper(arguments, **options):
            return popen([str(self.helper), *arguments[1:]], **options)

        with patch.object(ets_debug, "ROOT", self.helper.parent), \
                patch.object(ets_debug.subprocess, "Popen", side_effect=offline_helper):
            with ets_debug.Session("COM4", download_image=image) as session:
                registers = session.registers()
                self.assertEqual(registers["eip"], 0x10100E)
                self.assertEqual(registers["event"], 1)
                self.assertEqual(registers["eflags"] & 0x100, 0)
                self.assertEqual(session.command("threads", "THREADS"), "1 1")
        self.assertFalse((self.helper.parent / "EtsPendingDownload.bin").exists())

    def prepare_probe(self):
        data = bytearray(fixture_image())
        code_size = 0x281000
        data[0x200:] = b"\x90" * code_size
        data[0x200:0x210] = fixture_image()[0x200:0x210]
        struct.pack_into("<I", data, 0x98 + 4, code_size)
        struct.pack_into("<I", data, 0x98 + 56, 0x304000)
        struct.pack_into("<IIII", data, 0x98 + 224 + 8, code_size, 0x1000, code_size, 0x200)
        struct.pack_into("<IIII", data, 0x98 + 224 + 40 + 8, 512, 0x300000, 0, 0)
        struct.pack_into("<IIII", data, 0x98 + 224 + 80 + 8, 4096, 0x301000, 0, 0)
        self.image.write_bytes(data)
        snapshot = self.helper.parent / "ets-probe-fixture.tmp"
        self.assertFalse(snapshot.exists())
        snapshot.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        marker = self.helper.parent / "EtsPendingDownload.bin"
        marker.write_text(f"ETS-DOWNLOAD-1\n{digest}\n{snapshot}\n", newline="\n")
        return snapshot, digest

    def run_probe(self, snapshot, digest, fault=None, success=True):
        environment = os.environ.copy()
        if fault:
            environment[f"ETS_PROBE_{fault}"] = "1"
        result = subprocess.run([str(self.helper), "probe-download-com4", str(snapshot), digest,
                                 "TEST-AND-RESTORE-NO-EXECUTION"], cwd=self.helper.parent,
                                env=environment, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
        self.assertIn("reset=0 registerWrites=0 go=0", result.stdout)
        return result.stdout + result.stderr

    def test_probe_restores_independent_windows_and_detects_cross_window_changes(self):
        snapshot, digest = self.prepare_probe()
        marker = self.helper.parent / "EtsPendingDownload.bin"
        before = marker.read_bytes()
        for fault, cross_change, writes in ((None, 0, 4), ("ALIAS", 1, 3)):
            with self.subTest(fault=fault):
                output = self.run_probe(snapshot, digest, fault)
                self.assertIn(f"cross-window-change={cross_change} restored=1 executed=0", output)
                self.assertIn(f"writes={writes} bytes={writes * 64}", output)
                self.assertEqual(marker.read_bytes(), before)
                self.assertFalse((self.helper.parent / "EtsPendingDownloadProbe.bin").exists())

    def test_probe_failed_restore_or_read_retains_journal_and_blocks_access_independently(self):
        snapshot, digest = self.prepare_probe()
        marker = self.helper.parent / "EtsPendingDownload.bin"
        before = marker.read_bytes()
        output = self.run_probe(snapshot, digest, "FAIL_RESTORE", success=False)
        self.assertIn("restore unconfirmed", output)
        self.assertNotIn("restored=1", output)
        self.assertEqual(marker.read_bytes(), before)
        journal = self.helper.parent / "EtsPendingDownloadProbe.bin"
        saved = journal.read_bytes()
        marker.unlink()
        try:
            blocked = subprocess.run([str(self.helper), "diagnose-download-com4", str(snapshot), digest],
                                     cwd=self.helper.parent, capture_output=True, text=True, timeout=10)
            self.assertNotEqual(blocked.returncode, 0)
            self.assertIn("probe journal", blocked.stderr)
            self.assertNotIn("OFFLINE loader audit", blocked.stdout)
            self.assertEqual(journal.read_bytes(), saved)
        finally:
            marker.write_bytes(before)

    def test_probe_short_read_before_writes_creates_no_journal(self):
        snapshot, digest = self.prepare_probe()
        output = self.run_probe(snapshot, digest, "SHORT_READ", success=False)
        self.assertIn("writes=0 bytes=0", output)
        self.assertFalse((self.helper.parent / "EtsPendingDownloadProbe.bin").exists())

    def test_probe_changed_context_is_refused_before_writes(self):
        snapshot, digest = self.prepare_probe()
        output = self.run_probe(snapshot, digest, "CHANGED_CONTEXT", success=False)
        self.assertIn("pre-startup context", output)
        self.assertIn("writes=0 bytes=0", output)
        self.assertFalse((self.helper.parent / "EtsPendingDownloadProbe.bin").exists())

    def test_probe_read_failure_after_write_stops_without_retry(self):
        snapshot, digest = self.prepare_probe()
        output = self.run_probe(snapshot, digest, "FAIL_READ", success=False)
        self.assertIn("writes=1 bytes=64", output)
        self.assertIn("subsequent traffic refused", output)
        self.assertNotIn("restored=1", output)
        self.assertTrue((self.helper.parent / "EtsPendingDownloadProbe.bin").exists())

    def test_probe_debug_register_drift_stops_further_writes(self):
        snapshot, digest = self.prepare_probe()
        output = self.run_probe(snapshot, digest, "DRIFT_DEBUGREG", success=False)
        self.assertIn("writes=1 bytes=64", output)
        self.assertIn("probe interrupted", output)
        self.assertNotIn("restored=1", output)
        self.assertTrue((self.helper.parent / "EtsPendingDownloadProbe.bin").exists())


if __name__ == "__main__":
    unittest.main()
