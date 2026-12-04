"""Offline tests running the installed loader with every transport import replaced."""

import hashlib
import os
from pathlib import Path
import struct
import re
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
        self.cleanup_probe_record()
        marker = self.helper.parent / "EtsPendingDownload.bin"
        if marker.exists():
            record = marker.read_text().splitlines()
            self.assertEqual(record[:2], ["ETS-DOWNLOAD-1", hashlib.sha256(self.image.read_bytes()).hexdigest()])
            snapshot = Path(record[2])
            self.assertEqual(snapshot.parent, self.helper.parent)
            self.assertEqual(snapshot.read_bytes(), self.image.read_bytes())
            snapshot.unlink()
            marker.unlink()

    def cleanup_probe_record(self):
        probe = self.helper.parent / "EtsPendingDownloadProbe.bin"
        if probe.exists():
            record = probe.read_bytes()
            magic, version, thread, first, second, count, selector, restore, chunk = struct.unpack_from("<IIIIIIHHI", record)
            self.assertEqual((magic, version, thread, restore, chunk), (0x45544450, 2, 1, 0x20, 64))
            self.assertIn((first, second, count, selector),
                          ((0x300000, 0x380000, 64, 0x20), (0x2FFF10, 0x37FF80, 400, 0x18)))
            self.assertEqual(record[32:96].decode(), hashlib.sha256(self.image.read_bytes()).hexdigest())
            self.assertIn(b"\xCC" * 32 + b"\x11" * 32, record)
            self.assertIn(b"\xCC" * 32 + b"\x22" * 32, record)
            probe.unlink()

    def run_loader(self, *arguments, success=True, environment=None):
        result = subprocess.run([str(self.helper), str(self.image), *arguments],
                                cwd=self.helper.parent, stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=30, env=environment)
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

    def test_transport_only_skips_memory_readbacks_but_rejects_write_errors(self):
        digest = hashlib.sha256(self.image.read_bytes()).hexdigest()
        output = self.run_loader("guarded-fast", digest)
        self.assertIn("mode=transport accepted=1", output)
        self.assertIn("memoryReads=0", output)
        self.assertIn("silent corruption may go undetected", output)
        self.assertIn("BRIDGE DOWNLOADED", output)
        output = self.run_loader("guarded-fast", digest, "fail-write", "2", success=False)
        self.assertIn("Loader verification failed", output)
        self.assertIn("go=0", output)

    def test_bulk_download_uses_one_immediate_and_one_complete_readback_pass(self):
        data = bytearray(self.image.read_bytes())
        code_size = 40000
        data[0x200:] = b"\x90" * code_size + bytes(range(256)) * 2
        data[0x200:0x210] = fixture_image()[0x200:0x210]
        struct.pack_into("<I", data, 0x98 + 4, code_size)
        struct.pack_into("<I", data, 0x98 + 56, 0xE000)
        struct.pack_into("<IIII", data, 0x98 + 224 + 8, code_size, 0x1000, code_size, 0x200)
        struct.pack_into("<IIII", data, 0x98 + 224 + 40 + 8, 512, 0xB000, 512, 0x200 + code_size)
        struct.pack_into("<I", data, 0x98 + 224 + 80 + 12, 0xC000)
        self.image.write_bytes(data)
        output = self.run_loader("guarded", hashlib.sha256(data).hexdigest())
        reads = int(re.search(r"memoryReads=(\d+)", output)[1])
        self.assertGreaterEqual(reads, 204)
        self.assertLessEqual(reads, 216, output)

    def test_missing_full_or_partial_readback_never_bootstraps(self):
        for fill, partial in ((0x55, False), (0xAA, True)):
            with self.subTest(fill=fill, partial=partial):
                data = bytearray(fixture_image())
                data[0x210:0x400] = bytes([fill]) * (0x400 - 0x210)
                self.image.write_bytes(data)
                environment = dict(os.environ, ETS_AUDIT_OMIT_SECTION_READ="1")
                if partial:
                    environment["ETS_AUDIT_PARTIAL_SECTION_READ"] = "1"
                output = self.run_loader("guarded", hashlib.sha256(data).hexdigest(),
                                         success=False, environment=environment)
                self.assertIn("section CODE mismatch", output)
                self.assertIn("go=0", output)
                self.assertNotIn("BRIDGE DOWNLOADED", output)
                self.cleanup_simulated_record()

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
        self.assertIn("go=0", output)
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
                self.assertIn("kernel-fs-base=0008511C limit=00000043", result.stdout)
                self.assertIn("loader-item=6 value=00000000", result.stdout)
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
        for address, value in ((0x300000, 0x30), (0x380000, 0x80)):
            offset = 0x200 + address - 0x101000
            data[offset:offset + 64] = bytes([value]) * 64
        self.image.write_bytes(data)
        snapshot = self.helper.parent / "ets-probe-fixture.tmp"
        self.assertFalse(snapshot.exists())
        snapshot.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        marker = self.helper.parent / "EtsPendingDownload.bin"
        marker.write_text(f"ETS-DOWNLOAD-1\n{digest}\n{snapshot}\n", newline="\n")
        return snapshot, digest

    def run_probe(self, snapshot, digest, fault=None, success=True, loader_blocks=False):
        environment = os.environ.copy()
        if fault:
            environment[f"ETS_PROBE_{fault}"] = "1"
        mode = "probe-loader-blocks-com4" if loader_blocks else "probe-download-com4"
        result = subprocess.run([str(self.helper), mode, str(snapshot), digest,
                                 "TEST-AND-RESTORE-NO-EXECUTION"], cwd=self.helper.parent,
                                env=environment, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
        self.assertIn("reset=0 registerWrites=0 go=0", result.stdout)
        return result.stdout + result.stderr

    def test_probe_retains_journal_after_within_session_restore_and_cross_window_changes(self):
        snapshot, digest = self.prepare_probe()
        marker = self.helper.parent / "EtsPendingDownload.bin"
        before = marker.read_bytes()
        for fault, cross_change, writes in ((None, 0, 4), ("ALIAS", 1, 3)):
            with self.subTest(fault=fault):
                output = self.run_probe(snapshot, digest, fault, success=False)
                self.assertIn(f"cross-window-change={cross_change} within-session-restored=1 executed=0", output)
                self.assertIn(f"writes={writes} bytes={writes * 64}", output)
                self.assertEqual(marker.read_bytes(), before)
                self.assertTrue((self.helper.parent / "EtsPendingDownloadProbe.bin").exists())
                inspection = subprocess.run([str(self.helper), "diagnose-download-com4", str(snapshot), digest],
                                            cwd=self.helper.parent, capture_output=True, text=True, timeout=30)
                self.assertEqual(inspection.returncode, 1, inspection.stdout + inspection.stderr)
                self.assertIn("permitting only record-bound read-only inspection", inspection.stderr)
                self.assertIn("loader-item=6 value=00000000", inspection.stdout)
                self.assertEqual(marker.read_bytes(), before)
                saved = (self.helper.parent / "EtsPendingDownloadProbe.bin").read_bytes()
                blocked = self.run_probe(snapshot, digest, success=False)
                self.assertIn("probe journal; target state is unconfirmed", blocked)
                self.assertNotIn("OFFLINE loader audit", blocked)
                self.assertEqual((self.helper.parent / "EtsPendingDownloadProbe.bin").read_bytes(), saved)
                self.cleanup_probe_record()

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

    def test_loader_block_probe_restores_after_either_code_write_changes_other_window(self):
        snapshot, digest = self.prepare_probe()
        marker = self.helper.parent / "EtsPendingDownload.bin"
        before = marker.read_bytes()
        for fault, cross_change, writes, byte_count in (
                (None, 0, 16, 1600), ("ALIAS", 1, 15, 1200), ("ALIAS_SECOND_ONLY", 1, 16, 1600)):
            with self.subTest(fault=fault):
                output = self.run_probe(snapshot, digest, fault, success=False, loader_blocks=True)
                self.assertIn("window-bytes=400 write-selector=0018 restore-selector=0020 restore-chunk=64", output)
                self.assertIn(f"cross-window-change={cross_change} within-session-restored=1 executed=0", output)
                self.assertIn(f"writes={writes} bytes={byte_count}", output)
                self.assertEqual(marker.read_bytes(), before)
                self.assertTrue((self.helper.parent / "EtsPendingDownloadProbe.bin").exists())
                self.cleanup_probe_record()

    def test_loader_block_probe_failed_restore_preserves_full_windows(self):
        snapshot, digest = self.prepare_probe()
        output = self.run_probe(snapshot, digest, "FAIL_RESTORE", success=False, loader_blocks=True)
        self.assertIn("restore unconfirmed", output)
        self.assertIn("writes=3 bytes=800", output)
        self.assertNotIn("restored=1", output)
        record = (self.helper.parent / "EtsPendingDownloadProbe.bin").read_bytes()
        self.assertIn(b"\x11" * 240 + b"\xCC" * 32 + b"\x11" * 128, record)
        self.assertIn(b"\x22" * 128 + b"\xCC" * 32 + b"\x22" * 240, record)

    def test_kernel_metadata_invalid_limits_short_items_and_context_drift_preserve_record(self):
        snapshot, digest = self.prepare_probe()
        marker = self.helper.parent / "EtsPendingDownload.bin"
        before = marker.read_bytes()
        for fault, error in (("BAD_LIMIT", "unsupported or unreadable kernel FS window"),
                             ("SHORT_ITEM", "inconsistent kernel loader item"),
                             ("DRIFT_DEBUGREG", "kernel metadata context changed")):
            with self.subTest(fault=fault):
                environment = os.environ.copy()
                environment[f"ETS_DIAG_{fault}"] = "1"
                result = subprocess.run([str(self.helper), "diagnose-download-com4", str(snapshot), digest],
                                        cwd=self.helper.parent, env=environment,
                                        capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(error, result.stderr)
                self.assertEqual(marker.read_bytes(), before)
                self.assertFalse((self.helper.parent / "EtsPendingDownloadProbe.bin").exists())

    def test_diagnostic_detects_inconsistent_overlapping_read_shapes_without_writing(self):
        snapshot, digest = self.prepare_probe()
        marker = self.helper.parent / "EtsPendingDownload.bin"
        before = marker.read_bytes()
        environment = os.environ.copy()
        environment["ETS_DIAG_READ_SHAPE_MISMATCH"] = "1"
        result = subprocess.run([str(self.helper), "diagnose-download-com4", str(snapshot), digest, "300000"],
                                cwd=self.helper.parent, env=environment,
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("read-shapes-consistent=0", result.stdout)
        block_line = next(line for line in result.stdout.splitlines()
                          if line.startswith("DOWNLOAD DIAG block-address=002FFF10 actual="))
        self.assertEqual(bytes.fromhex(block_line.split("actual=", 1)[1]),
                         bytes(240) + b"\x7f" * 32 + bytes(128))
        self.assertIn("protected-memory read paths or window shapes disagree", result.stderr)
        self.assertEqual(marker.read_bytes(), before)
        self.assertFalse((self.helper.parent / "EtsPendingDownloadProbe.bin").exists())


if __name__ == "__main__":
    unittest.main()
