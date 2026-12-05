import io
import os
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

os.environ.setdefault("ETS_TARGET_IMAGE", r"C:\2KLA\RT\Rtsys\rtsys.exe")

import ets_debug as debug
import bench_sram


class ImageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = debug.Image(debug.DEFAULT_IMAGE)

    def test_exact_image_and_symbols(self):
        self.assertEqual(self.image.sha256,
                         "005e3fd2239bc679a7a78ca87360364d07f65f029adfc6fd9f637a1e73f43c4c")
        self.assertEqual(self.image.entry, 0x33752C)
        self.assertEqual(len(self.image.procedures), 11009)
        self.assertEqual(len(self.image.sources), 246)
        self.assertEqual(len(self.image.lines), 124887)
        self.assertEqual(self.image.procedure("CSRam::Write")["address"], 0x2C200E)
        self.assertEqual(self.image.procedure("CSRam::ShramRead")["address"], 0x2C21A1)

    def test_source_location(self):
        loc = self.image.location(0x2C21A1)
        self.assertEqual(loc["function"], "CSRam::ShramRead")
        self.assertTrue(any(p["file"].lower().endswith(r"guisys\sram.cpp")
                            and p["line"] == 409 for p in loc["source_candidates"]))

    def test_source_excerpt_and_unavailable_source(self):
        source = debug.source_excerpt(self.image, 0x2C21A1)
        self.assertEqual(source["line"], 409)
        self.assertIn(">   409 ", source["text"])
        with self.assertRaises(ValueError):
            debug.source_excerpt(self.image, self.image.entry)

    def test_resolve_and_reject_data_breakpoint(self):
        self.assertEqual(self.image.resolve("CSRam::Write"), 0x2C200E)
        self.assertEqual(self.image.resolve("0x2C21A1"), 0x2C21A1)
        self.assertEqual(self.image.resolve("Sram.cpp:409"), 0x2C21A1)
        with self.assertRaises(ValueError):
            self.image.resolve("0x414848")
        with self.assertRaises(ValueError):
            self.image.resolve("Sram.cpp:99999")
        for address in (debug.BREAKPOINT_MIN_ADDRESS - 1, debug.BREAKPOINT_MAX_ADDRESS + 1):
            with self.subTest(address=address), self.assertRaisesRegex(ValueError, "recoverable"):
                self.image.resolve("0x%X" % address)

    def test_type_metadata(self):
        self.assertEqual(self.image.type_info(34)["name"], "unsigned long")
        self.assertEqual(self.image.type_info(1056)["size"], 4)
        self.assertEqual(self.image.type_info(178512)["name"], "CSRam *")
        self.assertEqual(self.image.type_info(5699)["name"], "SrPacket *")
        self.assertEqual(self.image.type_info(7094)["size"], 10)
        array = self.image.type_info(68305)
        self.assertEqual(array["size"], 12)
        self.assertEqual(self.image.type_info(array["element"])["name"], "void *")
        with self.assertRaises(ValueError):
            self.image.type_info(0xFFFFFFFF)

    def test_real_nb11_struct_fields_and_unsupported_layout(self):
        info = self.image.type_info(0x155B)
        fields = self.image.struct_fields(info)
        self.assertEqual([(f["name"], f["offset"], f["type_info"]["size"]) for f in fields],
                         [("nLength", 0, 4), ("lpSecurityDescriptor", 4, 4),
                          ("bInheritHandle", 8, 4)])
        self.assertIsNone(self.image.struct_fields(self.image.type_info(178507)))
        self.assertIsNone(self.image.struct_fields(dict(info, properties=0x80)))
        self.assertIsNone(self.image.struct_fields(dict(info, size=6)))
        self.assertIsNone(self.image.struct_fields(dict(info, field_count=2)))

        pos = self.image.type_offsets[info["field_list"] - 0x1000]
        data = bytearray(self.image.type_data)
        data[pos + 4] = 0x00
        with patch.object(self.image, "type_data", bytes(data)):
            self.assertIsNone(self.image.struct_fields(info))
        data = bytearray(self.image.type_data)
        data[pos + 22] = 0xF3
        with patch.object(self.image, "type_data", bytes(data)):
            with self.assertRaisesRegex(ValueError, "padding"):
                self.image.struct_fields(info)

    def test_real_nb11_class_member_lookup(self):
        info = self.image.type_info(178507)
        field = self.image.member_field(info, "m_bNotBooted")
        self.assertEqual((field["offset"], field["type_info"]["name"]), (140, "int"))
        pointer = self.image.member_field(info, "m_hStopEvent")
        self.assertEqual((pointer["offset"], pointer["type_info"]["target"]), (128, 3))
        with self.assertRaisesRegex(ValueError, "unavailable"):
            self.image.member_field(info, "Write")
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.image.member_field(dict(info, properties=0x80), "m_bNotBooted")
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            self.image.member_field(dict(info, field_count=1), "m_bNotBooted")
        with self.assertRaisesRegex(ValueError, "offset"):
            self.image.member_field(dict(info, size=4), "m_bNotBooted")
        pos = self.image.type_offsets[info["field_list"] - 0x1000]
        data = bytearray(self.image.type_data)
        data[pos + 4:pos + 6] = b"\x00\x14"
        with patch.object(self.image, "type_data", bytes(data)), \
                self.assertRaisesRegex(ValueError, "field layout"):
            self.image.member_field(info, "m_bNotBooted")

    def test_no_stack_guessing_in_prologue(self):
        session = Mock()
        session.registers.return_value = dict(eip=0x2C21A1, esp=0x480000, ebp=0x480100)
        trace = debug.backtrace(session, self.image)
        self.assertEqual(len(trace["frames"]), 1)
        self.assertIn("Prologue", trace["stopped"])
        session.read.assert_not_called()
        with self.assertRaises(ValueError):
            debug.local_values(session, self.image)

    def test_stack_walk_validates_links_and_caller_code_before_exposure(self):
        current = self.image.procedure("CSRam::SRamEventThread")
        caller = self.image.procedure("CSRam::ShramRead")
        return_ip = caller["address"] + caller["debug_start"] + 1
        session = Mock()
        session.registers.return_value = dict(eip=current["address"] + current["debug_start"],
                                             esp=0x480000, ebp=0x480100, ss=0x20)
        session.read.side_effect = lambda selector, address, count: {
            0x480100: struct.pack("<II", 0x480200, return_ip),
            0x480200: struct.pack("<II", 0, 0),
        }[address]
        trace = debug.backtrace(session, self.image)
        self.assertEqual([frame["ip"] for frame in trace["frames"]],
                         [session.registers.return_value["eip"], return_ip])
        self.assertIn("Null return", trace["stopped"])

        for bp, ip in ((0x480201, return_ip), (0x480100, return_ip),
                       (0x490104, return_ip), (0x580000, return_ip),
                       (0x480200, 0x414848), (0x480200, caller["address"]),
                       (0x480200, 0)):
            with self.subTest(bp=bp, ip=ip):
                session.read.side_effect = None
                session.read.return_value = struct.pack("<II", bp, ip)
                trace = debug.backtrace(session, self.image)
                self.assertEqual(len(trace["frames"]), 1)
                self.assertNotEqual(trace["stopped"], "Frame limit reached")
        session.read.return_value = b"\0" * 7
        self.assertIn("Short", debug.backtrace(session, self.image)["stopped"])

    def test_unknown_fpo_and_noncanonical_contexts_do_not_walk(self):
        session = Mock()
        session.registers.return_value = dict(eip=0x351CD0, esp=0x480000,
                                             ebp=0x480100, ss=0x20)
        for ip in (0x351CD0, 0x414848):
            session.registers.return_value["eip"] = ip
            trace = debug.backtrace(session, self.image)
            self.assertEqual(len(trace["frames"]), 1)
            session.read.assert_not_called()
        proc = self.image.procedure("CSRam::ShramRead")
        session.registers.return_value["eip"] = proc["address"] + proc["debug_start"]
        with patch.dict(proc, flags=0):
            self.assertIn("verifiable", debug.backtrace(session, self.image)["stopped"])
            with self.assertRaises(ValueError):
                debug.local_values(session, self.image, read_values=False)
        original_bytes = self.image.bytes_at
        with patch.object(self.image, "bytes_at", side_effect=lambda a, n:
                          b"\x90" * n if a == proc["address"] else original_bytes(a, n)):
            self.assertIn("prologue", debug.backtrace(session, self.image)["stopped"])
        session.read.assert_not_called()

    def test_address_only_locals_are_bounded_and_do_not_read_stack(self):
        session = Mock()
        session.registers.return_value = dict(eip=0x2C1DE0, esp=0x480000,
                                             ebp=0x480100, ss=0x20)
        values = debug.local_values(session, self.image, read_values=False)["values"]
        array = next(value for value in values if value["name"] == "hHandles")
        self.assertEqual(array["address"], "0x004800F0")
        session.read.assert_not_called()
        session.registers.return_value["esp"] = 0x4800FC
        values = debug.local_values(session, self.image, read_values=False)["values"]
        self.assertNotIn("address", next(value for value in values if value["name"] == "hHandles"))
        session.registers.return_value["ss"] = 0x30
        with self.assertRaisesRegex(ValueError, "flat stack selector"):
            debug.local_values(session, self.image, read_values=False)

    def test_local_scope_and_raw_pointer(self):
        proc = self.image.procedure("CSRam::ShramRead")
        session = Mock()
        session.registers.return_value = dict(eip=proc["address"] + proc["debug_start"],
                                             esp=0x480000, ebp=0x480100, ss=0x20)
        session.read.return_value = struct.pack("<I", 0x461100)
        locals_ = debug.local_values(session, self.image)["values"]
        self.assertEqual(locals_[0]["value"], "0x00461100")
        self.assertTrue(all(v.get("unavailable") == "Out of lexical scope" for v in locals_[1:]))
        session.read.assert_called_once()

    def test_short_pointer_local_read_is_not_decoded(self):
        proc = self.image.procedure("CSRam::ShramRead")
        session = Mock()
        session.registers.return_value = dict(eip=proc["address"] + proc["debug_start"],
                                             esp=0x480000, ebp=0x480100, ss=0x20)
        session.read.return_value = b"\x01"
        with self.assertRaisesRegex(RuntimeError, "Short target memory"):
            debug.local_values(session, self.image)
        session.read.assert_called_once()

    def test_bad_stack_window(self):
        proc = self.image.procedure("CSRam::Write")
        session = Mock()
        session.registers.return_value = dict(eip=proc["address"] + proc["debug_start"],
                                             esp=0x480000, ebp=0x100, ss=0x20)
        with self.assertRaises(ValueError):
            debug.local_values(session, self.image)
        self.assertEqual(len(debug.backtrace(session, self.image)["frames"]), 1)
        session.read.assert_not_called()

    def test_array_local_has_only_bounded_address_and_is_not_read(self):
        session = Mock()
        session.registers.return_value = dict(eip=0x2C1DE0, esp=0x480000, ebp=0x480100, ss=0x20)
        session.read.return_value = b"\0" * 4
        values = debug.local_values(session, self.image)["values"]
        array = next(value for value in values if value["name"] == "hHandles")
        self.assertEqual(array["address"], "0x004800F0")
        self.assertIn("Aggregate", array["unavailable"])
        self.assertNotIn((0x20, 0x4800F0, 12), [call.args for call in session.read.call_args_list])
        session.registers.return_value["esp"] = 0x4800FC
        array = next(value for value in debug.local_values(session, self.image)["values"]
                     if value["name"] == "hHandles")
        self.assertNotIn("address", array)

    def test_local_reads_stay_inside_validated_frame_window(self):
        for ebp, esp in ((0x480100, 0x480000), (0x480100, 0x4800F8)):
            with self.subTest(ebp=ebp):
                session = Mock()
                session.registers.return_value = dict(eip=0x2C1DE0, esp=esp, ebp=ebp, ss=0x20)
                session.read.return_value = b"\0" * 4
                values = debug.local_values(session, self.image)["values"]
                handles = next(value for value in values if value["name"] == "hHandles")
                if esp == 0x480000:
                    self.assertIn("address", handles)
                else:
                    self.assertNotIn("address", handles)
                self.assertTrue(all(call.args[1] + call.args[2] <= ebp + 0x10000
                                    for call in session.read.call_args_list))

        original = self.image.procedure("CSRam::SRamEventThread")
        procedure = dict(original, locals=[dict(local) for local in original["locals"]])
        procedure["locals"].append({"name": "beyondFrame", "type": 34, "offset": 0x20, "scope": []})
        procedures = list(self.image.procedures)
        procedures[self.image._proc_addresses.index(original["address"])] = procedure
        session = Mock()
        session.registers.return_value = dict(eip=0x2C1DE0, esp=0x480000, ebp=0x57FFF0, ss=0x20)
        session.read.return_value = b"\0" * 4
        with patch.object(self.image, "procedures", procedures):
            values = debug.local_values(session, self.image)["values"]
        beyond = next(value for value in values if value["name"] == "beyondFrame")
        self.assertIn("outside", beyond["unavailable"])
        self.assertFalse(any(call.args[1] == 0x580010 for call in session.read.call_args_list))

    def test_caller_locals_use_return_address_and_caller_frame(self):
        proc = self.image.procedure("CSRam::ShramRead")
        session = Mock()
        session.registers.return_value = dict(eip=0x33752C, esp=0x480000, ebp=0x480100, ss=0x20)
        session.read.return_value = struct.pack("<I", 0x461100)
        frame = dict(index=1, bp=0x480200,
                     ip=proc["address"] + proc["debug_start"] + 1)
        result = debug.local_values(session, self.image, frame)
        self.assertEqual(result["function"], "CSRam::ShramRead")
        self.assertEqual(result["values"][0]["value"], "0x00461100")
        self.assertEqual(session.read.call_args.args[1], 0x480200 + proc["locals"][0]["offset"])
        frame["bp"] = 0x480201
        with self.assertRaisesRegex(ValueError, "EBP"):
            debug.local_values(session, self.image, frame)

    def test_verification_rejects_mismatch(self):
        session = Mock()
        session.registers.return_value = dict(cs=0x18, protected=1)
        session.read.return_value = b"\0" * 64
        with self.assertRaisesRegex(RuntimeError, "mismatch"):
            debug.verify_image(session, self.image)

    def test_verification_uses_generic_spread_codeview_samples(self):
        session = Mock()
        session.registers.return_value = dict(cs=0x18, protected=1)
        session.read.side_effect = lambda selector, address, count: self.image.bytes_at(address, count)
        procedures = [dict(proc, name="symbol_%d" % index)
                      for index, proc in enumerate(self.image.procedures)]
        with patch.object(self.image, "procedures", procedures):
            verification = debug.verify_image(session, self.image)
        samples = verification["samples"]
        self.assertEqual(len(samples), 5)
        self.assertEqual(samples[0]["address"], "0x%08X" % self.image.entry)
        self.assertTrue(all(sample["name"].startswith("symbol_") for sample in samples[1:]))
        addresses = [int(sample["address"], 16) for sample in samples]
        self.assertTrue(all(abs(a - b) >= 64 for index, a in enumerate(addresses)
                            for b in addresses[index + 1:]))
        self.assertEqual([call.args for call in session.read.call_args_list],
                         [(0x18, address, 64) for address in addresses])
        self.assertIn("Sample match only", verification["qualification"])

    def test_verification_accepts_unrelated_codeview_procedure_names(self):
        start = 0x101000
        code = bytes(range(256)) * 5
        image = SimpleNamespace(
            base=0x100000, entry=start + 0x20, path="other.exe", sha256="test",
            sections=[(0x1000, len(code), 0x400, len(code), b".text")],
            section_flags=[0x60000020],
            procedures=[{"name": name, "address": start + offset, "size": 64}
                        for name, offset in (("alpha", 0x100), ("beta", 0x200),
                                             ("gamma", 0x300), ("delta", 0x400))],
            bytes_at=lambda address, count: code[address - start:address - start + count],
        )
        session = Mock()
        session.registers.return_value = dict(cs=0x18, protected=1)
        session.read.side_effect = lambda selector, address, count: image.bytes_at(address, count)
        verification = debug.verify_image(session, image)
        self.assertEqual({sample["name"] for sample in verification["samples"]},
                         {"entry", "alpha", "beta", "gamma", "delta"})

    def test_verification_rejects_insufficient_or_noncode_samples_before_reads(self):
        session = Mock()
        session.registers.return_value = dict(cs=0x18, protected=1)
        with patch.object(self.image, "procedures", self.image.procedures[:1]):
            with self.assertRaisesRegex(ValueError, "four distinct"):
                debug.verify_image(session, self.image)
        with patch.object(self.image, "section_flags", [0]):
            with self.assertRaisesRegex(ValueError, "executable code"):
                debug.verify_image(session, self.image)
        code = self.image.sections[0]
        with patch.object(self.image, "entry", self.image.base + code[0] + code[1] - 63):
            with self.assertRaisesRegex(ValueError, "Entry point"):
                debug.verify_image(session, self.image)
        session.read.assert_not_called()

    def test_verification_rejects_later_sample_mismatch(self):
        session = Mock()
        session.registers.return_value = dict(cs=0x18, protected=1)
        def read(selector, address, count):
            if session.read.call_count == 4:
                return b"\0" * count
            return self.image.bytes_at(address, count)
        session.read.side_effect = read
        with self.assertRaisesRegex(RuntimeError, "mismatch"):
            debug.verify_image(session, self.image)
        self.assertEqual(session.read.call_count, 4)

    def test_recovery_before_sample_verification(self):
        address = self.image.procedure("CSRam::Write")["address"]
        journal = struct.pack("<II", 0x45545342, address) + self.image.bytes_at(address, 64)
        session = Mock()
        with patch.object(debug, "_read_breakpoint_journal", return_value=journal), \
                patch.object(debug, "verify_image", return_value={"verified": True}) as verify:
            self.assertEqual(debug.recover_breakpoint(session, self.image), {"verified": True})
            self.assertEqual([call.args for call in session.command.call_args_list],
                             [("recover-prepare", "RECOVERY-PREPARED"), ("recover", "RECOVERED")])
            verify.assert_called_once_with(session, self.image)

    def test_bad_journal_refuses_writes(self):
        session = Mock()
        data_address = self.image.base + next(section[0] for section in self.image.sections
                                              if section[4] == b".idata")
        data_journal = (struct.pack("<II", 0x45545342, data_address)
                        + self.image.bytes_at(data_address, 64))
        for journal in (b"", struct.pack("<II", 0x45545342, 0x2C200E) + b"\0" * 64,
                        data_journal):
            with self.subTest(length=len(journal)), \
                    patch.object(debug, "_read_breakpoint_journal", return_value=journal):
                with self.assertRaises(ValueError):
                    debug.recover_breakpoint(session, self.image)
        session.command.assert_not_called()

    def test_interrupted_step_record_is_not_breakpoint_recovery(self):
        session = Mock()
        record = struct.pack("<7I", 0x45545354, 1, 7, 1, 0x18, 0x200000, 0x202)
        with patch.object(debug, "_read_breakpoint_journal", return_value=record):
            with self.assertRaisesRegex(RuntimeError, "Interrupted instruction step.*automatic trap-flag and interrupt-flag recovery"):
                debug.recover_breakpoint(session, self.image)
        session.command.assert_not_called()

    def test_multi_journal_validates_every_site_before_recovery(self):
        first = self.image.procedure("CSRam::Write")["address"]
        second = next(first + i for i in range(2, 64)
                      if self.image.bytes_at(first + i, 1) != b"\xcc")
        data_address = self.image.base + next(section[0] for section in self.image.sections
                                              if section[4] == b".idata")
        def entry(address):
            return struct.pack("<I", address) + self.image.bytes_at(address, 64)
        header = struct.pack("<II", 0x4554534D, 2)
        valid = header + entry(first) + entry(second)
        session = Mock()
        with patch.object(debug, "_read_breakpoint_journal", return_value=valid), \
                patch.object(debug, "verify_image", return_value="verified"):
            self.assertEqual(debug.recover_breakpoint(session, self.image), "verified")
        self.assertEqual([call.args for call in session.command.call_args_list],
                         [("recover-prepare", "RECOVERY-PREPARED"), ("recover", "RECOVERED")])
        session.reset_mock()
        for invalid in (valid[:-1], valid + b"\0", header + entry(first) + entry(first),
                        header + entry(first) + entry(data_address),
                        header + entry(first) + struct.pack("<I", second) + b"\xcc" + valid[-63:],
                        struct.pack("<II", 0x4554534D, 17) + valid[8:],
                        header + entry(first) + struct.pack("<I", second) + b"\0" * 64):
            with self.subTest(journal=invalid[:12]), \
                    patch.object(debug, "_read_breakpoint_journal", return_value=invalid):
                with self.assertRaises(ValueError):
                    debug.recover_breakpoint(session, self.image)
        with patch.object(debug, "_read_breakpoint_journal", return_value=valid), \
                patch.object(self.image, "section_flags", [0] * len(self.image.sections)):
            with self.assertRaises(ValueError):
                debug.recover_breakpoint(session, self.image)
        session.command.assert_not_called()

    def test_adjacent_journal_is_refused_before_recovery(self):
        start = self.image.procedure("CSRam::Write")["address"]
        first = next(start + i for i in range(32)
                     if b"\xcc" not in self.image.bytes_at(start + i, 2))
        def entry(address):
            return struct.pack("<I", address) + self.image.bytes_at(address, 64)
        session = Mock()
        for addresses in ((first, first + 1), (first + 1, first),
                          (first, first + 3, first + 1)):
            journal = struct.pack("<II", 0x4554534D, len(addresses))
            journal += b"".join(entry(address) for address in addresses)
            with self.subTest(addresses=addresses), \
                    patch.object(debug, "_read_breakpoint_journal", return_value=journal), \
                    patch.object(debug, "verify_image") as verify:
                with self.assertRaisesRegex(ValueError, "Adjacent"):
                    debug.recover_breakpoint(session, self.image)
                verify.assert_not_called()
        session.command.assert_not_called()

    def test_recovery_verification_failure_never_commits(self):
        address = self.image.procedure("CSRam::Write")["address"]
        journal = struct.pack("<II", 0x45545342, address) + self.image.bytes_at(address, 64)
        session = Mock()
        with patch.object(debug, "_read_breakpoint_journal", return_value=journal), \
                patch.object(debug, "verify_image", side_effect=RuntimeError("mismatch")):
            with self.assertRaisesRegex(RuntimeError, "mismatch"):
                debug.recover_breakpoint(session, self.image)
        session.command.assert_called_once_with("recover-prepare", "RECOVERY-PREPARED")


class ProtocolTests(unittest.TestCase):
    def test_helper_crash_reports_recovery_guidance_and_diagnostics(self):
        session = debug.Session()
        process = MagicMock()
        process.poll.return_value = process.returncode = 0xC0000005
        session.process = process
        session.readers = []
        session.trace.append("vendor initialization failed")
        with patch.object(session, "_clean_registry") as clean, \
                self.assertRaises(debug.HelperExitError) as raised:
            session.close()
        self.assertIn("0xC0000005", raised.exception.summary)
        self.assertIn("Preserve any recovery record", raised.exception.summary)
        self.assertIn("rebooting discards", raised.exception.summary)
        self.assertIn("vendor initialization failed", str(raised.exception))
        clean.assert_called_once_with(process.pid)
        self.assertIsNone(session.process)

    def test_const_modifier_is_preserved_through_aliases(self):
        image = debug.Image.__new__(debug.Image)
        image.type_data = (struct.pack("<HHIH", 8, 0x1001, 0x74, 1) +
                           struct.pack("<HHIH", 8, 0x1001, 0x1000, 0))
        image.type_offsets = [0, 10]
        self.assertEqual(image.type_info(0x1001)["modifiers"] & 1, 1)

    def test_journal_read_is_bounded(self):
        record = MagicMock()
        with patch.object(debug.Path, "open") as opener:
            opener.return_value.__enter__.return_value = record
            debug._read_breakpoint_journal()
        record.read.assert_called_once_with(8 + 68 * debug.BREAKPOINT_MAX_COUNT + 1)

    def test_debugger_port_validation(self):
        for port in ("COM1", "com2", "COM3", "COM4", "LPT1", "lpt2", "LPT3"):
            self.assertEqual(debug.Session(port).port, port.upper())
        for port in ("COM5", "COM0", "COM10", "LPT0", "LPT4", "LPT10", "", None, 4):
            with self.subTest(port=port), self.assertRaises(ValueError):
                debug.Session(port)

    def test_session_uses_selected_port(self):
        for port, mode in (("COM2", "session-com2"), ("LPT3", "session-lpt3")):
            session = debug.Session(port)
            process = MagicMock()
            with self.subTest(port=port), \
                    patch.object(debug.subprocess, "Popen", return_value=process) as popen, \
                    patch.object(debug.threading, "Thread"), patch.object(session, "_receive"):
                self.assertIs(session.__enter__(), session)
            self.assertEqual(popen.call_args.args[0][1], mode)

    def test_thread_list_parses_bounded_vendor_metadata(self):
        session = debug.Session()
        with patch.object(session, "command", return_value=(
                "2 7 5342544D 8 9 43520404 FFFF 7 9")):
            self.assertEqual(session.thread_list(), {
                "threads": [
                    {"id": 7, "name": "MTBS", "priority": 8},
                    {"id": 9, "name": "", "priority": None},
                ],
                "selected": 7, "event": 9})
        with patch.object(session, "command", return_value="2 7 00"), \
                self.assertRaisesRegex(RuntimeError, "shape"):
            session.thread_list()

    def test_thread_selection_is_verified(self):
        session = debug.Session()
        with patch.object(session, "command", return_value="A1"):
            self.assertEqual(session.select_thread(0xA1), 0xA1)
        with patch.object(session, "command", return_value="A2"), \
                self.assertRaisesRegex(RuntimeError, "selection"):
            session.select_thread(0xA1)

    def test_explicit_thread_control_is_verified(self):
        session = debug.Session()
        with patch.object(session, "command") as command:
            command.side_effect = ["", "", "7 8"]
            session.suspend_thread(7)
            session.resume_thread(7)
            session.set_thread_priority(7, 8)
        self.assertEqual([call.args[0] for call in command.call_args_list],
                         ["thread-suspend 7", "thread-resume 7", "thread-priority 7 8"])
        with self.assertRaises(ValueError):
            session.set_thread_priority(7, -1)

    def test_vendor_table_and_selector_queries_are_bounded(self):
        session = debug.Session()
        with patch.object(session, "command", return_value="00112233") as command:
            self.assertEqual(session.exception_bytes(4, 4), b"\x00\x11\x22\x33")
            self.assertEqual(session.idt_bytes(4, 4), b"\x00\x11\x22\x33")
        self.assertEqual([call.args[0] for call in command.call_args_list],
                         ["exception 4 4", "idt 4 4"])
        for value, count in ((0, 513), (-1, 1), (65536, 1)):
            with self.subTest(value=value, count=count), self.assertRaises(ValueError):
                session.exception_bytes(value, count)
        with patch.object(session, "command",
                          return_value="1000 1FFF 9A 43001C5188924000"):
            info = session.selector_info(0x18)
        self.assertEqual(info["base"], 0x1000)
        self.assertEqual(info["descriptor"], bytes.fromhex("43001C5188924000"))

    def test_remaining_read_only_vendor_queries_are_bounded(self):
        session = debug.Session()
        masked = "AA" * 372
        with patch.object(session, "command") as command:
            command.side_effect = [masked,
                                   "1000 FFFFF 100000 43001C5188924000",
                                   "2100", "461100", "4"]
            self.assertEqual(session.masked_register_bytes(0x20), b"\xAA" * 372)
            self.assertEqual(session.descriptor_info(0x20)["byte_limit"], 0x100000)
            self.assertEqual(session.pointer_to_linear(0x20, 0x100), 0x2100)
            self.assertEqual(session.bad_address(), 0x461100)
            self.assertEqual(session.hardware_breakpoint_status(), 4)
        self.assertEqual([call.args[0] for call in command.call_args_list],
                         ["msbread 20", "descriptor 20", "ptolin 20 100",
                          "bad-address", "hardware-breakpoint-status"])
        with self.assertRaises(ValueError):
            session.masked_register_bytes(0x4000)
        with self.assertRaises(ValueError):
            session.pointer_to_linear(0x10000, 0)

    def test_low_level_target_io_and_real_memory_are_bounded(self):
        session = debug.Session()
        with patch.object(session, "command") as command:
            command.side_effect = ["5 1", "1234", "", "0011"]
            self.assertEqual(session.target_info(), {"cpu": 5, "process": 1})
            self.assertEqual(session.io_read(0x3F8, 2), 0x1234)
            session.io_write(0x3F8, 1, 0x55)
            self.assertEqual(session.real_read(0x100, 2), b"\x00\x11")
        with self.assertRaises(ValueError):
            session.io_write(0x3F8, 1, 0x100)
        with self.assertRaises(ValueError):
            session.real_read(0xFFFFF, 2)

    def test_vendor_abort_and_terminate_commands_are_explicit(self):
        session = debug.Session()
        with patch.object(session, "command") as command:
            session.abort_target_operation()
            command.assert_called_with("abort", "ABORTED")
        session.process = MagicMock()
        with patch.object(session, "command") as command:
            session.terminate()
        command.assert_called_once_with("terminate", "TERMINATED", timeout=30)
        session.process.wait.assert_called_once_with(timeout=10)

    def test_vendor_session_uses_original_process_entry_point_mode(self):
        image = Mock(path=debug.Path(r"C:\image.exe"))
        for download, mode in ((False, "VENDOR-NO-DOWNLOAD"), (True, "VENDOR-DOWNLOAD")):
            session = debug.Session("COM4", vendor_image=image, vendor_download=download,
                                    vendor_directory=r"C:\Local ETS\bin")
            with self.subTest(download=download), \
                    patch.object(debug.subprocess, "Popen", return_value=MagicMock()) as popen, \
                    patch.object(debug.threading, "Thread"), patch.object(session, "_receive"):
                session.__enter__()
            self.assertEqual(popen.call_args.args[0][1:], ["vendor-com4", str(image.path), mode])
            self.assertEqual(popen.call_args.kwargs["env"]["ETS_VENDOR_DIRECTORY"],
                             r"C:\Local ETS\bin")
        with self.assertRaisesRegex(ValueError, "either"):
            debug.Session(download_image=image, vendor_image=image)
        with self.assertRaisesRegex(ValueError, "COM1..COM4"):
            debug.Session("LPT1", vendor_image=image)

    def test_download_session_requires_verified_identity_and_bootstrap_stop(self):
        image = Mock(path=debug.Path(r"C:\image.exe"), sha256="a" * 64)
        for replies, valid in (
            (["1 0 1 10100E 0", "a" * 64 + " 10100E", ""], True),
            (["1 1 1 10100E 0"], False),
            (["1 0 1 10100E 0", "b" * 64 + " 10100E"], False),
            (["1 0 1 10100E 0", "a" * 64 + " 101010"], False),
        ):
            session = debug.Session("COM2", download_image=image)
            with self.subTest(replies=replies), \
                    patch.object(debug.subprocess, "Popen", return_value=MagicMock()) as popen, \
                    patch.object(debug.threading, "Thread"), patch.object(session, "close") as close, \
                    patch.object(session, "_receive", side_effect=replies):
                if valid:
                    session.__enter__()
                    close.assert_not_called()
                else:
                    with patch("sys.stderr", io.StringIO()), self.assertRaises(RuntimeError):
                        session.__enter__()
                    close.assert_called_once()
            self.assertEqual(popen.call_args.args[0][1:],
                             ["download-com2", str(image.path), image.sha256, "RESET-AND-DOWNLOAD"])
        with self.assertRaisesRegex(ValueError, "COM1..COM4 only"):
            debug.Session("LPT1", download_image=image)

    def test_transport_only_download_requires_explicit_opt_in(self):
        image = Mock(path=debug.Path(r"C:\image.exe"), sha256="a" * 64)
        with self.assertRaises(ValueError):
            debug.Session(download_verification="transport")
        with self.assertRaises(ValueError):
            debug.Session(download_image=image, download_verification="unchecked")
        session = debug.Session(download_image=image, download_verification="transport")
        with patch.object(debug.subprocess, "Popen", return_value=MagicMock()) as popen, \
                patch.object(debug.threading, "Thread"), patch.object(session, "_receive", side_effect=[
                    "1 0 1 10100E 0", image.sha256 + " 10100E", ""]):
            session.__enter__()
        self.assertEqual(popen.call_args.args[0][-1], "RESET-AND-DOWNLOAD-TRANSPORT-ONLY")

    def test_set_instruction_sends_bound_context_and_requires_exact_confirmation(self):
        session = debug.Session()
        registers = dict.fromkeys(debug.REG_NAMES, 0)
        registers.update(cs=0x18, ss=0x20, eip=0x200000, protected=1)
        with patch.object(session, "command", return_value="200010") as command:
            session.set_instruction(7, registers, 0x200010)
        self.assertEqual(command.call_args.args[1], "IP")
        self.assertTrue(command.call_args.args[0].startswith("setip 7 "))
        with patch.object(session, "command", return_value="200011"), self.assertRaisesRegex(RuntimeError, "unconfirmed"):
            session.set_instruction(7, registers, 0x200010)

    def test_cli_port_help_includes_offline_lpt_support(self):
        output = io.StringIO()
        with patch("sys.stdout", output), \
                self.assertRaises(SystemExit) as result:
            debug.main(["--help"])
        self.assertEqual(result.exception.code, 0)
        self.assertIn("COM1..COM4 or LPT1..LPT3", output.getvalue())

    def test_cli_accepts_lpt_without_opening_hardware(self):
        image, session = Mock(), MagicMock()
        image.location.return_value = {"function": "fake"}
        session.__enter__.return_value = session
        session.registers.return_value = {"eip": 0x1000}
        stderr = io.StringIO()
        with patch.object(debug, "Image", return_value=image), \
                patch.object(debug, "Session", return_value=session) as create_session, \
                patch.object(debug, "verify_image", return_value={"verified": True}), \
                patch("sys.stderr", stderr), patch("sys.stdout", io.StringIO()):
            self.assertEqual(debug.main(["--port", "LPT2", "status"]), 0)
        create_session.assert_called_once_with("LPT2")
        self.assertIn("LPT requires a compatible vendor I/O driver", stderr.getvalue())
        self.assertIn("offline-probed only", stderr.getvalue())

    def test_bench_requires_explicit_sequence_without_opening_hardware(self):
        with patch.object(bench_sram.debug, "Session") as session, \
                patch("sys.stderr", new_callable=io.StringIO), \
                self.assertRaises(SystemExit) as error:
            bench_sram.main(["--port", "COM5"])
        self.assertEqual(error.exception.code, 2)
        session.assert_not_called()

    def test_embedded_bridge_marker(self):
        session = debug.Session()
        stream = io.StringIO("vendor prefixBRIDGE DATA AABB\nvendor only\n")
        session.process = SimpleNamespace(stdout=stream)
        session._read(stream)
        self.assertEqual(session._receive("DATA"), "AABB")
        with self.assertRaisesRegex(RuntimeError, "output-closed"):
            session._receive("DATA")

    def test_download_progress_does_not_consume_startup_response(self):
        session = debug.Session()
        session.on_download_progress = Mock()
        stream = io.StringIO("ETS DOWNLOAD verified writes: 262144 bytes\nBRIDGE STOP 1 0 1 10100E 0\n")
        session.process = SimpleNamespace(stdout=stream)
        session._read(stream)
        session.on_download_progress.assert_called_once_with("verified writes: 262144 bytes")
        self.assertEqual(session._receive("STOP"), "1 0 1 10100E 0")

    def test_timeout_and_error_not_success(self):
        session = debug.Session()
        with self.assertRaises(TimeoutError):
            session._receive("DATA", timeout=0)
        session.responses.put("ERROR target-read")
        with self.assertRaisesRegex(RuntimeError, "target-read"):
            session._receive("DATA")

    def test_read_shape_and_limits(self):
        session = debug.Session()
        session.command = Mock(return_value="AA")
        with self.assertRaisesRegex(RuntimeError, "Short"):
            session.read(0x20, 0x100000, 2)
        for selector, address, count in ((0x10000, 0, 1), (0x20, 0, 401),
                                         (0x20, -1, 1), (0x20, 0xFFFFFFFF, 2)):
            with self.subTest(selector=selector, address=address, count=count):
                with self.assertRaises(ValueError):
                    session.read(selector, address, count)

    def test_register_response_shape(self):
        session = debug.Session()
        session.command = Mock(return_value="1 2")
        with self.assertRaisesRegex(RuntimeError, "shape"):
            session.registers()

    def test_write_protocol_shape_and_limits(self):
        session = debug.Session()
        session.command = Mock(return_value="2")
        registers = dict.fromkeys(debug.REG_NAMES, 0)
        registers.update(event=1, cs=0x18, eip=0x1000,
                         ebp=0x3000, esp=0x2000, ss=0x20)
        session.write(7, registers, 0x4000, b"\x00\xff")
        session.command.assert_called_once_with(
            "write 7 1 0 0 18 1000 20 2000 3000 0 0 0 0 0 0 0 0 0 0 0 0 4000 00ff", "WRITTEN")
        for address, data in ((0xFFFFFFFF, b"\x01"), (0, b""), (0, bytes(401))):
            with self.assertRaises(ValueError):
                session.write(7, registers, address, data)
        session.command.return_value = "1"
        with self.assertRaisesRegex(RuntimeError, "unconfirmed"):
            session.write(7, registers, 0x4000, b"\x00\xff")

    def test_execution_shapes(self):
        session = debug.Session()
        session.command = Mock(return_value="3 0 3 2C200E 1")
        self.assertTrue(session.execute(0x2C200E)["reached"])
        session.command.return_value = "1 0 1 2C200E 0"
        self.assertFalse(session.execute(0)["reached"])
        session.command.return_value = "1 1 1 2C200E 0"
        self.assertFalse(session.execute(0x2C200E)["reached"])
        session.command.return_value = "3 0 3 2C200E 0"
        self.assertFalse(session.execute(0x2C200E)["reached"])
        session.command.return_value = "3 1 3 2C200E 1"
        self.assertTrue(session.execute(0x2C200E)["reached"])
        for reply in ("1 0 1 2C200E 1", "3 0 3 2C200F 1",
                      "3 0 3 2C200E 2", "3 2 3 2C200E 1"):
            session.command.return_value = reply
            with self.assertRaisesRegex(RuntimeError, "Inconsistent"):
                session.execute(0x2C200E)
        session.command.return_value = "3 0 3 2C200E 1"
        with self.assertRaisesRegex(RuntimeError, "Inconsistent"):
            session.execute(0)
        session.command.return_value = "3"
        with self.assertRaisesRegex(RuntimeError, "response"):
            session.execute(0x2C200E)
        with self.assertRaises(ValueError):
            session.execute(0x2C200E, 11)
        session.command.reset_mock()
        for address in (debug.BREAKPOINT_MIN_ADDRESS - 1, debug.BREAKPOINT_MAX_ADDRESS + 1):
            with self.subTest(address=address), self.assertRaises(ValueError):
                session.execute(address)
        session.command.assert_not_called()

    def test_unsupported_callback_remains_stopped(self):
        session = debug.Session()
        session.registers = Mock(return_value=dict(event=255, eax=11, eip=0x330000))
        session.command = Mock()
        self.assertEqual(session.run_until(0, 2)["unsupported_monitor_call"], 11)
        with self.assertRaisesRegex(RuntimeError, "callback"):
            session.execute()
        session.command.assert_not_called()

    def test_startup_callbacks_are_opt_in_and_checked(self):
        regs = dict.fromkeys(debug.REG_NAMES, 0)
        regs.update(event=255, eax=201, ecx=0x200018, esp=0x200010,
                    ebp=0x200020, protected=1, cs=0x18, ss=0x20)
        session = debug.Session()
        session.registers = Mock(return_value=regs)
        session.command = Mock()
        self.assertEqual(session.run_until(0, 2)["unsupported_monitor_call"], 201)
        session.command.assert_not_called()

        session = debug.Session(empty_startup=True)
        session.command = Mock(return_value="7 7")
        session.write = Mock()
        for call in (201, 203):
            regs["eax"] = call
            session.service_empty_startup(regs)
            session.write.assert_called_with(7, regs, 0x200018, b"\x01\x00\x00\x00\x00")
        regs["eax"] = 207
        session.service_empty_startup(regs)
        session.write.assert_called_with(7, regs, 0x200018, b"\x00\x00\x00\x00")
        session.write.reset_mock()
        regs.update(eax=200, ecx=0x200010, esp=0x200008)
        session.read_checked = Mock(return_value=struct.pack("<IIIB", 0x200100, 8, 0, 255))
        session.service_empty_startup(regs)
        self.assertEqual(session.write.call_args_list, [
            unittest.mock.call(7, regs, 0x200100, b"\x00"),
            unittest.mock.call(7, regs, 0x200010, struct.pack("<IIIB", 0x200100, 8, 1, 0)),
        ])
        for call in (200, 202):
            regs["eax"] = call
            session.write.reset_mock()
            session.read_checked.return_value = struct.pack("<IIIB", 0, 0, 99, 255)
            session.service_empty_startup(regs)
            session.write.assert_called_once_with(7, regs, 0x200010, struct.pack("<IIIB", 0, 0, 0, 0))
            session.write.reset_mock()
            session.read_checked.return_value = struct.pack("<IIIB", 0, 8, 99, 255)
            session.service_empty_startup(regs)
            session.write.assert_called_once_with(7, regs, 0x200010, struct.pack("<IIIB", 0, 8, 0, 1))

        session.write.reset_mock()
        session.read_checked.return_value = struct.pack("<IIIB", 0x200012, 8, 0, 255)
        with self.assertRaisesRegex(RuntimeError, "buffer"):
            session.service_empty_startup(regs)
        session.write.assert_not_called()
        regs["ecx"] = 0x1fffff
        with self.assertRaisesRegex(RuntimeError, "context"):
            session.service_empty_startup(regs)
        session.write.assert_not_called()

    def test_startup_callback_is_serviced_before_resume(self):
        session = debug.Session(empty_startup=True)
        pending = dict(event=255, eax=201, eip=0x36630C)
        stopped = dict(event=3, eip=0x2C200E)
        session.registers = Mock(side_effect=[pending, stopped])
        session.service_empty_startup = Mock()
        session.execute = Mock(return_value=dict(reached=True, watchdog_interrupted=False))
        self.assertTrue(session.run_until(0x2C200E, 2)["reached"])
        session.service_empty_startup.assert_called_once_with(pending)
        session.execute.assert_called_once()

    def test_thread_created_notification_needs_no_reply(self):
        session = debug.Session()
        session.registers = Mock(side_effect=[
            dict(event=255, eax=208, eip=0x36620B), dict(event=1, eip=0x362295)])
        session.command = Mock()
        session.execute = Mock(return_value=dict(reached=False, watchdog_interrupted=True))
        result = session.run_until(0, 2)
        self.assertIn("thread-created", result["console"])
        session.command.assert_not_called()
        session.execute.assert_called_once()

    def test_console_ack_then_execute(self):
        session = debug.Session()
        session.registers = Mock(side_effect=[
            dict(event=255, eax=10, eip=1), dict(event=3, eip=0x2C200E)])
        session.command = Mock(return_value="4849")
        session.execute = Mock(return_value=dict(reached=True, watchdog_interrupted=False))
        self.assertEqual(session.run_until(0x2C200E, 2)["console"], "HI")
        session.command.assert_called_once_with("console", "CONSOLE")

    def test_many_execution_hit_and_protocol_validation(self):
        session = debug.Session()
        session.command = Mock(return_value="3 0 3 2C2010 1")
        result = session.execute_many([0x2C200E, 0x2C2010], 3)
        self.assertTrue(result["reached"])
        self.assertEqual(result["address"], 0x2C2010)
        session.command.assert_called_once_with("runmany 3 2C200E 2C2010", "STOP", timeout=18)
        for response in ("3 0 3 2C2011 1", "3 0 1 2C2010 1", "3 0 3 2C2010 2", "3"):
            session.command.return_value = response
            with self.subTest(response=response), self.assertRaises(RuntimeError):
                session.execute_many([0x2C200E, 0x2C2010], 3)
        session.command.return_value = "1 1 1 2C2010 0"
        self.assertFalse(session.execute_many([0x2C200E, 0x2C2010], 3)["reached"])

    def test_many_rejects_invalid_input_without_io(self):
        session = debug.Session()
        session.command = Mock()
        session.registers = Mock()
        bad = ([], [0x100000] * 2, [0xFFFFF], [debug.BREAKPOINT_MAX_ADDRESS + 1],
               [True], [0x100000 + i for i in range(17)], None)
        for addresses in bad:
            with self.subTest(addresses=addresses), self.assertRaises(ValueError):
                session.run_until_many(addresses, 3)
        for seconds in (0, 11, 1.5, True):
            with self.assertRaises(ValueError):
                session.run_until_many([0x100000], seconds)
        session.command.assert_not_called()
        session.registers.assert_not_called()

    def test_adjacent_breakpoints_rejected_by_both_execution_apis(self):
        session = debug.Session()
        session.command = Mock()
        session.registers = Mock()
        for addresses in ([0x200000, 0x200001], [0x200001, 0x200000],
                          [0x200000, 0x200003, 0x200001],
                          [debug.BREAKPOINT_MAX_ADDRESS, debug.BREAKPOINT_MAX_ADDRESS - 1]):
            for execute in (session.execute_many, session.run_until_many):
                with self.subTest(addresses=addresses, execute=execute.__name__), \
                        self.assertRaisesRegex(ValueError, "Adjacent"):
                    execute(addresses, 3)
        session.command.assert_not_called()
        session.registers.assert_not_called()

    def test_many_run_preserves_console_and_actual_hit(self):
        session = debug.Session()
        session.registers = Mock(side_effect=[
            dict(event=255, eax=10, eip=1), dict(event=3, eip=0x2C2010)])
        session.command = Mock(return_value="4849")
        session.execute_many = Mock(return_value=dict(reached=True, watchdog_interrupted=False,
                                                      address=0x2C2010))
        result = session.run_until_many([0x2C200E, 0x2C2010], 3)
        self.assertEqual((result["address"], result["reached"], result["console"]),
                         (0x2C2010, True, "HI"))
        session.command.assert_called_once_with("console", "CONSOLE")

    def test_many_one_second_budget_executes(self):
        session = debug.Session()
        session.registers = Mock(return_value=dict(event=1, eip=0x200000))
        session.execute_many = Mock(return_value=dict(reached=False, watchdog_interrupted=True,
                                                      address=0x200000))
        self.assertTrue(session.run_until_many([0x200000], 1)["watchdog_interrupted"])
        session.execute_many.assert_called_once_with((0x200000,), 1)


if __name__ == "__main__":
    unittest.main()
