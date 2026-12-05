"""Local ETS bench debugger. Uses only Python's standard library and installed DLLs."""

import argparse
import bisect
import cmd
from collections import deque
import hashlib
import itertools
import json
import math
import os
from pathlib import Path
import queue
import re
import struct
import subprocess
import sys
import threading
import time


ROOT = Path(__file__).resolve().parent

def state_root():
    directory = os.environ.get("ETS_STATE_DIRECTORY")
    return Path(directory) if directory else ROOT
DEFAULT_IMAGE = (Path(os.environ["ETS_TARGET_IMAGE"])
                 if os.environ.get("ETS_TARGET_IMAGE") else None)
BREAKPOINT_MIN_ADDRESS = 0x100000
BREAKPOINT_MAX_ADDRESS = 0x7FFFFC0
BREAKPOINT_MAX_COUNT = 16
REG_NAMES = (
    "event value protected cs eip ss esp ebp eflags eax ebx ecx edx esi edi cr2 ds es fs gs"
).split()


class Image:
    def __init__(self, path):
        self.path = Path(path).resolve(strict=True)
        self.data = self.path.read_bytes()
        self.sha256 = hashlib.sha256(self.data).hexdigest()
        pe = self.unpack("<I", 0x3C)[0]
        if self.data[:2] != b"MZ" or self.data[pe:pe + 4] != b"PE\0\0":
            raise ValueError("Not a PE executable")
        machine, count, _, _, _, opt_size, _ = self.unpack("<HHIIIHH", pe + 4)
        opt = pe + 24
        if machine != 0x14C or self.unpack("<H", opt)[0] != 0x10B:
            raise ValueError("Expected PE32/i386")
        self.base = self.unpack("<I", opt + 28)[0]
        self.entry = self.base + self.unpack("<I", opt + 16)[0]
        self.sections = []
        self.section_flags = []
        for i in range(count):
            pos = opt + opt_size + 40 * i
            name, size, rva, raw_size, raw = self.unpack("<8sIIII", pos)
            self.sections.append((rva, size, raw, raw_size, name.rstrip(b"\0")))
            self.section_flags.append(self.unpack("<I", pos + 36)[0])
        debug_rva, debug_size = self.unpack("<II", opt + 96 + 6 * 8)
        debug = self.file_offset(self.base + debug_rva, debug_size)
        self.cv = None
        for pos in range(debug, debug + debug_size, 28):
            _, _, _, _, kind, size, _, raw = self.unpack("<IIHHIIII", pos)
            if kind == 2:
                self.cv = self.slice(raw, size)
        if self.cv is None or self.cv[:4] != b"NB11":
            raise ValueError("Expected embedded NB11 CodeView information")
        self.procedures = []
        self.lines = []
        self.sources = set()
        self.type_data = b""
        self.type_offsets = ()
        self._load_symbols()
        self.procedures.sort(key=lambda p: p["address"])
        self.lines.sort(key=lambda p: (p["address"], p["file"], p["line"]))
        self._proc_addresses = [p["address"] for p in self.procedures]
        self._line_addresses = [p["address"] for p in self.lines]
        self.publics = []
        map_path = self.path.with_suffix(".map")
        if map_path.is_file():
            for line in map_path.read_text(errors="replace").splitlines():
                match = re.fullmatch(r"\s*([0-9A-Fa-f]{8})\s+(\S+)\s*", line)
                if match:
                    self.publics.append((int(match[1], 16), match[2]))
        self.publics.sort()
        self._public_addresses = [p[0] for p in self.publics]

    def unpack(self, fmt, offset):
        return struct.unpack(fmt, self.slice(offset, struct.calcsize(fmt)))

    def slice(self, offset, size):
        if offset < 0 or size < 0 or offset + size > len(self.data):
            raise ValueError("Executable record outside file")
        return self.data[offset:offset + size]

    def file_offset(self, address, count):
        rva = address - self.base
        for start, _, raw, size, _ in self.sections:
            if raw and start <= rva and rva + count <= start + size:
                return raw + rva - start
        raise ValueError("Address has no file-backed section: 0x%08X" % address)

    def bytes_at(self, address, count):
        return self.slice(self.file_offset(address, count), count)

    def segment_address(self, segment, offset):
        if not 1 <= segment <= len(self.sections):
            raise ValueError("Unknown CodeView segment %d" % segment)
        return self.base + self.sections[segment - 1][0] + offset

    def _load_symbols(self):
        d = self.cv

        def unpack(fmt, offset):
            return struct.unpack_from(fmt, d, offset)

        def pascal(blob, offset):
            length = blob[offset]
            if offset + 1 + length > len(blob):
                raise ValueError("Truncated CodeView name")
            return blob[offset + 1:offset + 1 + length].decode("ascii", "replace")

        directory = unpack("<I", 4)[0]
        hs, es, count, next_dir, _ = unpack("<HHIII", directory)
        if hs != 16 or es != 12 or next_dir:
            raise ValueError("Unsupported CodeView directory layout")
        for i in range(count):
            kind, module, start, size = unpack("<HHII", directory + hs + es * i)
            if start + size > len(d):
                raise ValueError("CodeView subsection outside debug data")
            if kind == 0x12B:
                flags, type_count = unpack("<II", start)
                if flags != 2:
                    raise ValueError("Unsupported global type table")
                self.type_offsets = unpack("<%dI" % type_count, start + 8)
                self.type_data = d[start + 8 + 4 * type_count:start + size]
            if kind == 0x125:
                blob = d[start:start + size]
                if struct.unpack_from("<I", blob)[0] != 2:
                    raise ValueError("Unsupported symbol stream signature")
                pos = 4
                proc = None
                while pos + 4 <= size:
                    length, typ = struct.unpack_from("<HH", blob, pos)
                    end = pos + length + 2
                    if length < 2 or end > size:
                        raise ValueError("Invalid CodeView symbol length")
                    if typ in (0x100A, 0x100B):
                        fields = struct.unpack_from("<8IHB", blob, pos + 4)
                        proc = dict(
                            address=self.segment_address(fields[8], fields[7]),
                            size=fields[3], name=pascal(blob, pos + 39),
                            module=module, end=fields[1], locals=[],
                            debug_start=fields[4], debug_end=fields[5], flags=fields[9],
                        )
                        self.procedures.append(proc)
                        scopes = []
                    elif typ == 0x207 and proc:
                        _, block_end, length, offset, segment = struct.unpack_from(
                            "<4IH", blob, pos + 4)
                        scopes.append((block_end, self.segment_address(segment, offset), length))
                    elif typ == 0x1006 and proc and pos < proc["end"]:
                        scopes = [scope for scope in scopes if pos < scope[0]]
                        offset, type_id = struct.unpack_from("<iI", blob, pos + 4)
                        proc["locals"].append(dict(
                            name=pascal(blob, pos + 12), offset=offset, type=type_id,
                            scope=[(low, low + length) for _, low, length in scopes],
                        ))
                    pos = end
            elif kind == 0x127:
                blob = d[start:start + size]
                files, _ = struct.unpack_from("<HH", blob)
                for fi in range(files):
                    foff = struct.unpack_from("<I", blob, 4 + fi * 4)[0]
                    segments, _ = struct.unpack_from("<HH", blob, foff)
                    name = pascal(blob, foff + 4 + segments * 12)
                    self.sources.add(name)
                    source = (self.path.parent / Path(name)).resolve()
                    for si in range(segments):
                        line_off = struct.unpack_from("<I", blob, foff + 4 + si * 4)[0]
                        low, high = struct.unpack_from(
                            "<II", blob, foff + 4 + segments * 4 + si * 8
                        )
                        segment, pairs = struct.unpack_from("<HH", blob, line_off)
                        offsets = struct.unpack_from("<%dI" % pairs, blob, line_off + 4)
                        lines = struct.unpack_from("<%dH" % pairs, blob, line_off + 4 + pairs * 4)
                        for offset, line in zip(offsets, lines):
                            self.lines.append(dict(
                                address=self.segment_address(segment, offset),
                                low=self.segment_address(segment, low),
                                high=self.segment_address(segment, high),
                                line=line, file=str(source), module=module,
                            ))

    def procedure(self, name):
        matches = [p for p in self.procedures if p["name"] == name]
        if not matches:
            matches = [dict(address=a, name=n, size=0, locals=[], source="linker-map")
                       for a, n in self.publics if n == name]
        if len(matches) != 1:
            raise ValueError("Expected one procedure named %r, found %d" % (name, len(matches)))
        return matches[0]

    def location(self, address):
        result = dict(address="0x%08X" % address)
        if self.sections[0][0] <= address - self.base < (
                self.sections[0][0] + self.sections[0][1]):
            idx = bisect.bisect_right(self._public_addresses, address) - 1
            if idx >= 0:
                start, name = self.publics[idx]
                result["nearest_map_symbol"] = dict(name=name, offset=address - start)
        idx = bisect.bisect_right(self._proc_addresses, address) - 1
        if idx >= 0:
            proc = self.procedures[idx]
            if address < proc["address"] + proc["size"]:
                result.update(function=proc["name"], offset=address - proc["address"])
        idx = bisect.bisect_right(self._line_addresses, address) - 1
        if idx >= 0:
            candidate_address = self.lines[idx]["address"]
            candidates = []
            while idx >= 0 and self.lines[idx]["address"] == candidate_address:
                line = self.lines[idx]
                if line["low"] <= address <= line["high"]:
                    candidates.append(dict(file=line["file"], line=line["line"]))
                idx -= 1
            if candidates:
                result["source_candidates"] = candidates
        return result

    def type_info(self, type_id, depth=0):
        if depth > 16:
            raise ValueError("Cyclic CodeView type aliases")
        simple = {
            3: ("void", 0, None), 0x10: ("char", 1, True),
            0x11: ("short", 2, True), 0x12: ("long", 4, True),
            0x13: ("long long", 8, True), 0x20: ("unsigned char", 1, False),
            0x21: ("unsigned short", 2, False), 0x22: ("unsigned long", 4, False),
            0x23: ("unsigned long long", 8, False), 0x30: ("bool", 1, False),
            0x40: ("float", 4, "float"), 0x41: ("double", 8, "float"),
            0x70: ("char", 1, True), 0x71: ("wchar_t", 2, False),
            0x72: ("short", 2, True), 0x73: ("unsigned short", 2, False),
            0x74: ("int", 4, True), 0x75: ("unsigned int", 4, False),
        }
        if type_id < 0x1000:
            if type_id & 0xF00 == 0x400:
                target = type_id & 0xFF
                base = self.type_info(target, depth + 1)
                return dict(name=base["name"] + " *", size=4, kind="pointer", target=target)
            if type_id not in simple:
                return dict(name="CodeView primitive 0x%X" % type_id, kind="unsupported")
            name, size, signed = simple[type_id]
            return dict(name=name, size=size, kind="scalar", signed=signed)
        if not 0 <= type_id - 0x1000 < len(self.type_offsets):
            raise ValueError("Type index outside CodeView table")
        pos = self.type_offsets[type_id - 0x1000]
        length, leaf = struct.unpack_from("<HH", self.type_data, pos)
        d = self.type_data[pos:pos + length + 2]
        if len(d) != length + 2:
            raise ValueError("Truncated CodeView type")
        if leaf == 0x1001:
            target, attributes = struct.unpack_from("<IH", d, 4)
            info = self.type_info(target, depth + 1)
            return dict(info, name=("const " if attributes & 1 else "") + info["name"],
                        modifiers=info.get("modifiers", 0) | attributes)
        if leaf == 0x1002:
            target, attributes = struct.unpack_from("<II", d, 4)
            if attributes & 0x1F != 10 or (attributes >> 5) & 7 not in (0, 1):
                return dict(name="Unsupported non-flat/member pointer", kind="unsupported")
            info = self.type_info(target, depth + 1)
            return dict(name=info["name"] + " *", size=4, kind="pointer",
                        target=target, attributes=attributes)
        if leaf == 0x1007:
            target = struct.unpack_from("<I", d, 8)[0]
            info = self.type_info(target, depth + 1)
            n = d[16]
            return dict(info, name=d[17:17 + n].decode("ascii", "replace"), kind="enum")
        if leaf in (0x1004, 0x1005, 0x1003):
            numeric = 20 if leaf in (0x1004, 0x1005) else 12
            size = struct.unpack_from("<H", d, numeric)[0]
            if size >= 0x8000:
                return dict(name="large aggregate", kind="unsupported")
            if leaf == 0x1003:
                target = struct.unpack_from("<I", d, 4)[0]
                info = self.type_info(target, depth + 1)
                return dict(name=info["name"] + "[]", size=size, kind="aggregate",
                            element=target)
            name_pos = numeric + 2
            n = d[name_pos]
            result = dict(name=d[name_pos + 1:name_pos + 1 + n].decode("ascii", "replace"),
                          size=size, kind="aggregate")
            if leaf in (0x1004, 0x1005):
                result.update(field_count=struct.unpack_from("<H", d, 4)[0],
                              properties=struct.unpack_from("<H", d, 6)[0],
                              field_list=struct.unpack_from("<I", d, 8)[0],
                              is_class=leaf == 0x1004)
            return result
        return dict(name="CodeView leaf 0x%X" % leaf, kind="unsupported")

    def member_field(self, info, name):
        count, index = info.get("field_count"), info.get("field_list")
        if (type(count) is not int or not 1 <= count <= 128 or type(index) is not int
                or info.get("properties", 0) & 0x80
                or not 0x1000 <= index < 0x1000 + len(self.type_offsets)):
            raise ValueError("Unsupported or incomplete structure layout")
        pos = self.type_offsets[index - 0x1000]
        length, leaf = struct.unpack_from("<HH", self.type_data, pos)
        data = self.type_data[pos:pos + length + 2]
        if len(data) != length + 2:
            raise ValueError("Truncated CodeView field list")
        if leaf != 0x1203:
            raise ValueError("Unsupported structure field list")
        pos, seen, found = 4, 0, []
        while pos < len(data):
            if data[pos] >= 0xF0:
                padding = data[pos] - 0xF0
                if not padding or data[pos:pos + padding] != bytes(range(0xF0 + padding, 0xF0, -1)):
                    raise ValueError("Invalid CodeView field padding")
                pos += padding
                continue
            if pos + 8 > len(data):
                raise ValueError("Truncated CodeView field")
            leaf, attributes, type_id = struct.unpack_from("<HHI", data, pos)
            if leaf == 0x1405:
                if pos + 11 > len(data):
                    raise ValueError("Truncated CodeView member")
                offset = struct.unpack_from("<H", data, pos + 8)[0]
                if offset >= 0x8000:
                    raise ValueError("Unsupported CodeView member offset")
                name_pos = pos + 10
            elif leaf == 0x1406:
                name_pos = pos + 8
            elif leaf == 0x140B:
                name_pos = pos + 8 + (4 if (attributes >> 2) & 7 in (4, 6) else 0)
            else:
                raise ValueError("Unsupported structure field layout")
            if name_pos >= len(data) or name_pos + 1 + data[name_pos] > len(data):
                raise ValueError("Truncated CodeView field name")
            end = name_pos + 1 + data[name_pos]
            field_name = data[name_pos + 1:end].decode("ascii", "replace")
            if leaf == 0x1405 and field_name == name:
                field_type = self.type_info(type_id)
                size = field_type.get("size", 0)
                if (field_type.get("kind") not in ("scalar", "pointer", "enum")
                        or not 1 <= size <= 8 or offset + size > info["size"]
                        or (field_type.get("signed") == "float" and size not in (4, 8))):
                    raise ValueError("Unsupported structure member type or offset")
                found.append(dict(name=field_name, offset=offset, type_info=field_type))
            seen += 1
            pos = end
        if seen != count or len(found) > 1:
            raise ValueError("Incomplete or ambiguous structure field list")
        if not found:
            raise ValueError("Structure member is unavailable")
        return found[0]

    def struct_fields(self, info):
        count, index = info.get("field_count"), info.get("field_list")
        if (count is None or index is None or not 1 <= count <= 128
                or info.get("properties", 0) & 0x80
                or not 0x1000 <= index < 0x1000 + len(self.type_offsets)):
            return None
        pos = self.type_offsets[index - 0x1000]
        length, leaf = struct.unpack_from("<HH", self.type_data, pos)
        data = self.type_data[pos:pos + length + 2]
        if len(data) != length + 2:
            raise ValueError("Truncated CodeView field list")
        if leaf != 0x1203:
            return None
        fields = []
        pos = 4
        while pos < len(data):
            if data[pos] >= 0xF0:
                padding = data[pos] - 0xF0
                if not padding or data[pos:pos + padding] != bytes(range(0xF0 + padding, 0xF0, -1)):
                    raise ValueError("Invalid CodeView field padding")
                pos += padding
                continue
            if pos + 2 > len(data):
                raise ValueError("Truncated CodeView field")
            if struct.unpack_from("<H", data, pos)[0] != 0x1405:
                return None
            if pos + 11 > len(data):
                raise ValueError("Truncated CodeView field")
            _, _, type_id, offset = struct.unpack_from("<HHIH", data, pos)
            if offset >= 0x8000:
                return None
            name_length = data[pos + 10]
            end = pos + 11 + name_length
            if end > len(data):
                raise ValueError("Truncated CodeView field name")
            name = data[pos + 11:end].decode("ascii", "replace")
            field_type = self.type_info(type_id)
            size = field_type.get("size", 0)
            if (not name or any(field["name"] == name for field in fields)
                    or field_type.get("kind") not in ("scalar", "pointer", "enum")
                    or not 1 <= size <= 8 or offset + size > info["size"]
                    or (field_type.get("signed") == "float" and size not in (4, 8))):
                return None
            fields.append(dict(name=name, offset=offset, type_info=field_type))
            if len(fields) > count:
                return None
            pos = end
        return fields if len(fields) == count else None

    def resolve(self, text):
        if text.lower().startswith("0x"):
            address = int(text, 16)
        elif re.search(r":\d+$", text):
            filename, line = text.rsplit(":", 1)
            matches = {p["address"] for p in self.lines
                       if p["line"] == int(line)
                       and (p["file"].lower() == str(Path(filename).resolve()).lower()
                            or Path(p["file"]).name.lower() == filename.lower())}
            if len(matches) != 1:
                raise ValueError("Source breakpoint must resolve uniquely; %d addresses found" %
                                 len(matches))
            address = matches.pop()
        else:
            address = self.procedure(text)["address"]
        if not BREAKPOINT_MIN_ADDRESS <= address <= BREAKPOINT_MAX_ADDRESS:
            raise ValueError("Breakpoint address is outside the recoverable target range")
        self.bytes_at(address, 64)
        code = self.sections[0]
        if not self.base + code[0] <= address < self.base + code[0] + code[1]:
            raise ValueError("Breakpoint is not in the CODE section")
        return address


def frame_procedure(image, ip):
    idx = bisect.bisect_right(image._proc_addresses, ip) - 1
    if idx < 0:
        raise ValueError("No CodeView procedure for this instruction")
    proc = image.procedures[idx]
    offset = ip - proc["address"]
    if not 0 <= offset < proc["size"]:
        raise ValueError("No CodeView procedure for this instruction")
    if not proc["debug_start"] <= offset < proc["debug_end"]:
        raise ValueError("Prologue/epilogue: EBP frame not reliable")
    if not proc["flags"] & 1 or proc["debug_start"] < 3:  # CodeView CV_PFLAG_NOFPO
        raise ValueError("Procedure does not establish a verifiable EBP frame")
    if not any(flags & 0x20000000 and image.base + rva <= ip < image.base + rva + size
               for (rva, size, _, _, _), flags in zip(image.sections, image.section_flags)):
        raise ValueError("Procedure is not in an executable section")
    try:
        prologue = image.bytes_at(proc["address"], 3)
    except ValueError:
        raise ValueError("Procedure prologue is not file-backed") from None
    if prologue not in (b"\x55\x8b\xec", b"\x55\x89\xe5"):
        raise ValueError("Procedure does not have a supported EBP prologue")
    return proc


def backtrace(session, image, limit=24):
    regs = session.registers()
    frames = [dict(index=0, bp=regs["ebp"], ip=regs["eip"],
                   location=image.location(regs["eip"]))]
    try:
        frame_procedure(image, regs["eip"])
    except ValueError as error:
        return dict(frames=frames, stopped=str(error))
    bp = regs["ebp"]
    stack_high = min(regs["esp"] + 0x100000, 0x100000000)
    for _ in range(limit - 1):
        if bp % 4 or not regs["esp"] <= bp or bp + 8 > stack_high:
            return dict(frames=frames, stopped="EBP outside bounded stack window")
        data = session.read(regs["ss"], bp, 8)
        if len(data) != 8:
            return dict(frames=frames, stopped="Short EBP frame read")
        next_bp, ip = struct.unpack("<II", data)
        if not ip:
            return dict(frames=frames, stopped="Null return address")
        if (next_bp % 4 or next_bp <= bp or next_bp - bp > 0x10000
                or next_bp + 8 > stack_high):
            return dict(frames=frames, stopped="Invalid caller EBP; no FPO unwinding attempted")
        try:
            frame_procedure(image, ip - 1)
        except ValueError as error:
            return dict(frames=frames, stopped="Unverifiable caller return address: %s" % error)
        frames.append(dict(index=len(frames), bp=next_bp, ip=ip,
                           location=image.location(ip - 1)))
        bp = next_bp
    return dict(frames=frames, stopped="Frame limit reached")


def local_values(session, image, frame=None, read_values=True):
    regs = session.registers()
    ip = regs["eip"] if frame is None or frame["index"] == 0 else frame["ip"] - 1
    bp = regs["ebp"] if frame is None or frame["index"] == 0 else frame["bp"]
    proc = frame_procedure(image, ip)
    if (bp % 4 or bp < regs["esp"]
            or bp + 8 > min(regs["esp"] + 0x100000, 0x100000000)):
        raise ValueError("No valid bounded EBP frame")
    if not read_values and regs["ss"] != 0x20:
        raise ValueError("Local address requires the flat stack selector")
    stack_low = regs["esp"]
    stack_high = min(regs["esp"] + 0x100000, bp + 0x10000, 0x100000000)
    values = []
    for local in proc["locals"]:
        item = dict(local)
        if any(not low <= ip < high for low, high in local["scope"]):
            item["unavailable"] = "Out of lexical scope"
        else:
            info = image.type_info(local["type"])
            item["type_info"] = info
            size = info.get("size", 0)
            address = bp + local["offset"]
            in_stack = (size > 0 and stack_low <= address
                        and address + size <= stack_high)
            if in_stack:
                item["address"] = "0x%08X" % address
            if not read_values:
                if not in_stack:
                    item["unavailable"] = "Local lies outside the bounded stack window"
                values.append(item)
                continue
            if info["kind"] in ("pointer", "scalar", "enum") and 0 < size <= 8:
                if not in_stack:
                    item["unavailable"] = "Local lies outside the bounded stack window"
                else:
                    data = session.read(regs["ss"], address, size)
                    if len(data) != size:
                        raise RuntimeError("Short target memory response")
                    if info.get("signed") == "float":
                        item["value"] = struct.unpack("<f" if size == 4 else "<d", data)[0]
                    else:
                        value = int.from_bytes(data, "little", signed=info.get("signed") is True)
                        item["value"] = ("0x%08X" % value if info["kind"] == "pointer" else value)
            else:
                item["unavailable"] = "Aggregate/unsupported type; no speculative evaluation"
        values.append(item)
    return dict(function=proc["name"], values=values,
                qualification="Raw stack values can be uninitialized; source may differ from build-time text")


def source_excerpt(image, address, radius=4):
    candidates = image.location(address).get("source_candidates", [])
    if len(candidates) != 1:
        raise ValueError("Source location is unavailable or ambiguous: %s" % candidates)
    source = candidates[0]
    lines = Path(source["file"]).read_text(encoding="mbcs").splitlines()
    current = source["line"]
    if not 1 <= current <= len(lines):
        raise ValueError("Recorded source line is outside the current file")
    return dict(file=source["file"], line=current,
                qualification="Current source text, not authenticated build-time text",
                text="\n".join(("%s %5d %s" % (">" if number == current else " ",
                                               number, lines[number - 1]))
                               for number in range(max(1, current - radius),
                                                   min(len(lines), current + radius) + 1)))


class HelperExitError(RuntimeError):
    def __init__(self, returncode, trace):
        self.summary = ("ETS helper exited unexpectedly (0x%08X); target state is unconfirmed. "
                        "Preserve any recovery record and snapshot. If the ETS monitor is "
                        "unresponsive, reboot the target before recovery; rebooting discards "
                        "the running application. No automatic retry." % (returncode & 0xFFFFFFFF))
        super().__init__(self.summary + ("\n" + trace if trace else ""))


class Session:
    def __init__(self, port="COM4", *, download_image=None, empty_startup=False,
                 download_verification="full", vendor_image=None, vendor_download=False,
                 vendor_directory=None):
        if not isinstance(port, str) or re.fullmatch(r"(?:COM[1-4]|LPT[1-3])", port, re.IGNORECASE) is None:
            raise ValueError("Debugger port must be COM1..COM4 or LPT1..LPT3")
        self.port = port.upper()
        if download_image is not None and self.port.startswith("LPT"):
            raise ValueError("Image download currently supports COM1..COM4 only")
        self.download_image = download_image
        if vendor_image is not None and download_image is not None:
            raise ValueError("Select either the custom or vendor loader")
        if type(vendor_download) is not bool:
            raise ValueError("vendor_download must be a boolean")
        if vendor_download and vendor_image is None:
            raise ValueError("Vendor download requires a vendor image")
        if vendor_image is not None and self.port.startswith("LPT"):
            raise ValueError("Vendor launch currently supports COM1..COM4 only")
        self.vendor_image = vendor_image
        self.vendor_download = vendor_download
        if vendor_directory is not None and (
                not isinstance(vendor_directory, str) or
                not Path(vendor_directory).is_absolute()):
            raise ValueError("vendor_directory must be an absolute path")
        self.vendor_directory = vendor_directory
        self.vendor_startup_pending = vendor_image is not None
        if download_verification not in ("full", "transport"):
            raise ValueError("download_verification must be full or transport")
        if download_image is None and download_verification != "full":
            raise ValueError("Transport-only verification requires a download")
        self.download_verification = download_verification
        if type(empty_startup) is not bool:
            raise ValueError("empty_startup must be a boolean")
        self.empty_startup = (empty_startup or download_image is not None or
                              vendor_image is not None)
        self.on_download_progress = None
        self.process = None
        self.responses = queue.Queue()
        self.trace = deque(maxlen=2000)

    def __enter__(self):
        arguments = [str(ROOT / "EtsConfigHost.exe"), "session-" + self.port.lower()]
        if self.download_image is not None:
            arguments = [arguments[0], "download-" + self.port.lower(),
                         str(self.download_image.path), self.download_image.sha256,
                         "RESET-AND-DOWNLOAD-TRANSPORT-ONLY" if self.download_verification == "transport"
                         else "RESET-AND-DOWNLOAD"]
        elif self.vendor_image is not None:
            arguments = [arguments[0], "vendor-" + self.port.lower(), str(self.vendor_image.path),
                         "VENDOR-DOWNLOAD" if self.vendor_download else "VENDOR-NO-DOWNLOAD"]
        environment = os.environ.copy()
        if self.vendor_directory is not None:
            environment["ETS_VENDOR_DIRECTORY"] = self.vendor_directory
        self.process = subprocess.Popen(
            arguments,
            cwd=state_root(), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, bufsize=1, env=environment,
        )
        self.readers = []
        for stream in (self.process.stdout, self.process.stderr):
            thread = threading.Thread(target=self._read, args=(stream,), daemon=True)
            thread.start()
            self.readers.append(thread)
        try:
            if self.download_image is not None:
                stop = self._receive("STOP", timeout=2400).split()
                if (len(stop) != 5 or stop[:3] != ["1", "0", "1"] or stop[4] != "0"):
                    raise RuntimeError("Download bootstrap stop is unconfirmed")
                downloaded = self._receive("DOWNLOADED").split()
                if (len(downloaded) != 2 or downloaded[0] != self.download_image.sha256 or
                        int(downloaded[1], 16) != int(stop[3], 16)):
                    raise RuntimeError("Download image identity or entry stop is unconfirmed")
            self._receive("READY", timeout=2400 if self.vendor_image is not None else 20)
        except BaseException:
            print("\n".join(list(self.trace)[-20:]), file=sys.stderr)
            self.close()
            raise
        return self

    def _read(self, stream):
        for line in stream:
            line = line.rstrip("\r\n")
            self.trace.append(line)
            if self.on_download_progress is not None and line.startswith("ETS DOWNLOAD "):
                self.on_download_progress(line[len("ETS DOWNLOAD "):])
            marker = line.find("BRIDGE ")
            if marker >= 0:
                self.responses.put(line[marker + 7:])
        if stream is self.process.stdout:
            self.responses.put("ERROR helper-output-closed")

    def _receive(self, expected, timeout=20):
        try:
            reply = self.responses.get(timeout=timeout)
        except queue.Empty:
            raise TimeoutError(
                "ETS command timed out; target state is unconfirmed. No automatic retry."
            ) from None
        if reply.split(" ", 1)[0] != expected:
            raise RuntimeError("ETS bridge: " + reply)
        return reply.split(" ", 1)[1] if " " in reply else ""

    def command(self, command, expected, timeout=20):
        if self.process.poll() is not None:
            raise RuntimeError("ETS helper already exited")
        self.process.stdin.write(command + "\n")
        self.process.stdin.flush()
        return self._receive(expected, timeout)

    def registers(self):
        values = self.command("regs", "REGS").split()
        if len(values) != len(REG_NAMES):
            raise RuntimeError("Unexpected register response shape")
        return dict(zip(REG_NAMES, (int(v, 16) for v in values)))

    def thread_list(self):
        fields = self.command("thread-list", "THREAD-LIST").split()
        if not fields or len(fields) < 3:
            raise RuntimeError("Unexpected thread-list response")
        count = int(fields[0], 10)
        if len(fields) != 1 + count * 3 + 2:
            raise RuntimeError("Unexpected thread-list response shape")
        threads = []
        for index in range(count):
            offset = 1 + index * 3
            packed = int(fields[offset + 1], 16).to_bytes(4, "little").rstrip(b"\0")
            if packed and any(value < 0x20 or value > 0x7E for value in packed):
                packed = b""
            priority = int(fields[offset + 2], 16)
            threads.append({"id": int(fields[offset], 16),
                            "name": packed.decode("cp437", errors="replace"),
                            "priority": None if priority == 0xFFFF else priority})
        return {"threads": threads,
                "selected": int(fields[-2], 16), "event": int(fields[-1], 16)}

    def select_thread(self, thread):
        if type(thread) is not int or not 1 <= thread <= 0xFFFFFFFF:
            raise ValueError("Thread ID is out of range")
        selected = int(self.command("select %X" % thread, "SELECTED"), 16)
        if selected != thread:
            raise RuntimeError("Vendor thread selection did not take effect")
        return selected

    def suspend_thread(self, thread):
        self.command("thread-suspend %X" % thread, "THREAD-SUSPENDED")

    def resume_thread(self, thread):
        self.command("thread-resume %X" % thread, "THREAD-RESUMED")

    def set_thread_priority(self, thread, priority):
        if not 0 <= priority <= 0xFFFF:
            raise ValueError("Thread priority is out of range")
        reply = self.command("thread-priority %X %X" % (thread, priority),
                             "THREAD-PRIORITY").split()
        if len(reply) != 2 or int(reply[0], 16) != thread or int(reply[1], 16) != priority:
            raise RuntimeError("Thread priority outcome unconfirmed")

    def abort_target_operation(self):
        return self.command("abort", "ABORTED")

    def terminate(self):
        if self.process is None:
            return
        process = self.process
        self.command("terminate", "TERMINATED", timeout=30)
        process.wait(timeout=10)

    def exception_bytes(self, offset=0, count=32):
        if not 0 <= offset <= 0xFFFF or not 1 <= count <= 512 or offset + count > 0x10000:
            raise ValueError("Exception query is out of range")
        return bytes.fromhex(self.command("exception %X %d" % (offset, count), "EXCEPTION"))

    def idt_bytes(self, offset=0, count=32):
        if not 0 <= offset <= 0xFFFF or not 1 <= count <= 512 or offset + count > 0x10000:
            raise ValueError("IDT query is out of range")
        return bytes.fromhex(self.command("idt %X %d" % (offset, count), "IDT"))

    def selector_info(self, selector):
        if not 0 <= selector <= 0xFFFF:
            raise ValueError("Selector is out of range")
        fields = self.command("selector %X" % selector, "SELECTOR").split()
        if len(fields) != 4 or len(fields[3]) != 16:
            raise RuntimeError("Unexpected selector response")
        return {"base": int(fields[0], 16), "limit": int(fields[1], 16),
                "attributes": int(fields[2], 16),
                "descriptor": bytes.fromhex(fields[3])}

    def masked_register_bytes(self, mask):
        if not 1 <= mask <= 0x3FFF:
            raise ValueError("Machine-state mask is out of range")
        data = bytes.fromhex(self.command("msbread %X" % mask, "MASKED-REGISTERS"))
        if len(data) != 372:
            raise RuntimeError("Unexpected machine-state response shape")
        return data

    def descriptor_info(self, selector):
        if not 0 <= selector <= 0xFFFF:
            raise ValueError("Selector is out of range")
        fields = self.command("descriptor %X" % selector, "DESCRIPTOR").split()
        if len(fields) != 4 or len(fields[3]) != 16:
            raise RuntimeError("Unexpected descriptor response")
        return {"base": int(fields[0], 16), "raw_limit": int(fields[1], 16),
                "byte_limit": int(fields[2], 16),
                "descriptor": bytes.fromhex(fields[3])}

    def pointer_to_linear(self, selector, offset):
        if not 0 <= selector <= 0xFFFF or not 0 <= offset <= 0xFFFFFFFF:
            raise ValueError("Pointer translation is out of range")
        return int(self.command("ptolin %X %X" % (selector, offset), "LINEAR"), 16)

    def target_info(self):
        fields = self.command("target-info", "TARGET-INFO").split()
        if len(fields) != 2:
            raise RuntimeError("Unexpected target-info response")
        return {"cpu": int(fields[0], 16), "process": int(fields[1], 16)}

    def bad_address(self):
        return int(self.command("bad-address", "BAD-ADDRESS"), 16)

    def hardware_breakpoint_status(self):
        return int(self.command("hardware-breakpoint-status",
                                "HARDWARE-BREAKPOINT-STATUS"), 16)

    def select_process(self, process):
        if not 0 <= process <= 0xFFFFFFFF:
            raise ValueError("Process ID is out of range")
        selected = int(self.command("process-select %X" % process,
                                    "PROCESS-SELECTED"), 16)
        if selected != process:
            raise RuntimeError("Vendor process selection did not take effect")
        return selected

    def io_read(self, port, width):
        if not 0 <= port <= 0xFFFF or width not in (1, 2, 4):
            raise ValueError("Invalid I/O port read")
        return int(self.command("ioread %X %d" % (port, width), "IO-READ"), 16)

    def io_write(self, port, width, value):
        if (not 0 <= port <= 0xFFFF or width not in (1, 2, 4) or
                not 0 <= value < (1 << (width * 8))):
            raise ValueError("Invalid I/O port write")
        self.command("iowrite %X %d %X" % (port, width, value), "IO-WRITE")

    def real_read(self, address, count):
        if not 0 <= address <= 0xFFFFF or not 1 <= count <= 400 or address + count > 0x100000:
            raise ValueError("Real-mode read is out of range")
        return bytes.fromhex(self.command("realread %X %d" % (address, count), "REAL-DATA"))

    def read(self, selector, address, count):
        if not 0 <= selector <= 0xFFFF or not 1 <= count <= 400:
            raise ValueError("Memory reads require a 16-bit selector and 1..400 bytes")
        if not 0 <= address <= 0xFFFFFFFF - count:
            raise ValueError("Memory read address out of range")
        data = bytes.fromhex(self.command("read %X %X %d" % (selector, address, count), "DATA"))
        if len(data) != count:
            raise RuntimeError("Short target memory response")
        return data

    def read_checked(self, selector, address, count):
        if not 0 <= selector <= 0xFFFF or not 1 <= count <= 400:
            raise ValueError("Memory reads require a 16-bit selector and 1..400 bytes")
        if not 0 <= address <= 0xFFFFFFFF - count:
            raise ValueError("Memory read address out of range")
        data = bytes.fromhex(self.command("readchecked %X %X %d" % (selector, address, count), "DATA"))
        if len(data) != count:
            raise RuntimeError("Short target memory response")
        return data

    def write(self, thread, registers, address, data):
        if (type(thread) is not int or not 0 <= thread <= 0xFFFFFFFF or
                type(address) is not int or not isinstance(data, bytes) or
                not 1 <= len(data) <= 400 or not 0 <= address <= 0xFFFFFFFF - len(data)):
            raise ValueError("Invalid memory write")
        values = [thread] + [registers[name] for name in REG_NAMES] + [address]
        if any(type(value) is not int or not 0 <= value <= 0xFFFFFFFF for value in values):
            raise ValueError("Invalid write context")
        result = self.command("write %s %s" % (
            " ".join("%X" % value for value in values), data.hex()), "WRITTEN")
        if result != str(len(data)):
            raise RuntimeError("Write outcome unconfirmed: invalid verification response")

    def execute(self, address=None, seconds=5):
        if address is None:
            if self.registers()["event"] == 255:
                raise RuntimeError("Monitor callback pending; use continue to service supported calls")
            command = "step"
        else:
            if not (address == 0 or BREAKPOINT_MIN_ADDRESS <= address <= BREAKPOINT_MAX_ADDRESS) or not 1 <= seconds <= 10:
                raise ValueError("Invalid run-until address or duration")
            command = "continue %d" % seconds if address == 0 else "rununtil %X %d" % (address, seconds)
        values = self.command(command, "STOP", timeout=seconds + 15).split()
        return self._execution_result(values, address, () if address in (None, 0) else (address,))

    def execute_atomic_step(self):
        if self.registers()["event"] == 255:
            raise RuntimeError("Monitor callback pending; use continue to service supported calls")
        values = self.command("step-atomic", "STOP", timeout=20).split()
        return self._execution_result(values, None, ())

    def set_instruction(self, thread, registers, address):
        values = [thread] + [registers[name] for name in REG_NAMES] + [address]
        if (any(type(value) is not int or not 0 <= value <= 0xFFFFFFFF for value in values)
                or not BREAKPOINT_MIN_ADDRESS <= address <= BREAKPOINT_MAX_ADDRESS):
            raise ValueError("Invalid Set Next Statement context or address")
        result = self.command("setip %s" % " ".join("%X" % value for value in values), "IP")
        if result != "%X" % address:
            raise RuntimeError("Set Next Statement outcome unconfirmed: unexpected instruction pointer")

    @staticmethod
    def _execution_result(values, requested_address, addresses):
        if len(values) != 5:
            raise RuntimeError("Unexpected execution response; rebuild the native helper")
        status, interrupted, event, ip, hit = (
            int(values[0]), int(values[1]), int(values[2], 16), int(values[3], 16), int(values[4])
        )
        if interrupted not in (0, 1) or hit not in (0, 1) or (
                hit and (ip not in addresses or event != 3)):
            raise RuntimeError("Inconsistent execution response")
        return dict(status=status, watchdog_interrupted=bool(interrupted), event=event,
                    address=ip, requested_address=requested_address,
                    reached=bool(hit))

    def execute_many(self, addresses, seconds):
        addresses = self._breakpoint_addresses(addresses)
        if not isinstance(seconds, int) or isinstance(seconds, bool) or not 1 <= seconds <= 10:
            raise ValueError("Invalid run-until duration")
        command = "runmany %d %s" % (seconds, " ".join("%X" % a for a in addresses))
        values = self.command(command, "STOP", timeout=seconds + 15).split()
        return self._execution_result(values, None, addresses)

    @staticmethod
    def _breakpoint_addresses(addresses):
        try:
            addresses = tuple(itertools.islice(iter(addresses), BREAKPOINT_MAX_COUNT + 1))
        except TypeError:
            raise ValueError("Breakpoint addresses must be an iterable") from None
        if (not 1 <= len(addresses) <= BREAKPOINT_MAX_COUNT or
                any(not isinstance(a, int) or isinstance(a, bool) or
                    not BREAKPOINT_MIN_ADDRESS <= a <= BREAKPOINT_MAX_ADDRESS for a in addresses) or
                len(set(addresses)) != len(addresses)):
            raise ValueError("Invalid or duplicate breakpoint addresses")
        ordered = sorted(addresses)
        if any(b - a == 1 for a, b in zip(ordered, ordered[1:])):
            raise ValueError("Adjacent breakpoint addresses are unsafe for recovery")
        return addresses

    def run_until(self, address, seconds):
        return self._run_until(address, seconds, False)

    def run_until_many(self, addresses, seconds):
        addresses = self._breakpoint_addresses(addresses)
        if not isinstance(seconds, int) or isinstance(seconds, bool) or not 1 <= seconds <= 10:
            raise ValueError("Invalid run-until duration")
        return self._run_until(addresses, seconds, True)

    def service_empty_startup(self, regs):
        call = regs["eax"]
        size = 4 if call == 207 else 5 if call in (201, 203) else 13
        address = regs["ecx"]
        if (regs["event"] != 255 or call not in (200, 201, 202, 203, 207) or
                regs["protected"] != 1 or regs["cs"] != 0x18 or regs["ss"] != 0x20 or
                regs["eflags"] & 0x100 or
                not 0x100000 <= regs["esp"] <= address <= regs["ebp"] <= 0x8000000 or
                address + size > regs["ebp"]):
            raise RuntimeError("Invalid startup callback context; target remains stopped")
        selected, event = self.command("threads", "THREADS").split()
        if int(selected, 16) != int(event, 16):
            raise RuntimeError("Startup callback event thread changed")
        thread = int(event, 16)
        if size == 4:
            self.write(thread, regs, address, struct.pack("<I", 0))
            return
        if size == 5:
            self.write(thread, regs, address, struct.pack("<IB", 1, 0))
            return
        fields = self.read_checked(0x20, address, size)
        destination, count = struct.unpack_from("<II", fields)
        if count == 0:
            reply = fields[:8] + struct.pack("<IB", 0, 0)
        elif destination == 0:
            reply = fields[:8] + struct.pack("<IB", 0, 1)
        else:
            if (not 0x100000 <= destination < 0x8000000 or
                    address <= destination < address + size):
                raise RuntimeError("Invalid startup callback buffer; target remains stopped")
            self.write(thread, regs, destination, b"\x00")
            reply = fields[:8] + struct.pack("<IB", 1, 0)
        self.write(thread, regs, address, reply)

    def _run_until(self, address, seconds, many):
        deadline = time.monotonic() + seconds
        output = []
        supported = (10, 200, 201, 202, 203, 207, 208) if self.empty_startup else (10, 207, 208)
        while True:
            regs = self.registers()
            if regs["event"] == 255 and regs["eax"] not in supported:
                return dict(reached=False, unsupported_monitor_call=regs["eax"],
                            address=regs["eip"], console="".join(output))
            if regs["event"] == 255 and regs["eax"] == 10:
                text = bytes.fromhex(self.command("console", "CONSOLE")).decode("cp437")
                output.append(text)
            elif regs["event"] == 255 and regs["eax"] == 208:
                output.append("ETS: thread-created notification.\n")
            elif regs["event"] == 255:
                self.service_empty_startup(regs)
            remaining = deadline - time.monotonic()
            if (many and remaining <= 0) or (not many and remaining < 1):
                return dict(reached=False, budget_expired=True, console="".join(output),
                            address=self.registers()["eip"])
            duration = min(10, max(1, math.ceil(remaining) if many else int(remaining)))
            result = (self.execute_many(address, duration) if many
                      else self.execute(address, duration))
            regs = self.registers()
            if result["reached"] or result["watchdog_interrupted"] or regs["event"] != 255:
                result["console"] = "".join(output)
                return result
            if regs["eax"] not in supported:
                result["unsupported_monitor_call"] = regs["eax"]
                result["console"] = "".join(output)
                return result

    def close(self):
        if self.process is None:
            return
        process = self.process
        forced = False
        try:
            if process.poll() is None:
                try:
                    self.command("quit", "BYE", timeout=3)
                    process.wait(timeout=3)
                except (TimeoutError, RuntimeError, OSError, subprocess.TimeoutExpired):
                    if process.poll() is None:
                        try:
                            process.wait(timeout=1)
                        except subprocess.TimeoutExpired:
                            forced = True
                            process.kill()
                            process.wait(timeout=5)
                            print("Helper stopped forcibly; target state unconfirmed.", file=sys.stderr)
            for thread in self.readers:
                thread.join(timeout=2)
            if forced or process.returncode:
                self._clean_registry(process.pid)
            if process.returncode:
                raise HelperExitError(process.returncode, "\n".join(list(self.trace)[-20:]))
        finally:
            for stream in (process.stdin, process.stdout, process.stderr):
                try:
                    stream.close()
                except OSError as error:
                    print("Closing helper pipe failed: %s" % error, file=sys.stderr)
            self.process = None

    @staticmethod
    def _clean_registry(pid):
        import winreg
        path = r"Software\PPM-SharedRam-Investigation\EtsConfigHost-%d" % pid

        def remove(root, name):
            try:
                key = winreg.OpenKey(root, name, 0, winreg.KEY_ALL_ACCESS | winreg.KEY_WOW64_32KEY)
            except FileNotFoundError:
                return
            with key:
                children = [winreg.EnumKey(key, i) for i in range(winreg.QueryInfoKey(key)[0])]
                for child in children:
                    remove(key, child)
            winreg.DeleteKeyEx(root, name, winreg.KEY_WOW64_32KEY)

        remove(winreg.HKEY_CURRENT_USER, path)

    def __exit__(self, exc_type, exc, tb):
        try:
            self.close()
        except (RuntimeError, OSError) as cleanup:
            if exc is None:
                raise
            print("Cleanup error: %s" % cleanup, file=sys.stderr)
        if exc is not None:
            print("\n".join(list(self.trace)[-20:]), file=sys.stderr)


class DebugConsole(cmd.Cmd):
    prompt = "ets> "
    intro = ("ETS bench debugger. Target is stopped; no download or reset.\n"
             "Commands: regs, source, stack, locals, until <name|file:line|0xaddr>, step,\n"
             "          continue [seconds], threads, thread <id>,\n"
             "          memory <0xaddr> <count>, thread <id>, screen, quit")

    def __init__(self, session, image):
        super().__init__()
        self.session = session
        self.image = image

    def onecmd(self, line):
        try:
            return super().onecmd(line)
        except (OSError, ValueError, RuntimeError, TimeoutError, struct.error) as error:
            print("%s: %s" % (type(error).__name__, error))
            if isinstance(error, (TimeoutError, OSError)):
                return True

    @staticmethod
    def show(value):
        print(json.dumps(value, indent=2))

    def do_regs(self, _):
        """Read selected thread registers and symbol location."""
        regs = self.session.registers()
        self.show(dict(registers=regs, location=self.image.location(regs["eip"])))

    def do_stack(self, _):
        """Read bounded EBP frame chain."""
        self.show(backtrace(self.session, self.image))

    def do_locals(self, _):
        """Read supported scalar/pointer locals; aggregates remain unexpanded."""
        self.show(local_values(self.session, self.image))

    def do_source(self, _):
        """Display current source text around the selected thread's instruction."""
        source = source_excerpt(self.image, self.session.registers()["eip"])
        print("%s:%d (%s)\n%s" % (source["file"], source["line"],
                                 source["qualification"], source["text"]))

    def do_threads(self, _):
        """Show selected and stopped-event thread IDs (not a full thread enumeration)."""
        current, event = self.session.command("threads", "THREADS").split()
        self.show(dict(selected=int(current, 16), event=int(event, 16)))

    def do_step(self, _):
        """Execute one instruction in the event thread, not one source line."""
        self.session.command("debugmode", "MODE")
        self.show(self.session.execute())
        self.do_regs("")

    def do_until(self, target):
        """Run up to ten seconds to a function, unique file:line or 0x address."""
        address = self.image.resolve(target.strip())
        expected = self.image.bytes_at(address, 64)
        if self.session.read(0x18, address, 64) != expected:
            raise RuntimeError("Breakpoint site differs from executable; refusing code change")
        self.session.command("debugmode", "MODE")
        self.show(self.session.run_until(address, 10))
        self.do_regs("")

    def do_continue(self, text):
        """Continue for 2..10 seconds; watchdog stops execution at the end."""
        seconds = int(text or "5")
        if not 2 <= seconds <= 10:
            raise ValueError("Continue duration must be 2..10 seconds")
        self.session.command("debugmode", "MODE")
        self.show(self.session.run_until(0, seconds))
        self.do_regs("")

    def do_memory(self, text):
        """memory <0xaddress> <count>, at most 400 bytes, flat data selector."""
        address, count = (int(value, 0) for value in text.split())
        print(self.session.read(0x20, address, count).hex(" "))

    def do_thread(self, text):
        """Select a known ETS thread ID for inspection; execution follows the event thread."""
        thread = int(text, 0)
        self.session.command("select %X" % thread, "SELECTED")
        current, event = self.session.command("threads", "THREADS").split()
        if int(current, 16) != thread:
            raise RuntimeError("Thread selection did not take effect")
        self.show(dict(selected=int(current, 16), event=int(event, 16)))
        self.do_regs("")

    def do_screen(self, _):
        """Read target VGA text screen."""
        data = b"".join(self.session.read(0x20, 0xB8000 + i, 400) for i in range(0, 4000, 400))
        print("\n".join(data[y * 160:(y + 1) * 160:2].decode("cp437").rstrip()
                        for y in range(25)))

    def do_quit(self, _):
        """Disconnect, leaving the target stopped."""
        return True

    def do_EOF(self, _):
        print()
        return True

    def emptyline(self):
        pass


def image_samples(image):
    if not image.sections or not image.section_flags[0] & 0x20000000:
        raise ValueError("The first image section must be executable code")
    rva, virtual_size, raw, raw_size, _ = image.sections[0]
    start = image.base + rva
    end = start + min(virtual_size, raw_size)
    if not raw or not start <= image.entry <= end - 64:
        raise ValueError("Entry point must have 64 file-backed bytes in the code section")

    samples = [("entry", image.entry)]
    candidates = {}
    for proc in image.procedures:
        address = proc["address"]
        if proc["size"] and start <= address <= end - 64:
            candidates.setdefault(address, proc["name"])
    for quarter in range(4):
        eligible = [(address, name) for address, name in candidates.items()
                    if all(abs(address - other) >= 64 for _, other in samples)]
        if not eligible:
            raise ValueError("Need four distinct non-overlapping CodeView procedure samples")
        center = start + (end - start) * (2 * quarter + 1) // 8
        address, name = min(eligible, key=lambda item: (abs(item[0] - center), item[0], item[1]))
        samples.append((name, address))

    return [(name, address, image.bytes_at(address, 64)) for name, address in samples]


def verify_image(session, image):
    registers = session.registers()
    if registers["cs"] != 0x18 or registers["protected"] != 1:
        raise RuntimeError("Expected flat protected-mode code selector 0x18")
    expected_samples = image_samples(image)
    results = []
    for name, address, expected in expected_samples:
        actual = session.read(0x18, address, len(expected))
        if actual != expected:
            raise RuntimeError("Loaded code mismatch at %s (0x%08X); refusing symbol/control use" %
                               (name, address))
        results.append(dict(name=name, address="0x%08X" % address, bytes=len(expected)))
    return dict(image=str(image.path), sha256=image.sha256, samples=results,
                qualification="Sample match only; not a whole-image identity proof")


def _read_breakpoint_journal():
    with (ROOT / "EtsPendingBreakpoint.bin").open("rb") as record:
        return record.read(8 + 68 * BREAKPOINT_MAX_COUNT + 1)


def recover_breakpoint(session, image):
    data = _read_breakpoint_journal()
    if len(data) < 8:
        raise ValueError("Invalid breakpoint journal length")
    magic, field = struct.unpack_from("<II", data)
    if magic == 0x45545354:
        raise RuntimeError("Interrupted instruction step: target state is unconfirmed; "
                           "automatic trap-flag and interrupt-flag recovery is unavailable. Preserve the journal "
                           "and inspect the target before any execution.")
    if magic == 0x45545342 and len(data) == 72:
        sites = [(field, data[8:])]
    elif magic == 0x4554534D and 2 <= field <= BREAKPOINT_MAX_COUNT and len(data) == 8 + 68 * field:
        sites = [(struct.unpack_from("<I", data, 8 + i * 68)[0],
                  data[12 + i * 68:76 + i * 68]) for i in range(field)]
    else:
        raise ValueError("Invalid breakpoint journal format")
    Session._breakpoint_addresses(address for address, _ in sites)
    if not image.sections or not image.section_flags[0] & 0x20000000:
        raise ValueError("The first image section must be executable code")
    addresses = set()
    for address, original in sites:
        if (address in addresses or not BREAKPOINT_MIN_ADDRESS <= address <= BREAKPOINT_MAX_ADDRESS
                or original[0] == 0xCC or image.resolve("0x%X" % address) != address
                or image.bytes_at(address, 64) != original):
            raise ValueError("Breakpoint journal does not match the selected executable")
        addresses.add(address)
    session.command("recover-prepare", "RECOVERY-PREPARED")
    verified = verify_image(session, image)
    session.command("recover", "RECOVERED")
    return verified


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path, default=DEFAULT_IMAGE,
                        help="Local PE executable with NB11 symbols (required unless "
                             "ETS_TARGET_IMAGE is set)")
    parser.add_argument("--port", default="COM4",
                        help="ETS debugger port COM1..COM4 or LPT1..LPT3 (default: COM4)")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("verify", help="Compare selected target code with the existing executable")
    sub.add_parser("status", help="Read saved target registers and resolve source/function")
    sub.add_parser("stack", help="Read bounded EBP frame chain; kernel FPO frames may end it")
    sub.add_parser("locals", help="Read supported scalar/pointer locals in the active debug frame")
    sub.add_parser("source", help="Display current source text around the saved instruction")
    sub.add_parser("screen", help="Read the target VGA text screen without executing")
    sub.add_parser("recover", help="Restore a journaled temporary breakpoint; never resumes")
    sub.add_parser("console", help="Interactive debugger; quit leaves the target stopped")
    sub.add_parser("step", help="Execute one instruction, then restore the trap flag")
    run = sub.add_parser("until", help="Run to a recoverable temporary software breakpoint")
    run.add_argument("function", help="Function name, unique file:line, or absolute 0x address")
    run.add_argument("--seconds", type=int, default=5, choices=range(1, 11))
    cont = sub.add_parser("continue", help="Run for a bounded interval, then request monitor stop")
    cont.add_argument("--seconds", type=int, default=5, choices=range(2, 11))
    symbols = sub.add_parser("symbols", help="Inspect local symbols without connecting to DOS")
    symbols.add_argument("name", nargs="?", default="main")
    lookup = sub.add_parser("lookup", help="Resolve a local absolute code address")
    lookup.add_argument("address", type=lambda x: int(x, 0))
    args = parser.parse_args(argv)
    try:
        if args.image is None:
            raise ValueError("Supply --image or set ETS_TARGET_IMAGE")
        image = Image(args.image)
        if args.command == "symbols":
            result = dict(image=str(image.path), sha256=image.sha256,
                          procedures=len(image.procedures), sources=len(image.sources),
                          line_pairs=len(image.lines), procedure=image.procedure(args.name))
        elif args.command == "lookup":
            result = image.location(args.address)
        else:
            if args.port.upper().startswith("LPT"):
                print("WARNING: LPT requires a compatible vendor I/O driver. LPT settings are "
                      "offline-probed only; actual LPT/driver operation is unverified.",
                      file=sys.stderr)
            with Session(args.port) as session:
                verified = (recover_breakpoint(session, image) if args.command == "recover"
                            else verify_image(session, image))
                result = verified
                if args.command == "stack":
                    result = backtrace(session, image)
                elif args.command == "locals":
                    result = local_values(session, image)
                elif args.command == "source":
                    result = source_excerpt(image, session.registers()["eip"])
                elif args.command == "recover":
                    result = dict(recovered=True, registers=session.registers())
                elif args.command == "screen":
                    data = b"".join(session.read(0x20, 0xB8000 + i, 400)
                                    for i in range(0, 4000, 400))
                    print("\n".join(data[y * 160:(y + 1) * 160:2].decode("cp437").rstrip()
                                    for y in range(25)))
                    return 0
                elif args.command == "console":
                    DebugConsole(session, image).cmdloop()
                    return 0
                if args.command in ("status", "step", "until", "continue"):
                    execution = None
                    if args.command == "step":
                        session.command("debugmode", "MODE")
                        execution = session.execute()
                    elif args.command == "until":
                        address = image.resolve(args.function)
                        if session.read(0x18, address, 64) != image.bytes_at(address, 64):
                            raise RuntimeError("Breakpoint site does not match executable")
                        session.command("debugmode", "MODE")
                        execution = session.run_until(address, args.seconds)
                    elif args.command == "continue":
                        session.command("debugmode", "MODE")
                        execution = session.run_until(0, args.seconds)
                    regs = session.registers()
                    result = dict(verification=verified, registers=regs,
                                  location=image.location(regs["eip"]))
                    if execution is not None:
                        result["execution"] = execution
        print(json.dumps(result, indent=2))
        if args.command == "until" and not result["execution"].get("reached"):
            return 2
        if args.command == "continue" and result["execution"].get("unsupported_monitor_call"):
            return 2
        if args.command == "step" and (result["execution"]["watchdog_interrupted"]
                                       or result["execution"]["event"] != 1):
            return 2
        return 0
    except (OSError, ValueError, RuntimeError, TimeoutError, struct.error) as error:
        print("%s: %s" % (type(error).__name__, error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
