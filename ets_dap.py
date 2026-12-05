"""Experimental Debug Adapter Protocol bridge for stopped ETS targets."""

import json
import base64
import bisect
import ntpath
import os
import re
import struct
import sys
import threading
import time

import ets_debug as debug


class ProtocolError(Exception):
    pass


class TruncatedInstruction(ValueError):
    pass


def path_is_within(path, root):
    path = ntpath.normcase(ntpath.normpath(path))
    root = ntpath.normcase(ntpath.normpath(root))
    return path == root or path.startswith(root.rstrip("\\") + "\\")


def source_mappings(value):
    if not isinstance(value, dict):
        raise ValueError("sourceFileMap must map absolute symbol source directories to local directories")
    mappings = []
    for source, local in value.items():
        if not all(isinstance(path, str) and ntpath.isabs(path) and ntpath.splitdrive(path)[0]
                   for path in (source, local)):
            raise ValueError("sourceFileMap directories must be absolute Windows paths")
        source, local = ntpath.normpath(source), ntpath.normpath(local)
        if any(path_is_within(source, old_source) or path_is_within(old_source, source)
               or path_is_within(local, old_local) or path_is_within(old_local, local)
               for old_source, old_local in mappings):
            raise ValueError("sourceFileMap source and local directories must not overlap")
        mappings.append((source, local))
    return mappings


def mapped_source_path(path, mappings, reverse=False):
    path = ntpath.normpath(path)
    for source, local in mappings:
        original, replacement = (local, source) if reverse else (source, local)
        if path_is_within(path, original):
            suffix = path[len(original):].lstrip("\\")
            return ntpath.join(replacement, suffix) if suffix else replacement
    return path


def flat_address(value):
    if not isinstance(value, str) or re.fullmatch(r"0x[0-9a-fA-F]{1,8}", value) is None:
        raise ValueError("Address must be a 32-bit hexadecimal flat address")
    return int(value, 16)


def write_ranges(value):
    if not isinstance(value, list):
        raise ValueError("memoryWriteRanges must be an array")
    result = []
    for item in value:
        if not isinstance(item, dict) or set(item) != {"start", "end"}:
            raise ValueError("Each write range requires start and exclusive end")
        start, end = flat_address(item["start"]), flat_address(item["end"])
        if start >= end:
            raise ValueError("Write range must be nonempty")
        result.append((start, end))
    return result


def read_message(stream):
    headers = {}
    while True:
        line = stream.readline()
        if not line:
            if headers:
                raise ProtocolError("Unexpected EOF in DAP headers")
            return None
        if line == b"\r\n":
            break
        if not line.endswith(b"\r\n") or b":" not in line:
            raise ProtocolError("Malformed DAP header")
        name, value = line[:-2].split(b":", 1)
        name = name.strip().lower()
        if name in headers:
            raise ProtocolError("Duplicate DAP header")
        headers[name] = value.strip()
    try:
        length = int(headers[b"content-length"])
    except (KeyError, ValueError):
        raise ProtocolError("Missing or invalid Content-Length") from None
    if not 0 < length <= 1024 * 1024:
        raise ProtocolError("DAP message size out of range")
    data = stream.read(length)
    if len(data) != length:
        raise ProtocolError("Unexpected EOF in DAP message")
    try:
        message = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ProtocolError("Invalid DAP JSON: %s" % error) from error
    if not isinstance(message, dict):
        raise ProtocolError("DAP message must be an object")
    return message


class Adapter:
    def __init__(self, output):
        self.output = output
        self.sequence = 0
        self.session = None
        self.image = None
        self.thread = None
        self.frames = []
        self.array_refs = {}
        self.struct_refs = {}
        self.next_variable_ref = 1000000
        self.initialized = False
        self.supports_invalidated_event = False
        self.configured = False
        self.mode = None
        self.source_map = []
        self.breakpoints = {}
        self.last_hit = None
        self.state_unconfirmed = False
        self.memory_writes = False
        self.write_ranges = []
        self.frame_context = None
        self.local_scope_refs = {}
        self.frame_ids = {}
        self.frame_threads = {}
        self.next_frame_id = 100000000
        self.worker = None
        self.restart_worker = None
        self.continue_until_pause = False
        self.launch_on_configuration = False
        self.set_next_statement = False
        self.goto_targets = {}
        self.next_goto_target = 1
        self.cursor_address = None
        self.pause_requested = threading.Event()
        self.output_lock = threading.RLock()
        self.pending_breakpoint_requests = []
        self.session_arguments = None

    def send(self, message):
        with self.output_lock:
            self.sequence += 1
            message["seq"] = self.sequence
            data = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            self.output.write(b"Content-Length: %d\r\n\r\n" % len(data) + data)
            self.output.flush()

    def event(self, name, body=None):
        message = {"type": "event", "event": name}
        if body is not None:
            message["body"] = body
        self.send(message)

    def response(self, request, body=None, error=None):
        message = {
            "type": "response", "request_seq": request["seq"],
            "command": request["command"], "success": error is None,
        }
        if body is not None:
            message["body"] = body
        if error is not None:
            message["message"] = str(error)
        self.send(message)

    def close(self):
        worker = self.worker
        if worker and worker is not threading.current_thread():
            self.pause_requested.set()
            worker.join()
            if self.worker is worker:
                self.worker = None
        restart = self.restart_worker
        if restart and restart is not threading.current_thread():
            restart.join()
            if self.restart_worker is restart:
                self.restart_worker = None
        if self.session is not None:
            session, self.session = self.session, None
            session.close()

    def require_session(self):
        with self.output_lock:
            if self.session is None:
                raise ValueError("No ETS session is attached")
            if self.state_unconfirmed:
                raise RuntimeError("Target state is unconfirmed; disconnect and inspect before continuing")
            if self.worker and self.worker.is_alive() and self.worker is not threading.current_thread():
                raise RuntimeError("Target execution is in progress; wait for its bounded stop")
            if (self.restart_worker and self.restart_worker.is_alive()
                    and self.restart_worker is not threading.current_thread()):
                raise RuntimeError("Target restart is in progress")

    def attach(self, arguments, *, launch=False):
        if self.session is not None:
            raise ValueError("An ETS session is already attached")
        vendor_backend = arguments.get("vendorBackend", False)
        if type(vendor_backend) is not bool:
            raise ValueError("vendorBackend must be boolean")
        if vendor_backend and not launch:
            raise ValueError("vendorBackend requires a launch configuration")
        vendor_directory = arguments.get("vendorDirectory")
        if vendor_directory is not None and (
                not isinstance(vendor_directory, str) or
                not Path(vendor_directory).is_absolute()):
            raise ValueError("vendorDirectory must be an absolute directory")
        vendor_options = {"vendor_directory": vendor_directory} if vendor_directory else {}
        download = False
        if launch:
            if type(arguments.get("download")) is not bool:
                raise ValueError("Launch requires an explicit download boolean")
            download = arguments["download"]
            if download and (arguments.get("confirmDownload") is not True or
                             arguments.get("mode") != "boundedDebug" or not arguments.get("image")):
                raise ValueError("Download requires explicit confirmation, boundedDebug and an image path")
        elif "download" in arguments or "confirmDownload" in arguments:
            raise ValueError("Attach never downloads; choose an explicit launch configuration")
        if arguments.get("mode") not in ("inspectStopped", "boundedDebug"):
            raise ValueError("Choose explicit mode 'inspectStopped' or 'boundedDebug'")
        verification = arguments.get("downloadVerification", "full")
        if verification not in ("full", "transport"):
            raise ValueError("downloadVerification must be full or transport")
        if "downloadVerification" in arguments and not download:
            raise ValueError("downloadVerification requires download:true")
        if vendor_backend and "downloadVerification" in arguments:
            raise ValueError("vendorBackend uses the vendor loader, not downloadVerification")
        enabled = arguments.get("enableMemoryWrites", False)
        if type(enabled) is not bool:
            raise ValueError("enableMemoryWrites must be a boolean")
        empty_startup = arguments.get("emptyStartup", False)
        if type(empty_startup) is not bool:
            raise ValueError("emptyStartup must be a boolean")
        if empty_startup and arguments["mode"] != "boundedDebug":
            raise ValueError("emptyStartup requires boundedDebug mode")
        continue_until_pause = arguments.get("continueUntilPause", False)
        if type(continue_until_pause) is not bool:
            raise ValueError("continueUntilPause must be a boolean")
        if continue_until_pause and arguments["mode"] != "boundedDebug":
            raise ValueError("continueUntilPause requires boundedDebug mode")
        stop_on_entry = arguments.get("stopOnEntry", False)
        if type(stop_on_entry) is not bool:
            raise ValueError("stopOnEntry must be a boolean")
        if "stopOnEntry" in arguments and not launch:
            raise ValueError("stopOnEntry requires a launch configuration")
        set_next_statement = arguments.get("enableSetNextStatement", False)
        if type(set_next_statement) is not bool or (
                set_next_statement and arguments["mode"] != "boundedDebug"):
            raise ValueError("enableSetNextStatement must be boolean and requires boundedDebug")
        ranges = write_ranges(arguments.get("memoryWriteRanges", []))
        if enabled and arguments["mode"] != "boundedDebug":
            raise ValueError("Memory writes require boundedDebug; inspectStopped is read-only")
        mappings = source_mappings(arguments.get("sourceFileMap", {}))
        if (debug.state_root() / "EtsPendingBreakpoint.bin").exists():
            raise RuntimeError("Pending breakpoint or interrupted-step journal: use CLI recover for a "
                               "breakpoint; interrupted steps require manual target inspection and "
                               "have no automatic recovery")
        if not vendor_backend and (debug.state_root() / "EtsPendingDownload.bin").exists():
            raise RuntimeError("Pending download record: target state is unconfirmed. Preserve the "
                               "record and snapshot; follow the interrupted-download recovery "
                               "instructions before starting another session.")
        image_path = arguments.get("image") or debug.DEFAULT_IMAGE
        if image_path is None:
            raise ValueError("An explicit target image path is required")
        image = debug.Image(image_path)
        if vendor_backend:
            self.event("output", {"category": "console", "output":
                "ETS: invoking the original vendor loader. Its native dialog controls %s.\n" %
                ("download" if download else "no-download launch")})
            session = debug.Session(arguments.get("port", "COM4"), vendor_image=image,
                                    vendor_download=download,
                                    **vendor_options)
        elif download:
            debug.image_samples(image)
            self.event("output", {"category": "console", "output":
                "ETS: resetting target and downloading SHA256 %s. %s "
                "Failure retains a recovery record; no automatic retry.\n" %
                (image.sha256, "Transport-only: bulk RAM is NOT read-back verified; silent corruption may go undetected."
                 if verification == "transport" else "Full read-back verification may take several minutes.")})
            session = (debug.Session(arguments.get("port", "COM4"), download_image=image,
                                     download_verification="transport",
                                     **vendor_options) if verification == "transport"
                       else debug.Session(arguments.get("port", "COM4"), download_image=image,
                                          **vendor_options))
        elif empty_startup:
            session = debug.Session(arguments.get("port", "COM4"), empty_startup=True,
                                    **vendor_options)
        else:
            session = debug.Session(arguments.get("port", "COM4"),
                                    **vendor_options)
        if download:
            session.on_download_progress = lambda text: self.event(
                "output", {"category": "console", "output": "ETS download: %s\n" % text})
        session.__enter__()
        try:
            if vendor_backend:
                self.event("output", {"category": "console", "output":
                    "ETS: vendor launch accepted; the vendor image/signature dialog owns target-image selection.\n"})
            else:
                debug.verify_image(session, image)
            selected, event = session.command("threads", "THREADS").split()
            if int(selected, 16) != int(event, 16):
                raise RuntimeError("The selected thread is not the stopped event thread")
            self.thread = int(event, 16)
        except (OSError, ValueError, RuntimeError, TimeoutError, struct.error):
            session.close()
            raise
        self.image, self.session = image, session
        self.mode = arguments["mode"]
        self.continue_until_pause = continue_until_pause
        self.launch_on_configuration = launch and self.mode == "boundedDebug" and not stop_on_entry
        self.set_next_statement = set_next_statement
        self.memory_writes, self.write_ranges = enabled, ranges
        self.source_map = mappings
        self.session_arguments = dict(arguments)

    def prepare_restart(self):
        if self.session is None or self.state_unconfirmed:
            raise RuntimeError("No confirmed ETS session is available")
        if self.restart_worker and self.restart_worker.is_alive():
            raise RuntimeError("Target restart is already in progress")
        if self.session_arguments is None:
            raise ValueError("No ETS session configuration is available")
        if self.mode != "boundedDebug":
            raise ValueError("Target restart requires boundedDebug mode")
        arguments = dict(self.session_arguments)
        vendor_backend = arguments.get("vendorBackend", False)
        arguments.update(mode="boundedDebug", download=not vendor_backend, confirmDownload=not vendor_backend,
                         port=self.session.port, image=str(self.image.path))
        if self.session.port.startswith("LPT"):
            raise ValueError("Target restart requires a supported serial download port")
        for name in ("EtsPendingBreakpoint.bin", "EtsPendingDownload.bin", "EtsPendingDownloadProbe.bin"):
            if name == "EtsPendingBreakpoint.bin" and self.worker and self.worker.is_alive():
                continue
            if (debug.state_root() / name).exists() and not (vendor_backend and name == "EtsPendingDownload.bin"):
                raise RuntimeError("Pending recovery record blocks target restart: %s" % name)
        if not vendor_backend:
            debug.image_samples(debug.Image(arguments["image"]))
        return arguments

    def restart_target(self, arguments, previous_worker):
        try:
            if previous_worker:
                previous_worker.join()
            if self.state_unconfirmed:
                raise RuntimeError("The target stop before restart was not confirmed")
            vendor_backend = self.session_arguments.get("vendorBackend", False)
            for name in ("EtsPendingBreakpoint.bin", "EtsPendingDownload.bin", "EtsPendingDownloadProbe.bin"):
                if (debug.state_root() / name).exists() and not (vendor_backend and name == "EtsPendingDownload.bin"):
                    raise RuntimeError("Pending recovery record blocks target restart: %s" % name)
            self.close()
            self.attach(arguments, launch=True)
            with self.output_lock:
                self.clear_inspection()
                self.breakpoints.clear()
                self.last_hit = None
                self.cursor_address = None
                self.configured = False
                self.restart_worker = None
                self.event("initialized")
        except (OSError, ValueError, RuntimeError, TimeoutError, struct.error) as error:
            with self.output_lock:
                self.state_unconfirmed = True
                self.restart_worker = None
                self.event("output", {"category": "stderr", "output":
                    "ETS restart failed: %s. Target state is unconfirmed; preserve any recovery "
                    "records and inspect the target before retrying.\n" % error})
                self.event("terminated")

    def set_breakpoints(self, arguments):
        self.require_session()
        source = arguments.get("source")
        requested = arguments.get("breakpoints", [])
        if not isinstance(source, dict) or not isinstance(source.get("path"), str):
            raise ValueError("A source path is required")
        path = source["path"]
        if not ntpath.isabs(path) or not isinstance(requested, list):
            raise ValueError("An absolute source path and breakpoint array are required")
        key = ntpath.normcase(ntpath.normpath(path))
        self.breakpoints.pop(key, None)
        result = []
        for item in requested:
            if not isinstance(item, dict) or type(item.get("line")) is not int or item["line"] < 1:
                result.append({"verified": False, "message": "A positive line number is required"})
                continue
            entry = {"verified": False, "line": item["line"]}
            if self.mode != "boundedDebug":
                entry["message"] = "Breakpoints require boundedDebug mode"
            elif self.unsupported_breakpoint(item):
                entry["message"] = "Conditional, hit-count and log breakpoints are not supported"
            else:
                try:
                    address = self.source_address(source, item["line"])
                except (OSError, ValueError, struct.error) as error:
                    entry["message"] = str(error)
                else:
                    self.add_breakpoint(key, {"line": item["line"], "address": address}, entry)
            result.append(entry)
        self.retain_last_hit()
        return {"breakpoints": result}

    def source_address(self, source, line):
        if (not isinstance(source, dict) or not isinstance(source.get("path"), str)
                or not ntpath.isabs(source["path"]) or type(line) is not int or line < 1):
            raise ValueError("An absolute source path and positive line number are required")
        if self.source_map:
            key = ntpath.normcase(ntpath.normpath(source["path"]))
            addresses = {item["address"] for item in self.image.lines
                         if item["line"] == line and
                         ntpath.normcase(mapped_source_path(item["file"], self.source_map)) == key}
            if len(addresses) != 1:
                raise ValueError("Mapped source breakpoint must resolve uniquely; %d addresses found"
                                 % len(addresses))
            return self.image.resolve("0x%08X" % addresses.pop())
        return self.image.resolve("%s:%d" % (source["path"], line))

    def clear_inspection(self):
        self.frames = []
        self.frame_context = None
        self.array_refs.clear()
        self.struct_refs.clear()
        self.local_scope_refs.clear()
        self.frame_ids.clear()
        self.frame_threads.clear()
        self.goto_targets.clear()

    def validate_goto(self, context, address):
        current = debug.frame_procedure(self.image, context["eip"])
        destination = debug.frame_procedure(self.image, address)
        if current is not destination:
            raise ValueError("Set Next Statement must stay in the current function/frame")
        if not (context["esp"] <= context["ebp"] < context["esp"] + 0x100000
                and context["ebp"] % 4 == 0):
            raise ValueError("Set Next Statement requires a bounded EBP frame")
        start, end = sorted((context["eip"], address))
        if end - start >= 400:
            raise ValueError("Set Next Statement requires a 400-byte straight-line code window")
        data = self.image.bytes_at(start, end - start + 1)
        if self.session.read_checked(0x18, start, len(data)) != data:
            raise ValueError("Set Next Statement code differs from executable")
        offset = 0
        while offset < end - start:
            length, kind, _ = self.next_cfg_instruction(data, offset)
            op = data[offset]
            stack_change = (0x50 <= op <= 0x5F or op in (0x68, 0x6A, 0xC9) or
                            0x40 <= op <= 0x4F and (op & 7) in (4, 5) or
                            0xB8 <= op <= 0xBF and (op & 7) in (4, 5))
            modrm_offset = offset + (2 if op == 0x0F else 1)
            if (op in (0x69, 0x6B, 0x81, 0x83, 0x89, 0x8B, 0x8D, 0xC7, 0x0F)
                    or op < 0x38 and (op & 7) in (1, 3)):
                modrm = data[modrm_offset]
                mod, reg, rm = modrm >> 6, (modrm >> 3) & 7, modrm & 7
                register_destination = (op in (0x69, 0x6B, 0x8B, 0x8D) or
                                        op == 0x0F and data[offset + 1] < 0x90 or
                                        op == 0x0F and data[offset + 1] >= 0xA0 or
                                        op < 0x38 and (op & 7) == 3)
                stack_change |= (register_destination and reg in (4, 5) or
                                 not register_destination and mod == 3 and rm in (4, 5)
                                 and not (op in (0x81, 0x83) and reg == 7))
            if kind != "ordinary" or stack_change:
                raise ValueError("Set Next Statement cannot cross calls, branches or stack/frame changes")
            offset += length
        if offset != end - start:
            raise ValueError("Set Next Statement destination is not an instruction boundary")

    def get_goto_targets(self, arguments):
        self.validate_execution("goto", {"threadId": self.thread})
        if not self.set_next_statement:
            raise ValueError("Set Next Statement requires explicit enableSetNextStatement")
        address = self.source_address(arguments.get("source"), arguments.get("line"))
        context = self.write_context()
        self.validate_goto(context, address)
        target = self.next_goto_target
        self.next_goto_target += 1
        self.goto_targets[target] = (self.thread, context, address)
        return {"targets": [{"id": target, "label": "Set Next Statement (skips intervening code)",
                             "line": arguments["line"], "column": 1,
                             "instructionPointerReference": "0x%08X" % address}]}

    def goto(self, arguments):
        self.validate_execution("goto", arguments)
        if not self.set_next_statement:
            raise ValueError("Set Next Statement requires explicit enableSetNextStatement")
        target = arguments.get("targetId")
        if type(target) is not int or target not in self.goto_targets:
            raise ValueError("Set Next Statement target is stale or unavailable")
        thread, expected, address = self.goto_targets[target]
        context = self.write_context()
        if thread != self.thread or context != expected:
            raise ValueError("Set Next Statement target context changed; request a fresh target")
        self.validate_goto(context, address)
        try:
            self.session.set_instruction(self.thread, context, address)
        except (OSError, ValueError, RuntimeError, TimeoutError) as error:
            self.state_unconfirmed = True
            raise RuntimeError("Set Next Statement outcome unconfirmed; inspect retained journal: %s"
                               % error) from error
        self.clear_inspection()
        self.last_hit = None

    def start_execution(self, request, command, arguments, step_out=None, repeat=False):
        self.pause_requested.clear()
        self.worker = threading.Thread(target=self.run_execution,
                                       args=(command, arguments, step_out, repeat))
        self.response(request, {"allThreadsContinued": True} if request["command"] == "continue" else None)
        self.event("continued", {"threadId": self.thread, "allThreadsContinued": True})
        self.worker.start()

    def set_function_breakpoints(self, arguments):
        self.require_session()
        requested = arguments.get("breakpoints", [])
        if not isinstance(requested, list):
            raise ValueError("Function breakpoints must be an array")
        self.breakpoints.pop("@function", None)
        result = []
        for item in requested:
            entry = {"verified": False}
            if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"]:
                entry["message"] = "An exact function name is required"
            elif self.mode != "boundedDebug":
                entry["message"] = "Breakpoints require boundedDebug mode"
            elif self.unsupported_breakpoint(item):
                entry["message"] = "Conditional, hit-count and log breakpoints are not supported"
            else:
                try:
                    name = item["name"]
                    address = self.image.procedure(name)["address"]
                    self.image.bytes_at(address, 64)
                    if self.image.resolve("0x%X" % address) != address:
                        raise ValueError("Function address is not in the CODE section")
                except (OSError, ValueError, struct.error) as error:
                    entry["message"] = str(error)
                else:
                    self.add_breakpoint("@function", {"name": name, "address": address}, entry)
            result.append(entry)
        self.retain_last_hit()
        return {"breakpoints": result}

    def set_instruction_breakpoints(self, arguments):
        self.require_session()
        requested = arguments.get("breakpoints", [])
        if not isinstance(requested, list):
            raise ValueError("Instruction breakpoints must be an array")
        self.breakpoints.pop("@instruction", None)
        result = []
        for item in requested:
            entry = {"verified": False}
            reference = item.get("instructionReference") if isinstance(item, dict) else None
            offset = item.get("offset", 0) if isinstance(item, dict) else None
            if (not isinstance(reference, str) or re.fullmatch(r"0[xX][0-9a-fA-F]+", reference) is None
                    or type(offset) is not int):
                entry["message"] = "A hexadecimal instruction reference and integer offset are required"
            elif self.mode != "boundedDebug":
                entry["message"] = "Breakpoints require boundedDebug mode"
            elif self.unsupported_breakpoint(item):
                entry["message"] = "Conditional, hit-count and log breakpoints are not supported"
            else:
                try:
                    address = int(reference, 16) + offset
                    if not 0 <= address <= 0xFFFFFFFF:
                        raise ValueError("Instruction breakpoint address is out of range")
                    address = self.image.resolve("0x%X" % address)
                except (OSError, ValueError, struct.error) as error:
                    entry["message"] = str(error)
                else:
                    self.add_breakpoint("@instruction", {"address": address}, entry)
            result.append(entry)
        self.retain_last_hit()
        return {"breakpoints": result}

    @staticmethod
    def unsupported_breakpoint(item):
        return any(item.get(name) is not None for name in ("condition", "hitCondition", "logMessage"))

    def breakpoint_addresses(self):
        return sorted({item["address"] for group in self.breakpoints.values() for item in group})

    def add_breakpoint(self, key, item, entry):
        addresses = self.breakpoint_addresses()
        if self.cursor_address is not None and self.cursor_address not in addresses:
            addresses = sorted(addresses + [self.cursor_address])
        if any(abs(item["address"] - address) == 1 for address in addresses):
            entry["message"] = "Adjacent breakpoint sites are not supported; choose nonadjacent instructions"
            return
        if item["address"] not in addresses and len(addresses) >= debug.BREAKPOINT_MAX_COUNT:
            entry["message"] = "At most %d distinct breakpoint sites are supported" % debug.BREAKPOINT_MAX_COUNT
            return
        self.breakpoints.setdefault(key, []).append(item)
        entry.update(verified=True, instructionReference="0x%08X" % item["address"])

    def retain_last_hit(self):
        if self.last_hit and self.last_hit[1] not in self.breakpoint_addresses():
            self.last_hit = None

    def validate_execution(self, command, arguments):
        self.require_session()
        if self.mode != "boundedDebug":
            raise ValueError("Execution requires explicit boundedDebug mode")
        if not self.configured:
            raise ValueError("Complete configuration before execution")
        if arguments.get("threadId") != self.thread:
            raise ValueError("Execution follows the stopped event thread")
        granularity = arguments.get("granularity", "line")
        if command in ("stepIn", "stepOut", "next") and granularity not in ("line", "instruction"):
            raise ValueError("%s supports line or instruction granularity" % command)
        if arguments.get("singleThread"):
            raise ValueError("Single-thread execution is not supported")
        return granularity

    def prepare_step_out(self):
        trace = debug.backtrace(self.session, self.image, limit=2)
        if len(trace["frames"]) != 2:
            raise ValueError("Step-out requires a validated EBP caller frame: %s" % trace["stopped"])
        current, caller = trace["frames"]
        regs = self.session.registers()
        bp, caller_bp, address = current["bp"], caller["bp"], caller["ip"]
        index = bisect.bisect_right(self.image._proc_addresses, current["ip"]) - 1
        if index < 0:
            raise ValueError("Step-out requires a CodeView procedure with a valid frame")
        proc = self.image.procedures[index]
        offset = current["ip"] - proc["address"]
        if not (0 <= offset < proc["size"] and proc["debug_start"] <= offset < proc["debug_end"]):
            raise ValueError("Step-out requires a CodeView procedure with a valid frame")
        if (regs["ebp"] != bp or regs["eip"] != current["ip"]
                or not regs["esp"] <= bp < bp + 8 <= min(regs["esp"] + 0x100000, 0xFFFFFFFF)
                or bp % 4 or caller_bp % 4 or not bp + 8 <= caller_bp <= bp + 0x10000
                or caller_bp >= regs["esp"] + 0x100000):
            raise ValueError("Step-out requires a valid bounded EBP chain")
        if address == current["ip"]:
            raise ValueError("Step-out return address equals the current instruction")
        self.image.resolve("0x%X" % address)
        addresses = self.breakpoint_addresses()
        sites = sorted(set(addresses + [address]))
        debug.Session._breakpoint_addresses(sites)
        for site in sites:
            if self.session.read(0x18, site, 64) != self.image.bytes_at(site, 64):
                raise ValueError("Step-out breakpoint site differs from executable; refusing execution")
        resume = regs["eip"] in addresses
        if resume:
            self.next_instruction(regs)
        return bp, caller_bp, address, sites, resume

    def validate_next_registers(self, regs):
        if (regs.get("protected") != 1 or regs.get("cs") != 0x18 or
                regs.get("ss") != 0x20 or
                any(type(regs.get(name)) is not int or not 0 <= regs[name] <= 0xFFFFFFFF
                    for name in ("eip", "esp", "ebp", "eflags", "event")) or
                regs["eflags"] & 0x100 or regs["event"] == 255):
            raise ValueError("Step-over requires a stopped flat protected-mode thread with TF clear")

    @staticmethod
    def next_cfg_instruction(data, offset):
        size = len(data)

        def require(end):
            if end > size:
                raise TruncatedInstruction("Truncated branch procedure instruction")

        op = data[offset]
        pos = offset + 1
        kind, immediate, modrm, group = "ordinary", 0, False, None
        if 0x70 <= op <= 0x7F or op in (0xEB, 0xE0, 0xE1, 0xE2, 0xE3):
            kind, immediate = ("jump" if op == 0xEB else "conditional"), 1
        elif op == 0xE9:
            kind, immediate = "jump", 4
        elif op == 0xE8:
            kind, immediate = "call", 4
        elif op == 0xFF:
            kind, modrm, group = "indirect_call", True, (2,)
        elif op == 0x0F:
            require(pos + 1)
            second = data[pos]
            pos += 1
            if 0x80 <= second <= 0x8F:
                kind, immediate = "conditional", 4
            elif second in (0xAF, 0xB6, 0xB7, 0xBE, 0xBF):
                modrm = True
            elif 0x90 <= second <= 0x9F:
                modrm, group = True, (0,)
            else:
                raise ValueError("Unsupported or malformed branch procedure instruction")
        elif op in (0xC2, 0xC3):
            kind, immediate = "return", 2 if op == 0xC2 else 0
        elif 0x40 <= op <= 0x5F or op in (0x90, 0x98, 0x99, 0xC9):
            pass
        elif op in (0x68, 0x6A) or 0xB0 <= op <= 0xBF:
            immediate = 1 if op == 0x6A or 0xB0 <= op <= 0xB7 else 4
        elif op in (0xA0, 0xA1, 0xA2, 0xA3, 0xA8, 0xA9):
            immediate = 1 if op == 0xA8 else 4
        elif op < 0x40 and (op & 7) in (4, 5):
            immediate = 1 if (op & 7) == 4 else 4
        elif ((op < 0x40 and (op & 7) <= 3) or op in
              (0x69, 0x6B, 0x80, 0x81, 0x83, 0x84, 0x85, 0x88, 0x89, 0x8A, 0x8B,
               0x8D, 0xC6, 0xC7)):
            modrm = True
            if op in (0x69, 0x81, 0xC7):
                immediate = 4
            elif op in (0x6B, 0x80, 0x83, 0xC6):
                immediate = 1
            if op in (0xC6, 0xC7):
                group = (0,)
        else:
            raise ValueError("Unsupported or malformed branch procedure instruction")

        if modrm:
            require(pos + 1)
            byte = data[pos]
            pos += 1
            mod, reg, rm = byte >> 6, (byte >> 3) & 7, byte & 7
            if (group is not None and reg not in group) or (op == 0x8D and mod == 3):
                raise ValueError("Unsupported or malformed branch procedure instruction")
            if mod != 3 and rm == 4:
                require(pos + 1)
                base = data[pos] & 7
                pos += 1
                if mod == 0 and base == 5:
                    pos += 4
            elif mod == 0 and rm == 5:
                pos += 4
            if mod == 1:
                pos += 1
            elif mod == 2:
                pos += 4
        require(pos + immediate)
        end = pos + immediate
        displacement = (int.from_bytes(data[pos:end], "little", signed=True)
                        if kind in ("jump", "conditional", "call") else None)
        return end - offset, kind, displacement

    def next_branch(self, address):
        opcode = self.image.bytes_at(address, 1)
        if len(opcode) != 1:
            raise ValueError("Truncated branch instruction")
        length = 6 if opcode[0] == 0x0F else 5 if opcode[0] == 0xE9 else 2
        if not any(flags & 0x20000000 and raw and
                   self.image.base + rva <= address and
                   address + length <= self.image.base + rva + min(virtual_size, raw_size)
                   for (rva, virtual_size, raw, raw_size, _), flags
                   in zip(self.image.sections, self.image.section_flags)):
            raise ValueError("Branch instruction is not entirely file-backed executable code")
        data = self.image.bytes_at(address, length)
        if len(data) != length or self.session.read(0x18, address, length) != data:
            raise ValueError("Branch instruction differs from executable")
        _, kind, displacement = self.next_cfg_instruction(data, 0)
        if kind not in ("jump", "conditional"):
            raise ValueError("Unsupported step-over branch instruction")
        fallthrough = address + length
        target = fallthrough + displacement
        if not 0 <= target <= 0xFFFFFFFF or fallthrough > 0xFFFFFFFF:
            raise ValueError("Branch destination is outside the address space")
        return ("branch", frozenset((target,) if kind == "jump" else (target, fallthrough)))

    def next_instruction(self, regs, in_call=False):
        self.validate_next_registers(regs)
        address = regs["eip"]
        self.image.resolve("0x%X" % address)
        opcode = self.session.read(0x18, address, 1)
        if opcode != self.image.bytes_at(address, 1):
            raise ValueError("Step-over instruction differs from executable")
        op = opcode[0]
        if op == 0x0F:
            second = self.image.bytes_at(address, 2)
            if len(second) != 2 or self.session.read(0x18, address, 2) != second:
                raise ValueError("Step-over instruction differs from executable")
            if second[1] in (0xAF, 0xB6, 0xB7, 0xBE, 0xBF) or 0x90 <= second[1] <= 0x9F:
                for size in range(3, 9):
                    data = self.image.bytes_at(address, size)
                    try:
                        length, kind, _ = self.next_cfg_instruction(data, 0)
                    except TruncatedInstruction:
                        continue
                    if kind != "ordinary" or self.session.read(0x18, address, length) != data[:length]:
                        raise ValueError("Step-over instruction differs from executable")
                    return ("ordinary",)
                raise ValueError("Truncated step-over instruction")
            return self.next_branch(address)
        if 0x70 <= op <= 0x7F or op in (0xE0, 0xE1, 0xE2, 0xE3, 0xE9, 0xEB):
            return self.next_branch(address)
        if op == 0xFF and not in_call:
            for size in range(2, 8):
                data = self.image.bytes_at(address, size)
                try:
                    length, kind, _ = self.next_cfg_instruction(data, 0)
                except TruncatedInstruction:
                    continue
                except ValueError as error:
                    raise ValueError("Unsupported indirect step-over instruction 0xFF") from error
                if kind != "indirect_call" or self.session.read(0x18, address, length) != data[:length]:
                    raise ValueError("Unsupported or modified indirect step-over instruction 0xFF")
                break
            else:
                raise ValueError("Truncated indirect step-over instruction 0xFF")
            return_site = address + length
            debug.frame_procedure(self.image, address)
            esp, ebp = regs["esp"], regs["ebp"]
            if (not 0 <= esp <= ebp or ebp % 4 or
                    ebp + 8 > min(esp + 0x100000, 0xFFFFFFFF)):
                raise ValueError("Indirect step-over requires a valid bounded EBP frame")
            self.image.resolve("0x%X" % return_site)
            if self.session.read(0x18, return_site, 64) != self.image.bytes_at(return_site, 64):
                raise ValueError("Indirect step-over return site differs from executable")
            frame = self.session.read(0x20, ebp, 8)
            if len(frame) != 8:
                raise ValueError("Short indirect step-over frame read")
            return ("breakpoint_call", return_site, esp, ebp, frame)
        if op == 0xE8 and not in_call:
            data = self.session.read(0x18, address, 5)
            if data != self.image.bytes_at(address, 5):
                raise ValueError("Step-over call differs from executable")
            return_site = address + 5
            target = return_site + struct.unpack("<i", data[1:])[0]
            if not (0 <= target <= 0xFFFFFFFF and return_site <= 0xFFFFFFFF
                    and target != return_site and 4 <= regs["esp"] <= 0xFFFFFFFB):
                raise ValueError("Unsupported step-over call target or stack")
            self.image.resolve("0x%X" % target)
            self.image.resolve("0x%X" % return_site)
            if self.session.read(0x18, return_site, 1) != self.image.bytes_at(return_site, 1):
                raise ValueError("Step-over return site differs from executable")
            try:
                debug.frame_procedure(self.image, address)
            except ValueError as error:
                frame_error = str(error)
            else:
                esp, ebp = regs["esp"], regs["ebp"]
                if 0 <= esp <= ebp and not ebp % 4 and ebp + 8 <= min(esp + 0x100000, 0xFFFFFFFF):
                    if self.session.read(0x18, return_site, 64) != self.image.bytes_at(return_site, 64):
                        raise ValueError("Step-over return site differs from executable")
                    frame = self.session.read(0x20, ebp, 8)
                    if len(frame) != 8:
                        raise ValueError("Short step-over frame read")
                    return ("breakpoint_call", return_site, esp, ebp, frame, target)
                frame_error = "invalid EBP stack bounds"
            self.event("output", {"category": "console", "output":
                "ETS: cannot use a call return breakpoint (%s); using bounded instruction stepping.\n"
                % frame_error})
            return ("call", return_site, target, regs["esp"], regs["ebp"])
        # Prefixes and indirect transfers can hide calls or tail calls.
        safe = (any(base <= op <= base + 5 for base in range(0, 0x40, 8))
                or 0x40 <= op <= 0x5F or op in (0x68, 0x69, 0x6A, 0x6B)
                or 0x80 <= op <= 0x8B or op == 0x8D
                or 0x90 <= op <= 0x99 or 0xA0 <= op <= 0xA3
                or op in (0xA8, 0xA9) or 0xB0 <= op <= 0xBF
                or op in (0xC2, 0xC3, 0xC6, 0xC7, 0xC9, 0xD0, 0xD1, 0xD2, 0xD3,
                          0xF6, 0xF7, 0xFE))
        if not safe or (in_call and op == 0xC2):
            raise ValueError("Unsupported or ambiguous step-over instruction 0x%02X" % op)
        if op in (0xC6, 0xC7):
            data = self.session.read(0x18, address, 2)
            if data != self.image.bytes_at(address, 2) or data[1] & 0x38:
                raise ValueError("Unsupported or modified step-over instruction 0x%02X" % op)
        return ("return" if op == 0xC3 else "ordinary",)

    def step_over_call(self, instruction):
        _, address, esp, ebp, frame, *target = instruction
        addresses = self.breakpoint_addresses()
        if addresses:
            sites = sorted(set(addresses + [address]))
            try:
                debug.Session._breakpoint_addresses(sites)
            except ValueError as error:
                return {"next_refused": "Cannot arm step-over return and user breakpoints: %s" % error}
            result = self.step_over_instruction()
            if (result.get("reached") or result.get("watchdog_interrupted") or
                    result.get("event") != 1 or result.get("thread_switch") or
                    result.get("unsupported_monitor_call") is not None):
                return result
            regs = self.session.registers()
            if (regs["esp"] != esp - 4 or regs["ebp"] != ebp or regs["eip"] == address or
                    (target and regs["eip"] != target[0]) or
                    self.session.read(0x20, esp - 4, 4) != struct.pack("<I", address) or
                    self.session.read(0x20, ebp, 8) != frame):
                return {"next_refused": "Call did not enter the expected frame"}
        else:
            sites = [address]
        deadline = time.monotonic() + 30
        while True:
            if self.pause_requested.is_set():
                return {"user_pause": True}
            remaining = deadline - time.monotonic()
            if remaining < 1:
                return {"next_call_limit": True}
            for site in sites:
                if self.session.read(0x18, site, 64) != self.image.bytes_at(site, 64):
                    raise RuntimeError("Step-over breakpoint site differs from executable")
            result = (self.session.run_until_many(sites, min(5, int(remaining))) if addresses
                      else self.session.run_until(address, min(5, int(remaining))))
            if result.get("reached"):
                if result.get("address") in addresses:
                    return result
                selected, event = self.session.command("threads", "THREADS").split()
                if int(selected, 16) != int(event, 16):
                    raise RuntimeError("The selected thread is not the stopped event thread")
                regs = self.session.registers()
                result["reached"] = False
                if (int(event, 16) != self.thread or regs["eip"] != address or
                        regs["ebp"] != ebp or not esp <= regs["esp"] <= ebp or
                        regs["esp"] % 4 or self.session.read(0x20, ebp, 8) != frame):
                    result["next_refused"] = "Return site reached by another thread or stack frame"
                else:
                    self.validate_next_registers(regs)
                    result["next_call_returned"] = True
                return result
            if result.get("console"):
                self.event("output", {"category": "stdout", "output": result["console"]})
                result["console"] = ""
            if (result.get("unsupported_monitor_call") is not None or
                    not (result.get("budget_expired") or
                         result.get("watchdog_interrupted") and result.get("event") == 1)):
                return result

    def step_over(self, granularity, initial_regs, initial_instruction, start, deadline):
        regs, instruction, call = initial_regs, initial_instruction, None
        for index in range(64):
            if self.pause_requested.is_set():
                return {"user_pause": True}
            if time.monotonic() >= deadline:
                return {"next_step_limit": True}
            if index:
                try:
                    instruction = self.next_instruction(regs, in_call=call is not None)
                except ValueError as error:
                    return {"next_refused": "Step-over paused before the next instruction: %s. "
                            "Earlier instructions may have executed." % error}
            if call and instruction[0] == "return":
                _, return_site, _, esp, ebp = call
                if (regs["esp"] != esp - 4 or regs["ebp"] != ebp or
                        self.session.read(0x20, regs["esp"], 4) != struct.pack("<I", return_site)):
                    return {"next_refused": "Return does not match the original call frame"}
            if time.monotonic() >= deadline:
                return {"next_step_limit": True}
            if instruction[0] == "breakpoint_call":
                result = self.step_over_call(instruction)
                if not result.get("next_call_returned"):
                    return result
                regs = self.session.registers()
                deadline = time.monotonic() + 5
                if granularity == "instruction":
                    result["next_step"] = True
                    return result
                location = self.source_at(regs["eip"])
                if location is None:
                    result["source_unavailable"] = True
                    return result
                if location != start:
                    result["source_step"] = True
                    return result
                if result.get("console"):
                    self.event("output", {"category": "stdout", "output": result["console"]})
                continue
            before = regs
            result = self.step_over_instruction()
            if result.get("reached") or result.get("thread_switch"):
                return result
            if result.get("watchdog_interrupted") or result.get("event") != 1:
                return result
            selected, event = self.session.command("threads", "THREADS").split()
            if int(selected, 16) != int(event, 16):
                raise RuntimeError("The selected thread is not the stopped event thread")
            if int(event, 16) != self.thread:
                result["thread_switch"] = True
                return result
            regs = self.session.registers()
            try:
                self.validate_next_registers(regs)
            except ValueError as error:
                result["next_refused"] = str(error)
                return result
            if instruction[0] == "branch" and (
                    regs["eip"] not in instruction[1] or regs["event"] != 1
                    or any(regs[name] != before[name] for name in ("esp", "ebp", "eflags"))):
                result["next_refused"] = "Branch did not reach an expected destination or context"
                return result
            if instruction[0] == "call":
                call = instruction
                _, return_site, target, esp, ebp = call
                if (regs["eip"] != target or regs["esp"] != esp - 4 or
                        regs["ebp"] != ebp or
                        self.session.read(0x20, esp - 4, 4) != struct.pack("<I", return_site)):
                    result["next_refused"] = "Call did not enter the expected frame"
                    return result
            elif call:
                _, return_site, _, esp, ebp = call
                if instruction[0] == "return":
                    if (regs["eip"] != return_site or regs["esp"] != esp or regs["ebp"] != ebp
                            or self.session.read(0x18, return_site, 1)
                            != self.image.bytes_at(return_site, 1)):
                        result["next_refused"] = "Return did not restore the expected call frame or site"
                        return result
                    call = None
                elif regs["eip"] == return_site:
                    result["next_refused"] = "Return site reached without a validated return"
                    return result
            if call is None:
                if granularity == "instruction":
                    result["next_step"] = True
                    return result
                location = self.source_at(regs["eip"])
                if location is None:
                    result["source_unavailable"] = True
                    return result
                if location != start:
                    result["source_step"] = True
                    return result
            if result.get("console"):
                self.event("output", {"category": "stdout", "output": result["console"]})
        return {"next_step_limit": True}

    def step_over_instruction(self):
        if not self.breakpoints:
            return self.session.execute()
        result = self.session.execute_atomic_step()
        if (result.get("watchdog_interrupted") or result.get("event") != 1
                or result.get("unsupported_monitor_call") is not None):
            return result
        selected, event = self.session.command("threads", "THREADS").split()
        if int(selected, 16) != int(event, 16):
            raise RuntimeError("The selected thread is not the stopped event thread")
        if int(event, 16) != self.thread:
            result["thread_switch"] = True
            return result
        address = self.session.registers()["eip"]
        if address in self.breakpoint_addresses():
            result.update(reached=True, address=address)
        return result

    def execute(self, command, arguments, step_out=None):
        granularity = self.validate_execution(command, arguments)
        self.clear_inspection()
        try:
            self.session.command("debugmode", "MODE")
            if command == "stepIn":
                result = (self.step_instruction() if granularity == "instruction"
                          else self.step_source())
                self.last_hit = None
            elif command == "next":
                for address in self.breakpoint_addresses():
                    if self.session.read(0x18, address, 64) != self.image.bytes_at(address, 64):
                        raise RuntimeError("Breakpoint site differs from executable; refusing execution")
                self.last_hit = None
                result = self.step_over(granularity, *step_out)
            elif command == "stepOut":
                bp, caller_bp, address, sites, resume = step_out
                self.last_hit = None
                result = self.step_over_instruction() if resume else None
                if result is not None and (result.get("reached") or result.get("watchdog_interrupted")
                        or result.get("event") != 1 or result.get("thread_switch")
                        or result.get("unsupported_monitor_call") is not None):
                    return result
                stepped_to_return = result is not None and self.session.registers()["eip"] == address
                if not stepped_to_return:
                    if self.pause_requested.is_set():
                        return {"user_pause": True, "console": result.get("console") if result else ""}
                    if result and result.get("console"):
                        self.event("output", {"category": "stdout", "output": result["console"]})
                    if resume:
                        for site in sites:
                            if self.session.read(0x18, site, 64) != self.image.bytes_at(site, 64):
                                raise RuntimeError("Step-out breakpoint site differs from executable")
                    result = (self.session.run_until_many(sites, 5) if len(sites) > 1
                              else self.session.run_until(address, 5))
                    if result.get("reached") and "address" not in result and len(sites) == 1:
                        result["address"] = address
                if result.get("reached"):
                    if result.get("address") not in sites:
                        raise RuntimeError("Step-out reported an unknown breakpoint site")
                    if result["address"] in self.breakpoint_addresses():
                        return result
                if result.get("reached") or stepped_to_return:
                    selected, event = self.session.command("threads", "THREADS").split()
                    if int(selected, 16) != int(event, 16):
                        raise RuntimeError("The selected thread is not the stopped event thread")
                    regs = self.session.registers()
                    result["reached"] = False
                    if (int(event, 16) == self.thread and regs["eip"] == address
                            and regs["ebp"] == caller_bp and bp + 8 <= regs["esp"] <= caller_bp):
                        result["step_out"] = True
                    else:
                        result["step_out_other"] = True
            else:
                addresses = self.breakpoint_addresses()
                if self.cursor_address is not None and self.cursor_address not in addresses:
                    addresses = sorted(addresses + [self.cursor_address])
                for address in addresses:
                    if self.session.read(0x18, address, 64) != self.image.bytes_at(address, 64):
                        raise RuntimeError("Breakpoint site differs from executable; refusing execution")
                if self.last_hit and self.last_hit[0] == self.thread and self.last_hit[1] in addresses:
                    result = self.step_instruction()
                    self.last_hit = None
                    if (result.get("watchdog_interrupted") or result.get("event") != 1
                            or result.get("thread_switch") or result.get("reached")
                            or result.get("unsupported_monitor_call") is not None):
                        result["resume_step_stopped"] = True
                        return result
                    if result.get("console"):
                        self.event("output", {"category": "stdout", "output": result["console"]})
                self.last_hit = None
                result = (self.session.run_until_many(addresses, 5) if len(addresses) > 1
                          else self.session.run_until(addresses[0] if addresses else 0, 5))
                if result.get("reached"):
                    # Legacy single-site results did not always include an address.
                    if "address" not in result and len(addresses) == 1:
                        result["address"] = addresses[0]
            return result
        except (OSError, ValueError, RuntimeError, TimeoutError, struct.error):
            self.state_unconfirmed = True
            raise

    def run_execution(self, command, arguments, step_out=None, repeat=False):
        try:
            while True:
                result = self.execute(command, arguments, step_out)
                stopped = self.stopped(result, command)
                timed_stop = (result.get("budget_expired") or
                              (result.get("watchdog_interrupted") and result.get("event") == 1))
                if (getattr(self.session, "vendor_startup_pending", False) and
                        command == "continue" and result.get("event") == 3 and
                        int(result.get("address", 0)) == 0x337595 and
                        not result.get("reached") and not result.get("watchdog_interrupted")):
                    self.session.vendor_startup_pending = False
                    self.event("output", {"category": "console", "output":
                        "ETS: consumed the vendor loader-entry debug event; continuing into the target application.\n"})
                    with self.output_lock:
                        self.apply_pending_breakpoint_requests()
                    arguments = dict(arguments, threadId=self.thread)
                    continue
                with self.output_lock:
                    self.apply_pending_breakpoint_requests()
                    if (command != "continue" or not (self.continue_until_pause or repeat) or
                            self.pause_requested.is_set() or not timed_stop or
                            result.get("resume_step_stopped") or
                            stopped["reason"] != "pause"):
                        if self.pause_requested.is_set() and stopped["reason"] == "pause" and not result.get("user_pause"):
                            stopped["description"] = "Pause requested; target stopped at the bounded execution boundary"
                        self.cursor_address = None
                        self.worker = None
                        if self.restart_worker is None:
                            self.event("stopped", stopped)
                        return
                arguments = dict(arguments, threadId=self.thread)
        except (OSError, ValueError, RuntimeError, TimeoutError, struct.error) as error:
            with self.output_lock:
                self.state_unconfirmed = True
                self.cursor_address = None
                self.worker = None
                self.apply_pending_breakpoint_requests(error="Target state is unconfirmed; breakpoint change not applied")
                self.event("output", {"category": "stderr", "output":
                    "ETS execution failed: %s. Target state is unconfirmed. Preserve any recovery records; "
                    "do not retry until the target state has been inspected.\n"
                    % error})
                self.event("terminated")

    def apply_pending_breakpoint_requests(self, error=None):
        requests, self.pending_breakpoint_requests = self.pending_breakpoint_requests, []
        handlers = {"setBreakpoints": self.set_breakpoints,
                    "setFunctionBreakpoints": self.set_function_breakpoints,
                    "setInstructionBreakpoints": self.set_instruction_breakpoints}
        for request, arguments in requests:
            if error is not None:
                self.response(request, error=error)
                continue
            try:
                self.response(request, handlers[request["command"]](arguments))
            except (OSError, ValueError, RuntimeError, TimeoutError, struct.error) as exc:
                self.response(request, error=str(exc))

    def source_at(self, address):
        candidates = self.image.location(address).get("source_candidates", [])
        unique = {(ntpath.normcase(ntpath.normpath(item["file"])), item["line"])
                  for item in candidates}
        return next(iter(unique)) if len(unique) == 1 else None

    def step_instruction(self):
        result = self.session.execute()
        if (result.get("watchdog_interrupted") or result.get("event") != 1
                or result.get("unsupported_monitor_call") is not None):
            return result
        selected, event = self.session.command("threads", "THREADS").split()
        if int(selected, 16) != int(event, 16):
            raise RuntimeError("The selected thread is not the stopped event thread")
        if int(event, 16) != self.thread:
            result["thread_switch"] = True
            return result
        if self.breakpoints:
            address = self.session.registers()["eip"]
            result["address"] = address
            if address in self.breakpoint_addresses():
                result.update(reached=True, address=address)
        return result

    def step_source(self):
        start = self.source_at(self.session.registers()["eip"])
        if start is None:
            raise ValueError("Current source line is unavailable or ambiguous; use instruction stepping")
        deadline = time.monotonic() + (30 if self.breakpoints else 5)
        for _ in range(64):
            if self.pause_requested.is_set():
                return {"user_pause": True}
            if time.monotonic() >= deadline:
                return {"budget_expired": True, "source_step_limit": True}
            result = self.step_instruction()
            if (result.get("watchdog_interrupted") or result.get("event") != 1
                    or result.get("thread_switch") or result.get("reached")
                    or result.get("unsupported_monitor_call") is not None):
                return result
            address = result["address"] if "address" in result else self.session.registers()["eip"]
            location = self.source_at(address)
            if location is None:
                result["source_unavailable"] = True
                return result
            if location != start:
                result["source_step"] = True
                return result
        return {"budget_expired": True, "source_step_limit": True}

    def stopped(self, result, command):
        selected, event = self.session.command("threads", "THREADS").split()
        if int(selected, 16) != int(event, 16):
            raise RuntimeError("The selected thread is not the stopped event thread")
        self.thread = int(event, 16)
        addresses = self.breakpoint_addresses()
        if self.cursor_address is not None:
            addresses = sorted(set(addresses + [self.cursor_address]))
        verified_int3 = (result.get("reached") and result.get("event") == 3
                         and result.get("address") in addresses)
        if ((result.get("watchdog_interrupted") and not verified_int3) or result.get("budget_expired")
                or result.get("unsupported_monitor_call") is not None):
            result["reached"] = False
        if result.get("reached"):
            address = result.get("address")
            if (type(address) is not int or address not in addresses
                    or result.get("event") not in (None, 1, 3)):
                raise RuntimeError("Reported breakpoint hit is not an active verified site")
            self.last_hit = (self.thread, address)
        console = result.get("console")
        if console:
            self.event("output", {"category": "stdout", "output": console})
        if result.get("reached"):
            reason = "breakpoint"
            description = ("Stepped to configured breakpoint site" if result.get("event") == 1
                           else "Temporary breakpoint hit and restored")
            description += " at 0x%08X" % result["address"]
        elif result.get("unsupported_monitor_call") is not None:
            reason, description = "exception", "Unsupported ETS monitor callback %s" % result["unsupported_monitor_call"]
        elif result.get("source_step_limit"):
            reason, description = "pause", "Source step reached its instruction or time limit"
        elif result.get("next_step_limit"):
            reason, description = "pause", "Step-over reached its instruction or time limit"
        elif result.get("next_call_limit"):
            reason, description = "pause", "Step-over call did not return within 30 seconds"
        elif result.get("user_pause"):
            reason, description = "pause", "Pause requested; target stopped at a confirmed execution boundary"
        elif result.get("watchdog_interrupted") or result.get("budget_expired"):
            reason, description = "pause", "Bounded execution ended; target stopped by watchdog"
        elif result.get("thread_switch"):
            reason, description = "pause", "Event thread changed while stepping"
        elif result.get("step_out_other"):
            reason, description = "pause", "Return site reached by another thread or stack frame"
        elif result.get("step_out"):
            reason, description = "step", "Returned to the validated caller frame"
        elif result.get("next_refused"):
            reason, description = "pause", result["next_refused"]
        elif result.get("next_step"):
            reason, description = "step", "Completed bounded instruction step-over"
        elif result.get("source_unavailable"):
            reason, description = "pause", "Source location is unavailable or ambiguous after instruction step"
        elif result.get("source_step"):
            reason, description = "step", "Stopped at a different source line"
        elif command == "stepIn" and result.get("event") == 1:
            reason, description = "step", "One instruction executed"
        else:
            reason, description = "exception", "ETS monitor event %s" % result.get("event", "unknown")
        return {"reason": reason, "description": description, "threadId": self.thread}

    def stack_trace(self, arguments):
        self.require_session()
        requested = arguments.get("threadId")
        metadata = self.session.thread_list()
        known = {item["id"] for item in metadata["threads"]}
        if type(requested) is not int or requested not in known:
            raise ValueError("Unknown or unavailable stopped thread")
        if requested != self.thread:
            self.session.select_thread(requested)
        try:
            trace = debug.backtrace(self.session, self.image)
        finally:
            if requested != self.thread:
                self.session.select_thread(self.thread)
        new_frames = trace["frames"]
        if self.memory_writes:
            context = self.write_context()
            if (not new_frames or (new_frames[0]["ip"], new_frames[0]["bp"]) != (context["eip"], context["ebp"])
                    or (self.frame_context is not None and context != self.frame_context)):
                self.state_unconfirmed = True
                raise RuntimeError("Target context changed; write outcome unconfirmed")
            self.frame_context = context
        identities = lambda frames: [(frame["index"], frame.get("ip"), frame.get("bp")) for frame in frames]
        if not self.frames or identities(self.frames) != identities(new_frames):
            self.array_refs.clear()
            self.struct_refs.clear()
            self.local_scope_refs.clear()
            self.frame_ids.clear()
        self.frames = new_frames
        self.frame_threads = {frame["index"] + 1: requested for frame in self.frames}
        frames = []
        for frame in self.frames:
            location = frame["location"]
            name = location.get("function")
            if not name:
                symbol = location.get("nearest_map_symbol", {})
                name = symbol.get("name", location["address"])
            frame_id = frame["index"] + 1
            if self.memory_writes:
                frame_id = next((key for key, value in self.frame_ids.items()
                                 if value == frame["index"] + 1), None)
                if frame_id is None:
                    frame_id = self.next_frame_id
                    self.next_frame_id += 1
                    self.frame_ids[frame_id] = frame["index"] + 1
            item = {"id": frame_id, "name": name, "line": 0, "column": 0,
                    "instructionPointerReference": "0x%08X" % frame["ip"]}
            candidates = location.get("source_candidates", [])
            if len(candidates) == 1:
                source = candidates[0]
                path = mapped_source_path(source["file"], self.source_map)
                item.update(source={"name": ntpath.basename(path), "path": path},
                            line=source["line"], column=1)
            frames.append(item)
        start = arguments.get("startFrame", 0)
        levels = arguments.get("levels", 0)
        if not isinstance(start, int) or not isinstance(levels, int) or start < 0 or levels < 0:
            raise ValueError("Invalid stack frame range")
        if trace.get("stopped"):
            self.event("output", {"category": "console",
                                  "output": "Stack walk stopped: %s\n" % trace["stopped"]})
        return {"stackFrames": frames[start:start + levels] if levels else frames[start:],
                "totalFrames": len(frames)}

    def write_context(self):
        try:
            selected, event = self.session.command("threads", "THREADS").split()
            if int(selected, 16) != self.thread or int(event, 16) != self.thread:
                raise RuntimeError("Stopped event thread changed")
            regs = self.session.registers()
            if (regs["cs"] != 0x18 or regs["ss"] != 0x20 or regs["protected"] != 1
                    or regs["event"] not in (1, 3) or regs["eflags"] & 0x100):
                raise RuntimeError("Unsupported stopped context")
            return {key: regs[key] for key in debug.REG_NAMES}
        except (OSError, ValueError, RuntimeError, TimeoutError, KeyError) as error:
            self.state_unconfirmed = True
            raise RuntimeError("Write outcome unconfirmed: target context changed or unavailable; "
                               "no further operations: %s" % error) from error

    def check_write(self, address, size, raw=False):
        self.require_session()
        if not self.memory_writes or self.mode != "boundedDebug":
            raise ValueError("Memory writes require explicit enableMemoryWrites in boundedDebug")
        if (debug.state_root() / "EtsPendingBreakpoint.bin").exists():
            raise ValueError("Pending breakpoint journal blocks memory writes")
        if not 0 <= address <= 0xFFFFFFFF - size or not 1 <= size <= 400:
            raise ValueError("Memory write address or length out of range")
        if raw and not any(start <= address and address + size <= end for start, end in self.write_ranges):
            raise ValueError("Entire write must fit one configured memoryWriteRanges entry")
        if (not self.image.sections or len(self.image.sections) != len(self.image.section_flags)
                or not any(flags & 0x20000000 for flags in self.image.section_flags)):
            raise ValueError("Executable section information is unavailable")
        for section, flags in zip(self.image.sections, self.image.section_flags):
            rva, virtual_size, _, raw_size, _ = section
            start = self.image.base + rva
            end = start + max(virtual_size, raw_size)
            if not 0 <= start <= end <= 0x100000000:
                raise ValueError("Invalid executable section bounds")
            if flags & 0x20000000 and address < end and start < address + size:
                raise ValueError("Memory write overlaps executable code")

    def commit_write(self, address, data, context):
        try:
            self.session.write(self.thread, context, address, data)
        except (OSError, ValueError, RuntimeError, TimeoutError) as error:
            self.state_unconfirmed = True
            raise RuntimeError("Write outcome unconfirmed; no further operations: %s" % error) from error
        self.clear_inspection()

    def write_memory(self, arguments):
        memory = flat_address(arguments.get("memoryReference"))
        offset, encoded = arguments.get("offset", 0), arguments.get("data")
        if (type(offset) is not int or not -0x80000000 <= offset <= 0x7FFFFFFF
                or not isinstance(encoded, str) or len(encoded) > 536):
            raise ValueError("Invalid memory write offset or payload")
        if arguments.get("allowPartial", False) is not False:
            raise ValueError("Partial writes are not supported")
        data = base64.b64decode(encoded, validate=True)
        address = memory + offset
        self.check_write(address, len(data), raw=True)
        context = self.write_context()
        self.commit_write(address, data, context)
        return {"bytesWritten": len(data), "offset": 0}

    def set_variable(self, arguments):
        self.require_session()
        reference = arguments.get("variablesReference")
        if (type(reference) is not int or not self.frames or self.frame_context is None
                or (reference not in self.local_scope_refs
                    and reference not in self.array_refs
                    and reference not in self.struct_refs)):
            raise ValueError("Only validated current-frame variables may be edited")
        name, value = arguments.get("name"), arguments.get("value")
        if not isinstance(name, str) or not isinstance(value, str):
            raise ValueError("A variable name and integer value are required")
        if not self.memory_writes or self.mode != "boundedDebug":
            raise ValueError("Memory writes require explicit enableMemoryWrites in boundedDebug")
        if (debug.state_root() / "EtsPendingBreakpoint.bin").exists():
            raise ValueError("Pending breakpoint journal blocks memory writes")
        context = self.write_context()
        if context != self.frame_context:
            self.state_unconfirmed = True
            raise RuntimeError("Target context changed; write outcome unconfirmed")
        if (self.frames[0].get("ip") != context["eip"]
                or self.frames[0].get("bp") != context["ebp"]):
            self.state_unconfirmed = True
            raise RuntimeError("Current frame changed; write outcome unconfirmed")
        address, info = self._set_variable_target(reference, name)
        size = info["size"]
        signed = info["signed"]
        if re.fullmatch(r"[+-]?(?:0[xX][0-9a-fA-F]+|[0-9]+)", value) is None or len(value) > 32:
            raise ValueError("Expected an exact integer literal")
        negative = value.startswith("-")
        digits = value.lstrip("+-")
        number = int(digits, 16 if digits.lower().startswith("0x") else 10)
        if negative:
            number = -number
        low = -(1 << (size * 8 - 1)) if signed else 0
        high = (1 << (size * 8 - int(signed))) - 1
        if not low <= number <= high or (info.get("name") == "bool" and number not in (0, 1)):
            raise ValueError("Value is out of range for variable type")
        data = number.to_bytes(size, "little", signed=signed)
        self.check_write(address, size)
        if self.write_context() != context:
            self.state_unconfirmed = True
            raise RuntimeError("Target context changed; write outcome unconfirmed")
        self.commit_write(address, data, context)
        return {"value": str(number), "type": info["name"], "variablesReference": 0}

    @staticmethod
    def _writable_integer_type(info):
        if not isinstance(info, dict):
            return False
        expected = {
            "short": (2, True), "long": (4, True), "long long": (8, True),
            "int": (4, True), "unsigned char": (1, False),
            "unsigned short": (2, False), "unsigned long": (4, False),
            "unsigned long long": (8, False), "unsigned int": (4, False),
            "wchar_t": (2, False), "bool": (1, False),
        }
        size, signed, name = info.get("size"), info.get("signed"), info.get("name")
        return (info.get("kind") == "scalar" and info.get("modifiers", 0) == 0
                and name in expected and type(size) is int and type(signed) is bool
                and (size, signed) == expected[name])

    def _set_variable_target(self, reference, name):
        if self.local_scope_refs.get(reference) == 1:
            locals_ = debug.local_values(self.session, self.image)
            matches = [item for item in locals_["values"]
                       if item["name"] == name and item.get("unavailable") != "Out of lexical scope"]
            if len(matches) != 1:
                raise ValueError("Local is unavailable or ambiguous in the current scope")
            local = matches[0]
            info = local.get("type_info", {})
            if (not self._writable_integer_type(info) or "address" not in local
                    or "value" not in local):
                raise ValueError("Only non-const integer scalar stack locals are writable")
            return flat_address(local["address"]), info

        if reference in self.local_scope_refs:
            raise ValueError("Only the current stopped frame may be edited")
        descriptor = self.array_refs.get(reference)
        if descriptor is not None:
            frame_id = descriptor[0]
            if frame_id != 1:
                raise ValueError("Only the current stopped frame may be edited")
            local = self.referenced_local(descriptor)
            if local.get("unavailable") == "Out of lexical scope":
                raise ValueError("Array local is unavailable in the current scope")
            info = local.get("type_info", {})
            element_id = info.get("element")
            if (info.get("kind") != "aggregate" or info.get("modifiers", 0) != 0
                    or type(element_id) is not int or element_id <= 0):
                raise ValueError("Array type or qualifiers are unsupported")
            element = self.image.type_info(element_id)
            if not self._writable_integer_type(element):
                raise ValueError("Only non-const integer or bool array elements are writable")
            total, size = descriptor[5], element["size"]
            match = re.fullmatch(r"\[(0|[1-9][0-9]*)\]", name)
            if match is None:
                raise ValueError("An exact array element name such as [0] is required")
            index = int(match.group(1))
            if total % size or not 1 <= total // size <= 128 or index >= total // size:
                raise ValueError("Array element index is out of bounds")
            return flat_address(local["address"]) + index * size, element

        descriptor = self.struct_refs.get(reference)
        if descriptor is not None:
            frame_id = descriptor[0]
            if frame_id != 1:
                raise ValueError("Only the current stopped frame may be edited")
            local = self.referenced_local(descriptor)
            if local.get("unavailable") == "Out of lexical scope":
                raise ValueError("Structure local is unavailable in the current scope")
            info = local.get("type_info", {})
            if info.get("kind") != "aggregate" or info.get("modifiers", 0) != 0:
                raise ValueError("Structure type or qualifiers are unsupported")
            fields = self.image.struct_fields(info)
            if not fields or any(field.get("type_info", {}).get("modifiers", 0) != 0
                                 for field in fields):
                raise ValueError("Structure contains const or unsupported qualified members")
            matches = [field for field in fields if field["name"] == name]
            if len(matches) != 1:
                raise ValueError("Structure member is unavailable or ambiguous")
            field = matches[0]
            member_type = field["type_info"]
            if not self._writable_integer_type(member_type):
                raise ValueError("Only non-const integer or bool structure members are writable")
            address = flat_address(local["address"]) + field["offset"]
            if field["offset"] < 0 or field["offset"] + member_type["size"] > info["size"]:
                raise ValueError("Structure member lies outside its validated structure")
            return address, member_type

        raise ValueError("Variable reference is stale or unsupported")

    def evaluate_local(self, arguments):
        if arguments.get("expression") == "$screen":
            return {"result": self.target_screen(), "variablesReference": 0}
        self.require_session()
        expression = arguments.get("expression")
        address_of = isinstance(expression, str) and expression.startswith("&")
        dereference = isinstance(expression, str) and expression.startswith("*")
        match = (re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)(?:\[([0-9]{1,10})\]|(\.|->)([A-Za-z_][A-Za-z0-9_]*))?",
                              expression[1:] if address_of or dereference else expression)
                 if isinstance(expression, str) else None)
        if match is None or (dereference and (match.group(2) is not None or match.group(3) is not None)):
            raise ValueError("Unsupported expression; use a local, constant array or pointer index, direct member, "
                             "pointer dereference or pointer member")
        frame_id = arguments.get("frameId")
        if self.memory_writes:
            frame_id = self.frame_ids.get(frame_id) if type(frame_id) is int else None
        if type(frame_id) is not int or not 1 <= frame_id <= len(self.frames):
            raise ValueError("Evaluation requires a valid stack frame")
        frame = self.frames[frame_id - 1]
        pointer_member = match.group(3) == "->"
        if address_of and not pointer_member:
            locals_ = debug.local_values(self.session, self.image,
                                         None if frame_id == 1 else frame, read_values=False)
        else:
            locals_ = (debug.local_values(self.session, self.image) if frame_id == 1
                       else debug.local_values(self.session, self.image, frame))
        matches = [(index, item) for index, item in enumerate(locals_["values"])
                   if item["name"] == match.group(1) and item.get("unavailable") != "Out of lexical scope"]
        if (not matches and not dereference and match.group(1) != "this"
                and match.group(2) is None and match.group(3) is None):
            if address_of:
                locals_ = (debug.local_values(self.session, self.image) if frame_id == 1
                           else debug.local_values(self.session, self.image, frame))
            this = [item for item in locals_["values"] if item["name"] == "this"
                    and item.get("unavailable") != "Out of lexical scope"]
            if len(this) == 1:
                return self.evaluate_pointer(this[0], match.group(1), address_of)
        if len(matches) != 1:
            raise ValueError("Local is unavailable or ambiguous in the current scope")
        index, local = matches[0]
        if dereference or pointer_member:
            return self.evaluate_pointer(local, match.group(4) if pointer_member else None, address_of)
        if match.group(2) is not None and local.get("type_info", {}).get("kind") == "pointer":
            if address_of:
                target = local["type_info"].get("target")
                if type(target) is not int or self.image.type_info(target).get("kind") not in (
                        "scalar", "pointer", "enum"):
                    raise ValueError("Pointer target is not a supported scalar or pointer")
                locals_ = (debug.local_values(self.session, self.image) if frame_id == 1
                           else debug.local_values(self.session, self.image, frame))
                matches = [item for item in locals_["values"] if item["name"] == match.group(1)
                           and item.get("unavailable") != "Out of lexical scope"]
                if len(matches) != 1:
                    raise ValueError("Local is unavailable or ambiguous in the current scope")
                local = matches[0]
            return self.evaluate_pointer(local, None, address_of, int(match.group(2)))
        if address_of:
            if "address" not in local:
                raise ValueError("Local has no validated bounded stack address")
            address = flat_address(local["address"])
            if match.group(2) is not None:
                array = self.array_reference(frame_id, index, local)
                element_index = int(match.group(2))
                if not array:
                    raise ValueError("Local is not a supported bounded scalar or pointer array")
                if element_index >= array[1]:
                    raise ValueError("Array index is out of bounds")
                address += element_index * self.image.type_info(local["type_info"]["element"])["size"]
            elif match.group(3) == ".":
                if not self.struct_reference(frame_id, index, local):
                    raise ValueError("Local is not a supported bounded structure")
                fields = self.image.struct_fields(local["type_info"])
                field = next((field for field in fields if field["name"] == match.group(4)), None)
                if field is None:
                    raise ValueError("Structure member is unavailable")
                address += field["offset"]
            address = "0x%08X" % address
            return {"result": address, "memoryReference": address,
                    "variablesReference": 0}
        element = None
        if match.group(2) is not None:
            array = self.array_reference(frame_id, index, local)
            element_index = int(match.group(2))
            if not array:
                raise ValueError("Local is not a supported bounded scalar or pointer array")
            if element_index >= array[1]:
                raise ValueError("Array index is out of bounds")
            element = self.array_variables(array[0], {"start": element_index, "count": 1})[0]
        elif match.group(3) == ".":
            structure = self.struct_reference(frame_id, index, local)
            if not structure:
                raise ValueError("Local is not a supported bounded structure")
            fields = self.image.struct_fields(local["type_info"])
            member_index = next((i for i, field in enumerate(fields) if field["name"] == match.group(4)), None)
            if member_index is None:
                raise ValueError("Structure member is unavailable")
            element = self.struct_variables(structure[0], {"start": member_index, "count": 1})[0]
        if element is not None:
            result = {"result": element["value"],
                      "variablesReference": 0, "type": element["type"]}
            if "memoryReference" in element:
                result["memoryReference"] = element["memoryReference"]
            return result
        if "value" not in local:
            array = self.array_reference(frame_id, index, local)
            structure = self.struct_reference(frame_id, index, local)
            if array or structure:
                reference, count = array or structure
                return {"result": local["type_info"]["name"],
                        "type": local["type_info"]["name"], "variablesReference": reference,
                        "indexedVariables" if array else "namedVariables": count}
            raise ValueError(local.get("unavailable", "Local value is unavailable"))
        result = {"result": str(local["value"]),
                  "variablesReference": 0}
        info = local.get("type_info", {})
        if "name" in info:
            result["type"] = info["name"]
        if info.get("kind") == "pointer":
            result["memoryReference"] = str(local["value"])
        return result

    def target_screen(self):
        self.require_session()
        data = bytearray()
        for offset in range(0, 4000, 400):
            chunk = self.session.read(0x20, 0xB8000 + offset, 400)
            if len(chunk) != 400:
                raise RuntimeError("Short target screen response")
            data.extend(chunk)
        return "\n".join(
            data[row * 160:(row + 1) * 160:2].decode("cp437").rstrip()
            for row in range(25)
        )

    def evaluate_pointer(self, local, member, address_of, index=0):
        info = local.get("type_info", {})
        target = info.get("target")
        if info.get("kind") != "pointer" or type(target) is not int or "value" not in local:
            raise ValueError("Local is not an available flat pointer with a known target type")
        address = flat_address(local["value"])
        if not address:
            raise ValueError("Cannot dereference a null pointer")
        info = self.image.type_info(target)
        if member is not None:
            field = self.image.member_field(info, member)
            address += field["offset"]
            info = field["type_info"]
        size = info.get("size", 0)
        if (info.get("kind") not in ("scalar", "pointer", "enum")
                or type(size) is not int or not 1 <= size <= 8
                or (info.get("signed") == "float" and size not in (4, 8))):
            raise ValueError("Pointer target is not a supported scalar or pointer")
        address += index * size
        if address > 0xFFFFFFFF - size:
            raise ValueError("Pointer target address is out of range")
        if self.session.registers()["ss"] != 0x20:
            raise ValueError("Pointer evaluation requires the flat data selector")
        if address_of:
            address = "0x%08X" % address
            return {"result": address, "memoryReference": address, "variablesReference": 0}
        data = self.session.read(0x20, address, size)
        value = self.decode_typed_value(info, data)
        result = {"result": value,
                  "type": info["name"], "variablesReference": 0}
        if info["kind"] == "pointer":
            result["memoryReference"] = value
        return result

    @staticmethod
    def decode_typed_value(info, data):
        size = info["size"]
        if len(data) != size:
            raise RuntimeError("Short target memory response")
        if info.get("signed") == "float":
            return str(struct.unpack("<f" if size == 4 else "<d", data)[0])
        value = int.from_bytes(data, "little", signed=info.get("signed") is True)
        return "0x%08X" % value if info["kind"] == "pointer" else str(value)

    def array_reference(self, frame_id, index, local):
        info = local.get("type_info", {})
        if "element" not in info or "address" not in local:
            return None
        element = self.image.type_info(info["element"])
        size = element.get("size", 0)
        total = info["size"]
        if (element.get("kind") not in ("scalar", "pointer", "enum")
                or not 1 <= size <= 8 or total % size or not 1 <= total // size <= 128
                or (element.get("signed") == "float" and size not in (4, 8))):
            return None
        descriptor = (frame_id, index, local["name"], local["type"], local["address"], total)
        for reference, existing in self.array_refs.items():
            if existing == descriptor:
                return reference, total // size
        reference = self.next_variable_ref
        self.next_variable_ref += 1
        self.array_refs[reference] = descriptor
        return reference, total // size

    def referenced_local(self, descriptor):
        frame_id, index, name, type_id, address, total = descriptor
        if not 1 <= frame_id <= len(self.frames):
            raise ValueError("Local reference belongs to an unavailable stack frame")
        frame = self.frames[frame_id - 1]
        locals_ = (debug.local_values(self.session, self.image) if frame_id == 1
                   else debug.local_values(self.session, self.image, frame))
        if index >= len(locals_["values"]):
            raise ValueError("Local is no longer available")
        local = locals_["values"][index]
        info = local.get("type_info", {})
        if (local["name"] != name or local["type"] != type_id or local.get("address") != address
                or info.get("size") != total):
            raise ValueError("Local is no longer available in the validated frame")
        return local

    def array_variables(self, reference, arguments):
        descriptor = self.array_refs[reference]
        local = self.referenced_local(descriptor)
        info = local["type_info"]
        if "element" not in info:
            raise ValueError("Array local is no longer available")
        address, total = descriptor[4:]
        element = self.image.type_info(info["element"])
        size = element["size"]
        length = total // size
        start, count = arguments.get("start", 0), arguments.get("count", 0)
        if (type(start) is not int or type(count) is not int or start < 0 or count < 0):
            raise ValueError("Invalid array variable range")
        kind = arguments.get("filter")
        if kind not in (None, "indexed", "named"):
            raise ValueError("Invalid array variable filter")
        if kind == "named":
            return []
        end = min(length, start + count) if count else length
        if start >= end:
            return []
        selector = self.session.registers()["ss"]
        offset = int(address, 16) + start * size
        remaining = (end - start) * size
        data = bytearray()
        while remaining:
            chunk = min(remaining, 400)
            data.extend(self.session.read(selector, offset, chunk))
            offset += chunk
            remaining -= chunk
        variables = []
        for number in range(start, end):
            value_bytes = data[(number - start) * size:(number - start + 1) * size]
            value = self.decode_typed_value(element, value_bytes)
            variable = {"name": "[%d]" % number, "value": value,
                        "type": element["name"], "variablesReference": 0}
            if element["kind"] == "pointer":
                variable["memoryReference"] = value
            variables.append(variable)
        return variables

    def struct_reference(self, frame_id, index, local):
        info = local.get("type_info", {})
        if "field_list" not in info or "address" not in local or info.get("is_class"):
            return None
        fields = self.image.struct_fields(info)
        if not fields:
            return None
        descriptor = (frame_id, index, local["name"], local["type"], local["address"], info["size"])
        for reference, existing in self.struct_refs.items():
            if existing == descriptor:
                return reference, len(fields)
        reference = self.next_variable_ref
        self.next_variable_ref += 1
        self.struct_refs[reference] = descriptor
        return reference, len(fields)

    def struct_variables(self, reference, arguments):
        descriptor = self.struct_refs[reference]
        local = self.referenced_local(descriptor)
        fields = self.image.struct_fields(local["type_info"])
        if not fields:
            raise ValueError("Structure members are no longer available")
        start, count = arguments.get("start", 0), arguments.get("count", 0)
        if type(start) is not int or type(count) is not int or start < 0 or count < 0:
            raise ValueError("Invalid structure variable range")
        kind = arguments.get("filter")
        if kind not in (None, "indexed", "named"):
            raise ValueError("Invalid structure variable filter")
        if kind == "indexed":
            return []
        end = min(len(fields), start + count) if count else len(fields)
        selector = self.session.registers()["ss"]
        address = int(descriptor[4], 16)
        variables = []
        for field in fields[start:end]:
            info = field["type_info"]
            data = self.session.read(selector, address + field["offset"], info["size"])
            value = self.decode_typed_value(info, data)
            variable = {"name": field["name"], "value": value,
                        "type": info["name"], "variablesReference": 0}
            if info["kind"] == "pointer":
                variable["memoryReference"] = value
            variables.append(variable)
        return variables

    def handle(self, request):
        if (request.get("type") != "request" or not isinstance(request.get("seq"), int)
                or not isinstance(request.get("command"), str)):
            raise ProtocolError("Expected a DAP request with sequence and command")
        command = request["command"]
        arguments = request.get("arguments") or {}
        if not isinstance(arguments, dict):
            self.response(request, error="Arguments must be an object")
            return True
        try:
            if self.state_unconfirmed and command != "disconnect":
                raise RuntimeError("Target state is unconfirmed; disconnect and inspect before continuing")
            if (self.restart_worker and self.restart_worker.is_alive()
                    and command != "disconnect"):
                raise RuntimeError("Target restart is in progress")
            if command == "initialize":
                if self.initialized:
                    raise ValueError("Adapter is already initialized")
                supports_invalidated = arguments.get("supportsInvalidatedEvent", False)
                if type(supports_invalidated) is not bool:
                    raise ValueError("supportsInvalidatedEvent must be a boolean")
                self.supports_invalidated_event = supports_invalidated
                self.initialized = True
                self.response(request, {"supportsConfigurationDoneRequest": True,
                                        "supportsRestartRequest": True,
                                        "supportsSteppingGranularity": True,
                                        "supportsReadMemoryRequest": True,
                                        "supportsWriteMemoryRequest": True,
                                        "supportsSetVariable": True,
                                        "supportsEvaluateForHovers": True,
                                        "supportsFunctionBreakpoints": True,
                                        "supportsInstructionBreakpoints": True,
                                        "supportsGotoTargetsRequest": True})
            elif command in ("attach", "launch"):
                if not self.initialized:
                    raise ValueError("Initialize the adapter first")
                self.attach(arguments, launch=command == "launch")
                self.response(request)
                self.event("initialized")
                message = ("ETS inspection only; execution is disabled." if self.mode == "inspectStopped"
                           else "ETS bounded debug: up to %d distinct breakpoint sites, line/instruction step-in and "
                                "experimental step-over, bounded step-out and five-second continue.")
                if self.mode == "boundedDebug":
                    message %= debug.BREAKPOINT_MAX_COUNT
                    if self.continue_until_pause:
                        message += (" Continue repeats verified slices until Pause, disconnect, breakpoint "
                                    "or exception; Pause waits for the current slice.")
                lpt_warning = (" LPT requires a compatible vendor I/O driver and has only been "
                               "offline-probed; actual LPT/driver operation is unverified."
                               if self.session.port.startswith("LPT") else "")
                self.event("output", {"category": "console", "output":
                    message + " Debugger port: %s. One event thread; source is current disk text. "
                    "%s%s\n" % (self.session.port,
                                 ("Transport-checked download (bulk RAM unverified); stopped after entry jump."
                                  if arguments.get("downloadVerification") == "transport"
                                  else "Verified download; stopped after entry jump.")
                                 if command == "launch" and arguments["download"]
                                 else "No download or restart.", lpt_warning)})
            elif command == "configurationDone":
                self.require_session()
                if self.configured:
                    raise ValueError("Session is already configured")
                self.configured = True
                if self.launch_on_configuration:
                    self.event("output", {"category": "console", "output":
                        "ETS: configuration complete; running to configured breakpoints, exception or Pause.\n"})
                    self.start_execution(request, "continue", {"threadId": self.thread}, repeat=True)
                else:
                    self.response(request)
                    self.event("stopped", {"reason": "pause", "threadId": self.thread})
            elif command == "threads":
                self.require_session()
                metadata = self.session.thread_list()
                if metadata["selected"] != metadata["event"] or metadata["event"] != self.thread:
                    raise RuntimeError("Stopped event thread changed during thread enumeration")
                threads = []
                for item in metadata["threads"]:
                    label = item["name"] or ("Thread %d" % item["id"])
                    if item["id"] == metadata["event"]:
                        label += " [event]"
                    if item["priority"] is not None:
                        label += " priority=%d" % item["priority"]
                    threads.append({"id": item["id"], "name": label})
                self.response(request, {"threads": threads})
            elif command == "stackTrace":
                self.response(request, self.stack_trace(arguments))
            elif command == "scopes":
                self.require_session()
                frame_id = arguments.get("frameId")
                if self.memory_writes:
                    frame_id = self.frame_ids.get(frame_id) if type(frame_id) is int else None
                if type(frame_id) is not int or not 1 <= frame_id <= len(self.frames):
                    raise ValueError("Unknown stack frame")
                reference = 1 if frame_id == 1 else frame_id + 2
                if frame_id == 1 and self.memory_writes:
                    reference = self.next_variable_ref
                    self.next_variable_ref += 1
                    self.local_scope_refs[reference] = frame_id
                scopes = [{"name": "Locals",
                           "variablesReference": reference,
                           "expensive": False}]
                if frame_id == 1:
                    scopes.append({"name": "Registers", "variablesReference": 2, "expensive": False})
                self.response(request, {"scopes": scopes})
            elif command == "variables":
                self.require_session()
                reference = arguments.get("variablesReference")
                if type(reference) is int and reference in self.local_scope_refs:
                    reference = 1
                if type(reference) is int and reference in self.array_refs:
                    self.response(request, {"variables": self.array_variables(reference, arguments)})
                    return True
                if type(reference) is int and reference in self.struct_refs:
                    self.response(request, {"variables": self.struct_variables(reference, arguments)})
                    return True
                if type(reference) is not int or not self.frames or not (
                        reference in (1, 2) or 4 <= reference <= len(self.frames) + 2):
                    raise ValueError("Unknown variables reference")
                if reference == 2:
                    thread = self.frame_threads.get(1, self.thread)
                    if thread != self.thread:
                        self.session.select_thread(thread)
                    try:
                        registers = self.session.registers()
                    finally:
                        if thread != self.thread:
                            self.session.select_thread(self.thread)
                    variables = [{"name": name.upper(), "value": "0x%08X" % registers[name],
                                  "variablesReference": 0}
                                 for name in debug.REG_NAMES]
                else:
                    frame_id = 1 if reference == 1 else reference - 2
                    thread = self.frame_threads.get(frame_id, self.thread)
                    if thread != self.thread:
                        self.session.select_thread(thread)
                    try:
                        locals_ = (debug.local_values(self.session, self.image) if reference == 1
                                   else debug.local_values(self.session, self.image,
                                                           self.frames[reference - 3]))
                    finally:
                        if thread != self.thread:
                            self.session.select_thread(self.thread)
                    variables = []
                    for index, local in enumerate(locals_["values"]):
                        value = str(local["value"]) if "value" in local else "<%s>" % local["unavailable"]
                        variable = {"name": local["name"], "value": value, "variablesReference": 0}
                        if "type_info" in local:
                            variable["type"] = local["type_info"]["name"]
                            if local["type_info"].get("kind") == "pointer" and "value" in local:
                                variable["memoryReference"] = value
                        array = self.array_reference(frame_id, index, local)
                        if array:
                            variable.update(value=variable["type"],
                                            variablesReference=array[0], indexedVariables=array[1])
                        structure = self.struct_reference(frame_id, index, local)
                        if structure:
                            variable.update(value=variable["type"],
                                            variablesReference=structure[0], namedVariables=structure[1])
                        variables.append(variable)
                self.response(request, {"variables": variables})
            elif command == "readMemory":
                self.require_session()
                memory = arguments.get("memoryReference")
                offset, count = arguments.get("offset", 0), arguments.get("count")
                if (not isinstance(memory, str) or not memory.startswith("0x")
                        or not memory[2:] or any(c not in "0123456789abcdefABCDEF" for c in memory[2:])):
                    raise ValueError("Read memory requires a hexadecimal flat address")
                if type(offset) is not int:
                    raise ValueError("Read memory offset must be an integer")
                if type(count) is not int or not 0 <= count <= 65536:
                    raise ValueError("Read memory count must be an integer in 0..65536; received %r" % count)
                address = int(memory, 16) + offset
                if not 0 <= address <= 0xFFFFFFFF - count:
                    raise ValueError("Memory read address out of range")
                data = bytearray()
                while len(data) < count:
                    size = min(400, count - len(data))
                    chunk = self.session.read(0x20, address + len(data), size)
                    if len(chunk) != size:
                        raise RuntimeError("Short target memory response")
                    data.extend(chunk)
                self.response(request, {"address": "0x%08X" % address,
                                        "data": base64.b64encode(data).decode("ascii")})
            elif command == "writeMemory":
                self.response(request, self.write_memory(arguments))
                if self.supports_invalidated_event:
                    self.event("invalidated", {"areas": ["stacks", "variables"], "threadId": self.thread})
            elif command == "setVariable":
                self.response(request, self.set_variable(arguments))
                if self.supports_invalidated_event:
                    self.event("invalidated", {"areas": ["stacks", "variables"], "threadId": self.thread})
            elif command == "evaluate":
                self.response(request, self.evaluate_local(arguments))
            elif command == "gotoTargets":
                self.response(request, self.get_goto_targets(arguments))
            elif command == "goto":
                self.goto(arguments)
                self.response(request)
                self.event("stopped", {"reason": "goto", "threadId": self.thread,
                                      "description": "Next statement changed; intervening code was not executed"})
            elif command == "ets/runToCursor":
                self.validate_execution("continue", {"threadId": self.thread})
                address = self.source_address(arguments.get("source"), arguments.get("line"))
                addresses = sorted(set(self.breakpoint_addresses() + [address]))
                debug.Session._breakpoint_addresses(addresses)
                if self.session.registers()["eip"] == address:
                    self.response(request)
                    self.event("stopped", {"reason": "pause", "threadId": self.thread,
                                          "description": "Already at the cursor location; no code executed"})
                    return True
                self.cursor_address = address
                self.start_execution(request, "continue", {"threadId": self.thread}, repeat=True)
            elif command == "ets/screen":
                self.response(request, {"text": self.target_screen()})
            elif command == "ets/suspendThread":
                thread = arguments.get("threadId")
                if type(thread) is not int or thread <= 0:
                    raise ValueError("threadId must be positive")
                self.session.suspend_thread(thread)
                self.response(request)
            elif command == "ets/resumeThread":
                thread = arguments.get("threadId")
                if type(thread) is not int or thread <= 0:
                    raise ValueError("threadId must be positive")
                self.session.resume_thread(thread)
                self.response(request)
            elif command == "ets/setThreadPriority":
                thread, priority = arguments.get("threadId"), arguments.get("priority")
                if type(thread) is not int or thread <= 0 or type(priority) is not int:
                    raise ValueError("threadId and priority must be integers")
                self.session.set_thread_priority(thread, priority)
                self.response(request)
            elif command == "ets/exceptionInfo":
                self.response(request, {"data": base64.b64encode(
                    self.session.exception_bytes(arguments.get("offset", 0),
                                                 arguments.get("count", 32))).decode("ascii")})
            elif command == "ets/idtInfo":
                self.response(request, {"data": base64.b64encode(
                    self.session.idt_bytes(arguments.get("offset", 0),
                                           arguments.get("count", 32))).decode("ascii")})
            elif command == "ets/selectorInfo":
                info = self.session.selector_info(flat_address(arguments.get("selector")))
                info["descriptor"] = base64.b64encode(info["descriptor"]).decode("ascii")
                self.response(request, info)
            elif command == "ets/descriptorInfo":
                info = self.session.descriptor_info(
                    int(arguments.get("selector"), 0)
                    if isinstance(arguments.get("selector"), str)
                    else int(arguments.get("selector")))
                info["descriptor"] = base64.b64encode(info["descriptor"]).decode("ascii")
                self.response(request, info)
            elif command == "ets/pointerToLinear":
                self.response(request, {"address":
                    self.session.pointer_to_linear(int(arguments.get("selector")),
                                                   int(arguments.get("offset")))})
            elif command == "ets/maskedRegisters":
                self.response(request, {"data": base64.b64encode(
                    self.session.masked_register_bytes(
                        int(arguments.get("mask")))).decode("ascii")})
            elif command == "ets/targetInfo":
                self.response(request, self.session.target_info())
            elif command == "ets/badAddress":
                self.response(request, {"address": self.session.bad_address()})
            elif command == "ets/hardwareBreakpointStatus":
                self.response(request, {
                    "status": self.session.hardware_breakpoint_status()})
            elif command == "ets/selectProcess":
                self.response(request, {
                    "process": self.session.select_process(int(arguments.get("process")))})
            elif command == "ets/ioRead":
                self.response(request, {"value": self.session.io_read(
                    int(arguments.get("port")), int(arguments.get("width")))})
            elif command == "ets/ioWrite":
                self.session.io_write(int(arguments.get("port")), int(arguments.get("width")),
                                      int(arguments.get("value")))
                self.response(request)
            elif command == "ets/realRead":
                self.response(request, {"data": base64.b64encode(
                    self.session.real_read(int(arguments.get("address")),
                                           int(arguments.get("count")))).decode("ascii")})
            elif command in ("setBreakpoints", "setFunctionBreakpoints", "setInstructionBreakpoints"):
                with self.output_lock:
                    if self.worker is not None:
                        self.pending_breakpoint_requests.append((request, arguments))
                    else:
                        handlers = {"setBreakpoints": self.set_breakpoints,
                                    "setFunctionBreakpoints": self.set_function_breakpoints,
                                    "setInstructionBreakpoints": self.set_instruction_breakpoints}
                        self.response(request, handlers[command](arguments))
            elif command == "setExceptionBreakpoints":
                if arguments.get("filters"):
                    raise ValueError("Exception breakpoints are not implemented")
                self.response(request, {"breakpoints": []})
            elif command in ("continue", "stepIn", "stepOut", "next"):
                granularity = self.validate_execution(command, arguments)
                if command == "stepIn" and granularity == "line" and \
                        self.source_at(self.session.registers()["eip"]) is None:
                    raise ValueError("Current source line is unavailable or ambiguous; use instruction stepping")
                step_out = self.prepare_step_out() if command == "stepOut" else None
                if command == "next":
                    deadline = time.monotonic() + (30 if self.breakpoints else 5)
                    regs = self.session.registers()
                    self.validate_next_registers(regs)
                    start = self.source_at(regs["eip"]) if granularity == "line" else None
                    if granularity == "line" and start is None:
                        raise ValueError("Current source line is unavailable or ambiguous; use instruction stepping")
                    step_out = (regs, self.next_instruction(regs), start, deadline)
                self.start_execution(request, command, arguments, step_out)
            elif command in ("disconnect", "terminate"):
                if command == "terminate" or arguments.get("terminateDebuggee"):
                    self.require_session()
                    if self.mode != "boundedDebug":
                        raise ValueError("Target termination is disabled in inspectStopped mode")
                    session, self.session = self.session, None
                    session.terminate()
                    session.close()
                    self.response(request)
                    self.event("terminated")
                    return False
                self.close()
                self.response(request)
                self.event("terminated")
                return False
            elif command == "pause":
                if (self.session is None or self.state_unconfirmed or
                        self.worker is None or not self.worker.is_alive()):
                    raise ValueError("No confirmed target execution is in progress")
                if type(arguments.get("threadId")) is not int or arguments["threadId"] <= 0:
                    raise ValueError("Pause requires a positive threadId")
                self.pause_requested.set()
                self.response(request)
            elif command == "restart":
                restart_arguments = self.prepare_restart()
                previous_worker = self.worker
                if previous_worker:
                    self.pause_requested.set()
                self.restart_worker = threading.Thread(target=self.restart_target,
                                                       args=(restart_arguments, previous_worker))
                self.response(request)
                self.event("continued", {"threadId": self.thread, "allThreadsContinued": True})
                self.restart_worker.start()
            else:
                raise ValueError("Unsupported DAP request: %s" % command)
        except (OSError, ValueError, RuntimeError, TimeoutError, struct.error) as error:
            detail = error.summary if isinstance(error, debug.HelperExitError) else str(error)
            if isinstance(error, debug.HelperExitError) and command in ("attach", "launch"):
                self.event("output", {"category": "stderr", "output": str(error) + "\n"})
            body = ({"error": {"id": 1, "format": "{detail}",
                               "variables": {"detail": detail}, "showUser": True}}
                    if command in ("attach", "launch", "restart") else None)
            self.response(request, body=body, error=detail)
        return True


def main():
    if os.name == "nt":
        import msvcrt
        msvcrt.setmode(sys.stdin.fileno(), os.O_BINARY)
        msvcrt.setmode(sys.stdout.fileno(), os.O_BINARY)
    adapter = Adapter(sys.stdout.buffer)
    try:
        while True:
            request = read_message(sys.stdin.buffer)
            if request is None or not adapter.handle(request):
                break
    except (ProtocolError, OSError) as error:
        print("DAP transport error: %s" % error, file=sys.stderr)
        return 1
    finally:
        try:
            adapter.close()
        except (OSError, RuntimeError) as error:
            print("ETS session cleanup failed: %s" % error, file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
