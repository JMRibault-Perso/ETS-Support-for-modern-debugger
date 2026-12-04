"""Hardware-free fake bridge used only by the VS Code integration test."""

import importlib.util
import os
from pathlib import Path
import struct
import sys

root = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(root))
spec = importlib.util.spec_from_file_location("ets_dap_under_test", root / "ets_dap.py")
adapter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter)


class FakeSession:
    _breakpoint_addresses = staticmethod(adapter.debug.Session._breakpoint_addresses)

    def __init__(self, port="COM4"):
        if port not in ("COM1", "COM2", "COM3", "COM4", "LPT1", "LPT2", "LPT3"):
            raise ValueError("Invalid fake debugger port")
        self.port = port
        self.image = adapter.debug.Image(adapter.debug.DEFAULT_IMAGE)
        self.array_frame = os.environ.get("ETS_FAKE_ARRAY_FRAME") == "1"
        self.struct_frame = os.environ.get("ETS_FAKE_STRUCT_FRAME") == "1"
        self.ip = 0x109961 if self.struct_frame else 0x2C1DE0 if self.array_frame else 0x2C21A1
        if os.environ.get("ETS_FAKE_LOCAL_FRAME") == "1":
            self.ip = 0x2C21FB
        self.bp = 0x480100
        self.sp = 0x480000
        self.memory = bytearray(0x208)
        if self.array_frame:
            struct.pack_into("<III", self.memory, 0xF0, 0x100, 0x200, 0x300)
            struct.pack_into("<II", self.memory, 0x100, 0x480200, 0x2C21AB)
        if self.struct_frame:
            struct.pack_into("<III", self.memory, 0xF4, 12, 0x1234, 0xFFFFFFFF)

    def __enter__(self):
        return self

    def close(self):
        pass

    def thread_list(self):
        return {"threads": [{"id": 6, "name": "Main", "priority": 8}],
                "selected": 6, "event": 6}

    def select_thread(self, thread):
        if thread != 6:
            raise ValueError("Unexpected fake thread")
        return thread

    def command(self, command, expected):
        if (command, expected) == ("threads", "THREADS"):
            return "6 6"
        if (command, expected) == ("debugmode", "MODE"):
            return "0 1"
        raise ValueError("Unexpected fake command: " + command)

    def registers(self):
        result = dict.fromkeys(adapter.debug.REG_NAMES, 0)
        result.update(eip=self.ip, ebp=self.bp, esp=self.sp, ss=0x20,
                      event=1, cs=0x18, protected=1, eflags=0)
        return result

    def read(self, selector, address, count):
        if selector == 0x20 and 0x480000 <= address <= 0x480208 - count:
            return bytes(self.memory[address - 0x480000:address - 0x480000 + count])
        if selector == 0x20 and address == 0x480100 and count == 8:
            return bytes(8)
        if selector != 0x18:
            raise ValueError("Unexpected fake memory read")
        return self.image.bytes_at(address, count)

    def write(self, thread, context, address, data):
        if thread != 6 or any(self.registers()[key] != value for key, value in context.items()):
            raise RuntimeError("Fake target context changed")
        if not 0x480000 <= address <= 0x480208 - len(data):
            raise ValueError("Unexpected fake memory write")
        offset = address - 0x480000
        self.memory[offset:offset + len(data)] = data
        if self.read(0x20, address, len(data)) != data:
            raise RuntimeError("Fake write verification failed")

    def run_until(self, address, seconds):
        if seconds != 5:
            raise ValueError("Unexpected fake continue")
        if not address:
            return {"reached": False, "watchdog_interrupted": True, "event": 1, "address": self.ip}
        self.ip = address
        if self.array_frame and address == 0x2C21AB:
            self.bp, self.sp = 0x480200, 0x480108
        return {"reached": True, "console": "", "address": address, "event": 3}

    def run_until_many(self, addresses, seconds):
        addresses = self._breakpoint_addresses(addresses)
        # This simulator chooses a deterministic site, not real execution order.
        address = next((site for site in sorted(addresses) if site >= self.ip), min(addresses))
        return self.run_until(address, seconds)

    def execute(self):
        self.ip += 1
        return {"watchdog_interrupted": False, "event": 1}

    def execute_atomic_step(self):
        return self.execute()


adapter.debug.Session = FakeSession
adapter.debug.ROOT = Path(__file__).resolve().parent
adapter.debug.verify_image = lambda session, image: {"fake": True}
sys.exit(adapter.main())
