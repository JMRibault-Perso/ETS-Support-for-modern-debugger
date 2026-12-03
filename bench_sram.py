"""Debug SRAMTest through an ALREADY ACCEPTED RT session; never sends ConnectRequest.

Bench only: disconnect machinery and close QSoft before use. Starting this test
requires the first handshake to have completed since the last RT restart.
Supply the next expected RT message sequence; an accepted session does not
reset its sequence when this script or the Windows serial handle restarts.
"""

import argparse
import json
from pathlib import Path
import sys
import threading

sys.dont_write_bytecode = True
import ets_debug as debug


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", default="COM5")
    parser.add_argument("--sequence", type=int, required=True,
                        help="Next expected RT message number in the accepted connection")
    parser.add_argument("--sizes", type=int, nargs="+", default=[4, 49, 1000, 4096])
    parser.add_argument("--tools", type=Path, default=Path(
        r"C:\PPM-SharedRam\PPM_SRAM_CDC.X\tools\usb_test"))
    args = parser.parse_args(argv)
    if not 0 <= args.sequence <= 0xFFFFFFFF - len(args.sizes):
        parser.error("--sequence must leave room for every case in a 32-bit message number")
    sys.path.insert(0, str(args.tools.resolve(strict=True)))
    import serial
    import legacy_rt_test as test

    image = debug.Image(debug.DEFAULT_IMAGE)
    if args.port.upper() == "COM4":
        parser.error("COM4 belongs to the debugger; choose the USB SRAM port")
    for size in args.sizes:
        test.build_request(size, 0, "modern")
    results = []
    errors = []
    with debug.Session() as session, serial.Serial(
            args.port, 115200, timeout=0.2, write_timeout=2) as usb:
        debug.verify_image(session, image)
        session.command("debugmode", "MODE")
        for name in ("CSRam::ShramRead", "CSRam::Write"):
            address = image.procedure(name)["address"]
            if session.read(0x18, address, 64) != image.bytes_at(address, 64):
                raise RuntimeError("Breakpoint site differs from executable")

        def traffic():
            try:
                link = test.LegacyLink(usb, 30, "modern")
                for sequence, size in enumerate(args.sizes, start=args.sequence):
                    wire, packets = link.run_case(size, sequence)
                    results.append(dict(sequence=sequence, size=size, wire_bytes=wire, packets=packets,
                                        inverted_data_verified=True, rt_success=True))
            except (OSError, ValueError, RuntimeError, TimeoutError) as error:
                errors.append(error)

        worker = threading.Thread(target=traffic)
        worker.start()
        try:
            for name in ("CSRam::ShramRead", "CSRam::Write"):
                hit = session.run_until(image.procedure(name)["address"], 8)
                if not hit["reached"]:
                    raise RuntimeError("%s breakpoint not reached: %s" % (name, hit))
                for _ in range(4):
                    step = session.execute()
                    if step["watchdog_interrupted"] or step["event"] != 1:
                        raise RuntimeError("Unexpected instruction step outcome: %s" % step)
                print(json.dumps(dict(breakpoint=name, execution=hit,
                                      stack=debug.backtrace(session, image),
                                      locals=debug.local_values(session, image)), indent=2),
                      flush=True)
            for _ in range(3):
                stopped = session.run_until(0, 8)
                if stopped.get("unsupported_monitor_call"):
                    raise RuntimeError("Unsupported monitor call: %s" % stopped)
                if not worker.is_alive():
                    break
            worker.join(timeout=1)
            if worker.is_alive():
                raise TimeoutError("USB test did not complete during bounded target execution")
            if errors:
                raise errors[0]
            if len(results) != len(args.sizes):
                raise RuntimeError("Missing SRAMTest results")
            print(json.dumps(dict(passed=True, results=results,
                                  next_sequence=args.sequence + len(results),
                                  final_registers=session.registers(),
                                  debug_registers=session.command("debugregs", "DEBUG")),
                             indent=2))
        finally:
            # The worker owns only this port; finish its bounded receive before closing it.
            worker.join(timeout=31)
            if worker.is_alive():
                raise TimeoutError("USB worker failed to exit after its receive deadline")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError, TimeoutError) as error:
        print("%s: %s" % (type(error).__name__, error), file=sys.stderr)
        sys.exit(1)
