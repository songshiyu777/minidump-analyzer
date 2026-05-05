"""Command-line interface for minidump-analyzer."""

import argparse
import os
import sys
import textwrap
from pathlib import Path

from .parser import MiniDumpParser, StreamType, ARCH_NAMES


def _fmt_size(n: int) -> str:
    if n >= 1024 * 1024 * 1024:
        return f"{n / (1024**3):.1f} GB"
    if n >= 1024 * 1024:
        return f"{n / (1024**2):.1f} MB"
    if n >= 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n:,} B"


def _fmt_addr(a: int, arch: int = 9) -> str:
    if arch == 0:
        return f"0x{a:08X}"
    return f"0x{a:016X}"


def cmd_info(dump: MiniDumpParser, args):
    h = dump.header
    si = dump.get_system_info()
    modules = dump.get_modules()
    mem = dump.get_memory_ranges()
    threads = dump.get_threads()

    print(f"File        : {dump.path}")
    print(f"File size   : {_fmt_size(os.path.getsize(dump.path))}")
    print(f"Signature   : MDMP (0x{h.signature:08X})")
    print(f"Version     : 0x{h.version:04X}")
    print(f"Streams     : {h.number_of_streams}")
    print(f"Flags       : 0x{h.flags:016X}")

    if si:
        print()
        print(f"Arch        : {si.arch_name}")
        print(f"OS          : {si.platform_name} {si.os_version}")
        print(f"CPU count   : {si.number_of_processors}")
        print(f"CPU level   : {si.processor_level}")
        print(f"CPU rev     : 0x{si.processor_revision:04X}")
        if si.csd_version:
            print(f"CSD         : {si.csd_version}")

    print()
    print(f"Modules     : {len(modules)}")
    print(f"Mem regions : {len(mem)}")
    print(f"Threads     : {len(threads)}")

    if mem:
        total = sum(r.size for r in mem)
        print(f"Total memory: {_fmt_size(total)}")

    # Stream list
    print()
    print("Streams:")
    for s in dump.streams:
        marker = " *" if s.stream_type in (
            StreamType.MODULE_LIST,
            StreamType.MEMORY_64_LIST,
            StreamType.MEMORY_LIST,
            StreamType.SYSTEM_INFO,
            StreamType.THREAD_LIST,
        ) else "  "
        print(f" {marker} {s.type_name:<25s}  size={_fmt_size(s.data_size):>10s}  rva=0x{s.rva:08X}")


def cmd_modules(dump: MiniDumpParser, args):
    modules = dump.get_modules()
    if not modules:
        print("No modules found in dump.")
        return

    arch = dump.get_system_info()
    arch_val = arch.processor_architecture if arch else 9

    if args.verbose:
        print(f"{'Base':>18s}  {'Size':>10s}  {'Name':s}")
        print("-" * 80)
        for m in modules:
            print(f"{_fmt_addr(m.base_of_image, arch_val)}  "
                  f"{_fmt_size(m.size_of_image):>10s}  {m.module_name}")
    else:
        for m in modules:
            print(f"{_fmt_addr(m.base_of_image, arch_val)}  {m.module_name}")


def cmd_memory(dump: MiniDumpParser, args):
    ranges = dump.get_memory_ranges()
    if not ranges:
        print("No memory ranges found.")
        return

    arch = dump.get_system_info()
    arch_val = arch.processor_architecture if arch else 9

    total = sum(r.size for r in ranges)
    print(f"{len(ranges)} memory ranges, {_fmt_size(total)} total\n")

    shown = 0
    for r in ranges:
        if args.min_size and r.size < args.min_size:
            continue
        print(f"{_fmt_addr(r.start, arch_val)}-{_fmt_addr(r.end, arch_val)}  "
              f"{_fmt_size(r.size):>10s}  rva=0x{r.rva:08X}")
        shown += 1
        if args.limit and shown >= args.limit:
            remaining = len(ranges) - sum(
                1 for x in ranges if not args.min_size or x.size >= args.min_size
            ) - shown
            if remaining > 0:
                print(f"... and {remaining} more (use --limit to show more)")
            break


def cmd_meminfo(dump: MiniDumpParser, args):
    infos = dump.get_memory_info()
    if not infos:
        print("No MemoryInfoList stream in this dump.")
        return

    arch = dump.get_system_info()
    arch_val = arch.processor_architecture if arch else 9

    print(f"{len(infos)} memory regions with detail info\n")
    print(f"{'Base Address':>18s}  {'Size':>10s}  {'Protect':>18s}  {'State':>8s}  {'Type':>8s}")
    print("-" * 90)

    shown = 0
    for info in infos:
        if args.min_size and info.region_size < args.min_size:
            continue
        print(f"{_fmt_addr(info.base_address, arch_val)}  "
              f"{_fmt_size(info.region_size):>10s}  "
              f"{info.protect_name:>18s}  "
              f"{info.state_name:>8s}  "
              f"{info.type_name:>8s}")
        shown += 1
        if args.limit and shown >= args.limit:
            remaining = len(infos) - shown
            if remaining > 0:
                print(f"... and {remaining} more")
            break


def cmd_threads(dump: MiniDumpParser, args):
    threads = dump.get_threads()
    arch = dump.get_system_info()
    arch_val = arch.processor_architecture if arch else 9

    print(f"{len(threads)} threads\n")

    for t in threads:
        parts = [f"TID={t.thread_id:<6d}"]
        if t.rip:
            parts.append(f"RIP={_fmt_addr(t.rip, arch_val)}")
        if t.rsp:
            parts.append(f"RSP={_fmt_addr(t.rsp, arch_val)}")
        if t.suspend_count:
            parts.append(f"suspend={t.suspend_count}")
        print("  ".join(parts))


def cmd_streams(dump: MiniDumpParser, args):
    for s in dump.streams:
        print(f"{s.type_name:<30s}  type={s.stream_type:<4d}  "
              f"size={_fmt_size(s.data_size):>10s}  rva=0x{s.rva:08X}")


def cmd_search(dump: MiniDumpParser, args):
    try:
        pattern = args.pattern.encode("ascii")
    except UnicodeEncodeError:
        parser.error("Pattern must be ASCII for string search")

    print(f"Searching for: {args.pattern!r} ...")
    results = dump.search(pattern)

    if not results:
        print("No matches found.")
        return

    for va, ctx in results[:args.limit or 50]:
        snippet = ctx[:64].decode("ascii", errors="replace").replace("\x00", ".")
        print(f"  {_fmt_addr(va)}  {snippet}")

    if args.limit and len(results) > args.limit:
        print(f"... {len(results) - args.limit} more matches")
    else:
        print(f"{len(results)} matches total")


def cmd_export(dump: MiniDumpParser, args):
    ranges = dump.get_memory_ranges()

    for r in ranges:
        if r.start <= args.address < r.end:
            offset = args.address - r.start
            max_size = r.size - offset
            size = args.size if args.size else max_size
            if size > max_size:
                print(f"Warning: requested {_fmt_size(size)}, only {_fmt_size(max_size)} available")
                size = max_size

            data = dump.read_rva(r.rva + offset, size)
            out_path = Path(args.output)
            out_path.write_bytes(data)
            print(f"Exported {_fmt_size(size)} from VA {_fmt_addr(args.address)}")
            print(f"  to {out_path.absolute()}")
            return

    print(f"Address {_fmt_addr(args.address)} not found in any memory range.")


def main():
    parser = argparse.ArgumentParser(
        prog="minidump-analyzer",
        description="Parse and inspect Windows MiniDump (.dmp) files.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
        Examples:
          minidump-analyzer info crash.dmp
          minidump-analyzer modules -v crash.dmp
          minidump-analyzer memory --min-size 1M crash.dmp
          minidump-analyzer search "key_validation" crash.dmp
          minidump-analyzer export --address 0x7ff80000 --size 4096 --output code.bin crash.dmp
        """),
    )
    parser.add_argument("--version", action="version", version="minidump-analyzer 0.1.0")

    sub = parser.add_subparsers(dest="command", help="Available commands")
    sub.required = True

    # info
    p = sub.add_parser("info", help="Show dump file overview")
    p.add_argument("file", type=Path, help="Path to .dmp file")
    p.set_defaults(func=cmd_info)

    # streams
    p = sub.add_parser("streams", help="List all streams")
    p.add_argument("file", type=Path, help="Path to .dmp file")
    p.set_defaults(func=cmd_streams)

    # modules
    p = sub.add_parser("modules", help="List loaded modules")
    p.add_argument("file", type=Path, help="Path to .dmp file")
    p.add_argument("-v", "--verbose", action="store_true", help="Show size column")
    p.set_defaults(func=cmd_modules)

    # memory
    p = sub.add_parser("memory", help="List memory ranges")
    p.add_argument("file", type=Path, help="Path to .dmp file")
    p.add_argument("-m", "--min-size", type=_parse_size, default=None,
                   help="Only show ranges >= this size (e.g. 1M, 100K)")
    p.add_argument("-n", "--limit", type=int, default=50,
                   help="Max ranges to show (default: 50)")
    p.set_defaults(func=cmd_memory)

    # meminfo
    p = sub.add_parser("meminfo", help="Show detailed memory region info")
    p.add_argument("file", type=Path, help="Path to .dmp file")
    p.add_argument("-m", "--min-size", type=_parse_size, default=None)
    p.add_argument("-n", "--limit", type=int, default=100)
    p.set_defaults(func=cmd_meminfo)

    # threads
    p = sub.add_parser("threads", help="List threads")
    p.add_argument("file", type=Path, help="Path to .dmp file")
    p.set_defaults(func=cmd_threads)

    # search
    p = sub.add_parser("search", help="Search for a string in memory")
    p.add_argument("pattern", type=str, help="ASCII string to search for")
    p.add_argument("file", type=Path, help="Path to .dmp file")
    p.add_argument("-n", "--limit", type=int, default=None,
                   help="Max results to show")
    p.set_defaults(func=cmd_search)

    # export
    p = sub.add_parser("export", help="Export a memory region")
    p.add_argument("file", type=Path, help="Path to .dmp file")
    p.add_argument("-a", "--address", type=_parse_hex, required=True,
                   help="Virtual address to start reading from")
    p.add_argument("-s", "--size", type=_parse_size, default=None,
                   help="Number of bytes to export")
    p.add_argument("-o", "--output", type=str, required=True,
                   help="Output file path")
    p.set_defaults(func=cmd_export)

    args = parser.parse_args()

    if not args.file.exists():
        print(f"Error: file not found: {args.file}")
        sys.exit(1)

    try:
        with MiniDumpParser(args.file) as dump:
            args.func(dump, args)
    except ValueError as e:
        print(f"Error: {e}")
        sys.exit(1)
    except EOFError as e:
        print(f"Error reading dump: {e}")
        sys.exit(1)


def _parse_size(val: str) -> int:
    val = val.strip().upper()
    multipliers = {"K": 1024, "M": 1024**2, "G": 1024**3, "B": 1}
    for suffix, mult in multipliers.items():
        if val.endswith(suffix):
            try:
                return int(float(val[:-1]) * mult)
            except ValueError:
                raise argparse.ArgumentTypeError(f"Invalid size: {val!r}")
    try:
        return int(val)
    except ValueError:
        raise argparse.ArgumentTypeError(f"Invalid size: {val!r}")


def _parse_hex(val: str) -> int:
    return int(val, 16 if val.startswith("0x") or val.startswith("0X") else 0)
