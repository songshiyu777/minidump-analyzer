"""Windows MiniDump parser — reads .dmp files on any platform (no Windows API needed)."""

import struct
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import BinaryIO, Dict, List, Optional, Tuple, Union


MINIDUMP_SIGNATURE = 0x504D444D  # 'MDMP' LE


class StreamType(IntEnum):
    UNUSED = 0
    THREAD_LIST = 3
    MODULE_LIST = 4
    MEMORY_LIST = 5
    EXCEPTION = 6
    SYSTEM_INFO = 7
    MEMORY_64_LIST = 9
    COMMENT_A = 10
    COMMENT_W = 11
    HANDLE_DATA = 12
    FUNCTION_TABLE = 13
    UNLOADED_MODULE = 14
    MISC_INFO = 15
    MEMORY_INFO_LIST = 16
    THREAD_INFO_LIST = 17


ARCH_NAMES: Dict[int, str] = {
    0: "x86",
    5: "ARM",
    6: "IA-64",
    9: "AMD64 (x86_64)",
    12: "ARM64",
    0xFFFF: "Unknown",
}

PLATFORM_NAMES: Dict[int, str] = {
    1: "Windows 9x",
    2: "Windows NT",
    3: "Windows CE",
}

PAGE_PROTECTION: Dict[int, str] = {
    0x01: "NOACCESS",
    0x02: "READONLY",
    0x04: "READWRITE",
    0x08: "WRITECOPY",
    0x10: "EXECUTE",
    0x20: "EXECUTE_READ",
    0x40: "EXECUTE_READWRITE",
    0x80: "EXECUTE_WRITECOPY",
}

MEM_STATE: Dict[int, str] = {
    0x1000: "COMMIT",
    0x10000: "FREE",
    0x2000: "RESERVE",
}

MEM_TYPE: Dict[int, str] = {
    0x1000000: "IMAGE",
    0x40000: "MAPPED",
    0x20000: "PRIVATE",
}


@dataclass
class DumpHeader:
    signature: int
    version: int
    number_of_streams: int
    stream_directory_rva: int
    checksum: int
    time_date_stamp: int
    flags: int


@dataclass
class StreamEntry:
    stream_type: int
    data_size: int
    rva: int

    @property
    def type_name(self) -> str:
        try:
            return StreamType(self.stream_type).name
        except ValueError:
            return f"UNKNOWN({self.stream_type})"


@dataclass
class SystemInfo:
    processor_architecture: int
    processor_level: int
    processor_revision: int
    number_of_processors: int
    product_type: int
    major_version: int
    minor_version: int
    build_number: int
    platform_id: int
    csd_version: str = ""
    vendor_id: str = ""

    @property
    def arch_name(self) -> str:
        return ARCH_NAMES.get(self.processor_architecture,
                              f"Unknown({self.processor_architecture})")

    @property
    def os_version(self) -> str:
        return f"{self.major_version}.{self.minor_version}.{self.build_number}"

    @property
    def platform_name(self) -> str:
        return PLATFORM_NAMES.get(self.platform_id, f"Unknown({self.platform_id})")


@dataclass
class Module:
    base_of_image: int
    size_of_image: int
    checksum: int
    time_date_stamp: int
    module_name: str
    version_info: Optional[Tuple[int, ...]] = None

    @property
    def end_address(self) -> int:
        return self.base_of_image + self.size_of_image


@dataclass
class MemoryRange:
    start: int
    size: int
    rva: int = 0

    @property
    def end(self) -> int:
        return self.start + self.size


@dataclass
class MemoryInfo:
    base_address: int
    allocation_base: int
    allocation_protect: int
    region_size: int
    state: int
    protect: int
    mem_type: int

    @property
    def protect_name(self) -> str:
        return PAGE_PROTECTION.get(self.protect, f"0x{self.protect:02X}")

    @property
    def state_name(self) -> str:
        return MEM_STATE.get(self.state, f"0x{self.state:04X}")

    @property
    def type_name(self) -> str:
        return MEM_TYPE.get(self.mem_type, f"0x{self.mem_type:06X}")


@dataclass
class Thread:
    thread_id: int
    suspend_count: int
    priority_class: int
    priority: int
    rip: int = 0
    rsp: int = 0
    rbp: int = 0


class MiniDumpParser:
    """Parser for Windows MiniDump (.dmp) files.

    Usage:
        with MiniDumpParser("crash.dmp") as dump:
            print(dump.header)
            for mod in dump.get_modules():
                print(f"{mod.base_of_image:016X}  {mod.module_name}")
            for r in dump.get_memory_ranges():
                print(f"{r.start:016X}-{r.end:016X}  {r.size:>10,d}")
    """

    def __init__(self, path: Union[str, Path]):
        self.path = Path(path)
        self._file: Optional[BinaryIO] = None
        self.header: Optional[DumpHeader] = None
        self._streams: Dict[int, StreamEntry] = {}
        self._stream_list: List[StreamEntry] = []

    def __enter__(self):
        self.open()
        return self

    def __exit__(self, *args):
        self.close()

    def open(self):
        self._file = open(self.path, "rb")
        self._parse_header()
        self._parse_streams()

    def close(self):
        if self._file:
            self._file.close()
            self._file = None

    def _read(self, offset: int, size: int) -> bytes:
        self._file.seek(offset)
        data = self._file.read(size)
        if len(data) < size:
            raise EOFError(
                f"Short read at offset 0x{offset:X}: "
                f"expected {size} bytes, got {len(data)}"
            )
        return data

    def _read_cstr(self, offset: int, maxlen: int = 512) -> str:
        self._file.seek(offset)
        raw = self._file.read(maxlen)
        end = raw.find(b"\x00")
        if end == -1:
            return raw.decode("ascii", errors="replace")
        return raw[:end].decode("ascii", errors="replace")

    def _read_wstr(self, offset: int, maxlen: int = 512) -> str:
        self._file.seek(offset)
        raw = self._file.read(maxlen * 2)
        end = raw.find(b"\x00\x00")
        if end == -1:
            return raw.decode("utf-16-le", errors="replace")
        # Align to UTF-16 code unit boundary: if the first \x00 is the
        # high byte of the preceding character, skip it to the real
        # terminator.
        if end % 2 != 0:
            end += 1
        return raw[:end].decode("utf-16-le", errors="replace")

    def _parse_header(self):
        data = self._read(0, 32)
        sig = struct.unpack_from("<I", data, 0)[0]
        if sig != MINIDUMP_SIGNATURE:
            raise ValueError(
                f"Invalid MiniDump signature: 0x{sig:08X}. "
                f"Expected 0x{MINIDUMP_SIGNATURE:08X} ('MDMP')."
            )

        ver, nstreams, sdir_rva, csum = struct.unpack_from("<IIII", data, 4)
        ts = struct.unpack_from("<I", data, 20)[0]
        flags = struct.unpack_from("<Q", data, 24)[0]

        self.header = DumpHeader(
            signature=sig,
            version=ver,
            number_of_streams=nstreams,
            stream_directory_rva=sdir_rva,
            checksum=csum,
            time_date_stamp=ts,
            flags=flags,
        )

    def _parse_streams(self):
        h = self.header
        offset = h.stream_directory_rva
        self._stream_list = []
        self._streams = {}

        for _ in range(h.number_of_streams):
            data = self._read(offset, 12)
            stype, size, rva = struct.unpack("<III", data)
            entry = StreamEntry(stream_type=stype, data_size=size, rva=rva)
            self._stream_list.append(entry)
            self._streams[stype] = entry
            offset += 12

    def has_stream(self, stream_type: int) -> bool:
        return stream_type in self._streams

    def get_stream(self, stream_type: int) -> Optional[StreamEntry]:
        return self._streams.get(stream_type)

    @property
    def streams(self) -> List[StreamEntry]:
        return list(self._stream_list)

    def read_stream(self, stream_type: int) -> bytes:
        entry = self._streams.get(stream_type)
        if entry is None:
            names = [StreamType(s).name for s in self._streams if s in StreamType.__members__.values()]
            raise KeyError(
                f"Stream {StreamType(stream_type).name} ({stream_type}) "
                f"not found. Available: {names}"
            )
        return self._read(entry.rva, entry.data_size)

    def get_system_info(self) -> Optional[SystemInfo]:
        entry = self.get_stream(StreamType.SYSTEM_INFO)
        if entry is None:
            return None
        data = self._read(entry.rva, entry.data_size)

        arch = struct.unpack_from("<H", data, 0)[0]

        if arch == 0:  # x86 system info is shorter
            cpu = struct.unpack_from("<HHH BBBBB IIII I H H", data, 0)
            (
                proc_arch, proc_level, proc_rev,
                num_cpus, product_type,
                maj8, min8, bld8,  # packed as bytes in older format
                maj, minor, build, plat_id,
                _csd_rva, _suite, _reserved,
            ) = cpu[:15]
            csd = ""
        else:
            (
                proc_arch, proc_level, proc_rev,
                _res0, product_type, _res1, _res2,
                maj, minor, build, plat_id,
                csd_rva, _suite, _res3,
            ) = struct.unpack_from("<HHH B B B B IIII I H Q", data, 0)
            proc_arch = proc_arch
            num_cpus = _res0  # approximate
            csd = self._read_wstr(csd_rva) if csd_rva else ""

        vendor = ""
        if arch == 9 or arch == 12:  # AMD64 or ARM64
            off = struct.calcsize("<HHHBBBBIIIIIHQ")
            cpu_data = data[off:off + 48]
            v0, v1, v2 = struct.unpack_from("<III", cpu_data, 0)
            vendor = f"{v0:08X}{v1:08X}{v2:08X}"

        return SystemInfo(
            processor_architecture=proc_arch,
            processor_level=proc_level,
            processor_revision=proc_rev,
            number_of_processors=num_cpus,
            product_type=product_type,
            major_version=maj,
            minor_version=minor,
            build_number=build,
            platform_id=plat_id,
            csd_version=csd,
            vendor_id=vendor,
        )

    def get_modules(self) -> List[Module]:
        data = self.read_stream(StreamType.MODULE_LIST)
        num_modules = struct.unpack_from("<I", data, 0)[0]
        modules = []
        off = 4

        for _ in range(num_modules):
            (
                base, size, csum, ts, name_rva,
            ) = struct.unpack_from("<Q III I", data, off)
            off += 24

            # VS_FIXEDFILEINFO: 4 dwSignature + 4 dwStrucVersion +
            #   4*4 version fields + 4*4 other = 52 bytes
            off += 52

            # CvRecord: 4 size + 4 rva
            off += 8

            # MiscRecord: 4 size + 4 rva
            off += 8

            # Reserved0 + Reserved1
            off += 16

            name = self._read_wstr(name_rva)
            modules.append(Module(
                base_of_image=base,
                size_of_image=size,
                checksum=csum,
                time_date_stamp=ts,
                module_name=name,
            ))

        return modules

    def get_memory_ranges(self) -> List[MemoryRange]:
        if self.has_stream(StreamType.MEMORY_64_LIST):
            return self._get_memory64_ranges()
        if self.has_stream(StreamType.MEMORY_LIST):
            return self._get_memory32_ranges()
        return []

    def _get_memory64_ranges(self) -> List[MemoryRange]:
        data = self.read_stream(StreamType.MEMORY_64_LIST)
        num_ranges = struct.unpack_from("<Q", data, 0)[0]
        base_rva = struct.unpack_from("<Q", data, 8)[0]
        off = 16
        ranges = []
        cumulative_offset = 0

        for _ in range(num_ranges):
            start, size = struct.unpack_from("<Q Q", data, off)
            rva = base_rva + cumulative_offset
            ranges.append(MemoryRange(start=start, size=size, rva=rva))
            cumulative_offset += size
            off += 16

        return ranges

    def _get_memory32_ranges(self) -> List[MemoryRange]:
        data = self.read_stream(StreamType.MEMORY_LIST)
        num_ranges = struct.unpack_from("<I", data, 0)[0]
        off = 4
        ranges = []

        for _ in range(num_ranges):
            start = struct.unpack_from("<Q", data, off)[0]
            mem_size, mem_rva = struct.unpack_from("<I I", data, off + 8)
            ranges.append(MemoryRange(start=start, size=mem_size, rva=mem_rva))
            off += 16

        return ranges

    def get_memory_info(self) -> List[MemoryInfo]:
        if not self.has_stream(StreamType.MEMORY_INFO_LIST):
            return []
        data = self.read_stream(StreamType.MEMORY_INFO_LIST)
        hdr_size = struct.unpack_from("<I", data, 0)[0]
        entry_size = struct.unpack_from("<I", data, 4)[0]
        num_entries = struct.unpack_from("<I", data, 8)[0]
        off = hdr_size
        results = []

        for _ in range(num_entries):
            (
                base, alloc_base, alloc_prot, _align1,
                region_size, state, protect, mem_type, _align2,
            ) = struct.unpack_from("<Q Q I I Q I I I I", data, off)
            off += entry_size
            results.append(MemoryInfo(
                base_address=base,
                allocation_base=alloc_base,
                allocation_protect=alloc_prot,
                region_size=region_size,
                state=state,
                protect=protect,
                mem_type=mem_type,
            ))

        return results

    def get_threads(self) -> List[Thread]:
        if not self.has_stream(StreamType.THREAD_LIST):
            return []
        data = self.read_stream(StreamType.THREAD_LIST)
        num_threads = struct.unpack_from("<I", data, 0)[0]
        threads = []
        off = 4

        for _ in range(num_threads):
            tid, sc, pc, p, ctx_rva = struct.unpack_from("<I I I I I", data, off)
            off += 20
            ctx_size = struct.unpack_from("<I", data, off)[0]
            off += 4 + 4  # size + padding

            rip = rsp = rbp = 0
            if ctx_rva and ctx_size >= 3000:
                ctx = self._read(ctx_rva, min(ctx_size, 4000))
                if ctx[0:2] == b"\x00\x10":  # AMD64 context
                    rip = struct.unpack_from("<Q", ctx, 0xF8)[0]
                    rsp = struct.unpack_from("<Q", ctx, 0x98)[0]
                    rbp = struct.unpack_from("<Q", ctx, 0xA0)[0]

            threads.append(Thread(
                thread_id=tid,
                suspend_count=sc,
                priority_class=pc,
                priority=p,
                rip=rip,
                rsp=rsp,
                rbp=rbp,
            ))

        return threads

    def read_rva(self, rva: int, size: int) -> bytes:
        return self._read(rva, size)

    def read_va(self, va: int, size: int) -> Optional[bytes]:
        for r in self.get_memory_ranges():
            if r.start <= va < r.end:
                offset = va - r.start
                actual = min(size, r.size - offset)
                return self._read(r.rva + offset, actual)
        return None

    def search(
        self, pattern: Union[str, bytes], min_length: int = 4
    ) -> List[Tuple[int, bytes]]:
        if isinstance(pattern, str):
            pattern = pattern.encode("ascii")
        if len(pattern) < min_length:
            raise ValueError(f"Pattern must be at least {min_length} bytes")

        results = []
        for mem in self.get_memory_ranges():
            if mem.size > 200 * 1024 * 1024:  # skip huge ranges
                continue
            try:
                data = self._read(mem.rva, mem.size)
                pos = 0
                while True:
                    idx = data.find(pattern, pos)
                    if idx == -1:
                        break
                    results.append((mem.start + idx, data[idx:idx + len(pattern) + 16]))
                    pos = idx + 1
            except EOFError:
                continue

        return results
