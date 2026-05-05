"""Tests for MiniDump parser using a synthetic dump file."""

import struct
import tempfile
from pathlib import Path

import pytest

from minidump_analyzer.parser import (
    MiniDumpParser,
    MINIDUMP_SIGNATURE,
    StreamType,
)


def _build_synthetic_dump() -> bytes:
    """Build a minimal valid MiniDump file for testing.

    Layout:
      [0x000] Header (32 bytes)
      [0x020] Stream directory (3 entries = 36 bytes)
      [0x044] SystemInfo data (56 bytes) -> ends 0x07C
      [0x080] ModuleList data (1 module = 112 bytes) -> ends 0x0F0
      [0x110] Module name UTF-16 string (18 bytes) -> ends 0x122
      [0x130] Memory64List data (2 ranges = 48 bytes) -> ends 0x160
    """
    buf = bytearray()

    # -- Header (0x00) --
    buf.extend(struct.pack(
        "<I I I I I I Q",
        MINIDUMP_SIGNATURE,  # signature
        0xA793,              # version
        3,                   # number of streams
        0x20,                # stream directory RVA
        0,                   # checksum
        0,                   # timestamp
        0,                   # flags
    ))
    assert len(buf) == 32

    # -- Stream directory (0x20) --
    NAMES_OFFSET = 0x110
    MEM_OFFSET = 0x130

    # SystemInfo: type=7, size=56, rva=0x44
    buf.extend(struct.pack("<I I I", StreamType.SYSTEM_INFO, 56, 0x44))
    # ModuleList: type=4, size=112, rva=0x80
    buf.extend(struct.pack("<I I I", StreamType.MODULE_LIST, 112, 0x80))
    # Memory64List: type=9, size=48, rva=MEM_OFFSET
    buf.extend(struct.pack("<I I I", StreamType.MEMORY_64_LIST, 48, MEM_OFFSET))

    # Pad to 0x44
    while len(buf) < 0x44:
        buf.append(0)

    # -- SystemInfo (0x44) --
    # AMD64: arch=9, level=6, rev=0, num_cpu=8, prod=1
    # version 10.0.19041, platform=2(NT)
    si = struct.pack(
        "<H H H B B B B I I I I I H Q",
        9,     # ProcessorArchitecture = AMD64
        6,     # ProcessorLevel
        0,     # ProcessorRevision
        8,     # NumberOfProcessors  (in the reserved byte slot)
        1,     # ProductType
        0, 0,  # reserved
        10,    # MajorVersion
        0,     # MinorVersion
        19041, # BuildNumber
        2,     # PlatformId = NT
        0,     # CSDVersionRva
        0,     # SuiteMask
        0,     # Reserved2
    )
    si += b"\x00" * (56 - len(si))
    buf.extend(si)
    assert len(buf) == 0x7C

    # Pad to 0x80
    while len(buf) < 0x80:
        buf.append(0)

    # -- ModuleList (0x80) --
    # num_modules = 1
    mod = struct.pack("<I", 1)
    # MINIDUMP_MODULE: BaseOfImage, SizeOfImage, CheckSum, TimeDateStamp, ModuleNameRva
    mod += struct.pack(
        "<Q I I I I",
        0x140000000,     # BaseOfImage
        0x100000,        # SizeOfImage
        0,               # CheckSum
        0,               # TimeDateStamp
        NAMES_OFFSET,   # ModuleNameRva
    )
    mod += b"\x00" * 52  # VS_FIXEDFILEINFO
    mod += b"\x00" * 8   # CvRecord (size + rva)
    mod += b"\x00" * 8   # MiscRecord (size + rva)
    mod += b"\x00" * 16  # Reserved0 + Reserved1
    assert len(mod) == 112, f"ModuleList size is {len(mod)}, expected 112"
    buf.extend(mod)

    # Pad to NAMES_OFFSET
    while len(buf) < NAMES_OFFSET:
        buf.append(0)

    # -- Module name --
    name = "test.dll".encode("utf-16-le") + b"\x00\x00"
    buf.extend(name)

    # Pad to MEM_OFFSET
    while len(buf) < MEM_OFFSET:
        buf.append(0)

    # -- Memory64List (0x130) --
    buf.extend(struct.pack("<Q Q", 2, MEM_OFFSET + 48))  # num_ranges=2, base_rva
    # Range 0: VA=0x140000000, size=0x1000
    buf.extend(struct.pack("<Q Q", 0x140000000, 0x1000))
    # Range 1: VA=0x7FFE0000, size=0x2000
    buf.extend(struct.pack("<Q Q", 0x7FFE0000, 0x2000))

    return bytes(buf)


class TestMiniDumpParser:
    _tmp = None
    dump_path = None

    @classmethod
    def setup_class(cls):
        cls._tmp = tempfile.NamedTemporaryFile(suffix=".dmp", delete=False)
        cls._tmp.write(_build_synthetic_dump())
        cls._tmp.close()
        cls.dump_path = Path(cls._tmp.name)

    @classmethod
    def teardown_class(cls):
        if cls.dump_path:
            cls.dump_path.unlink(missing_ok=True)

    def test_header(self):
        with MiniDumpParser(self.dump_path) as dump:
            h = dump.header
            assert h.signature == MINIDUMP_SIGNATURE
            assert h.number_of_streams == 3

    def test_streams(self):
        with MiniDumpParser(self.dump_path) as dump:
            streams = dump.streams
            assert len(streams) == 3
            types = {s.stream_type for s in streams}
            assert StreamType.SYSTEM_INFO in types
            assert StreamType.MODULE_LIST in types
            assert StreamType.MEMORY_64_LIST in types

    def test_has_stream(self):
        with MiniDumpParser(self.dump_path) as dump:
            assert dump.has_stream(StreamType.SYSTEM_INFO)
            assert dump.has_stream(StreamType.MODULE_LIST)
            assert not dump.has_stream(StreamType.HANDLE_DATA)

    def test_get_system_info(self):
        with MiniDumpParser(self.dump_path) as dump:
            si = dump.get_system_info()
            assert si is not None
            assert si.processor_architecture == 9  # AMD64
            assert si.major_version == 10
            assert si.build_number == 19041
            assert si.platform_id == 2  # NT
            assert "AMD64" in si.arch_name
            assert "NT" in si.platform_name

    def test_get_modules(self):
        with MiniDumpParser(self.dump_path) as dump:
            mods = dump.get_modules()
            assert len(mods) == 1
            assert mods[0].module_name == "test.dll"
            assert mods[0].base_of_image == 0x140000000
            assert mods[0].size_of_image == 0x100000

    def test_get_memory_ranges(self):
        with MiniDumpParser(self.dump_path) as dump:
            ranges = dump.get_memory_ranges()
            assert len(ranges) == 2
            assert ranges[0].start == 0x140000000
            assert ranges[0].size == 0x1000
            assert ranges[1].start == 0x7FFE0000
            assert ranges[1].size == 0x2000

    def test_invalid_signature(self):
        with tempfile.NamedTemporaryFile(suffix=".dmp", delete=False) as f:
            f.write(b"NOT A DUMP\x00" * 4)
            bad_path = Path(f.name)
        try:
            with pytest.raises(ValueError, match="Invalid MiniDump signature"):
                MiniDumpParser(bad_path).open()
        finally:
            bad_path.unlink(missing_ok=True)

    def test_context_manager(self):
        with MiniDumpParser(self.dump_path) as dump:
            assert dump.header is not None
            assert dump._file is not None
        assert dump._file is None
