import pytest
from hunter_logger.binary_frame import HEADER_SIZE, SessionHeader

def test_pack_and_unpack_roundtrip():
    hdr = SessionHeader(version=1, command_count=42, timestamp_epoch=1796280000)
    raw = hdr.pack()
    assert len(raw) == HEADER_SIZE == 18
    assert raw[:4] == b"HNTR"

    restored = SessionHeader.unpack(raw)
    assert restored == hdr

def test_unpack_rejects_bad_magic_and_truncated_input():
    with pytest.raises(ValueError, match="invalid magic"):
        SessionHeader.unpack(b"BAD!" + b"\x00" * 14)

    with pytest.raises(ValueError, match="truncated"):
        SessionHeader.unpack(b"HNTR\x00\x01")

def test_pack_rejects_integer_overflow():
    bad_hdr = SessionHeader(version=70000, command_count=1, timestamp_epoch=1)
    with pytest.raises(ValueError, match="uint16"):
        bad_hdr.pack()
