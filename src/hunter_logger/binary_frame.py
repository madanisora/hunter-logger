from dataclasses import dataclass
import struct

# Format header biner 18 byte (Big-Endian):
# 4s: Magic bytes ("HNTR") | H: Version (uint16) | I: Command count (uint32) | Q: Timestamp epoch (uint64)
HEADER_FORMAT = ">4sHIQ"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)
MAGIC_BYTES = b"HNTR"


@dataclass(frozen=True)
class SessionHeader:
    version: int
    command_count: int
    timestamp_epoch: int

    def pack(self) -> bytes:
        """Mengemas metadata header menjadi tepat 18 byte big-endian."""
        if not (0 <= self.version <= 0xFFFF):
            raise ValueError("version out of uint16 range")
        if not (0 <= self.command_count <= 0xFFFFFFFF):
            raise ValueError("command_count out of uint32 range")
        if not (0 <= self.timestamp_epoch <= 0xFFFFFFFFFFFFFFFF):
            raise ValueError("timestamp_epoch out of uint64 range")
        return struct.pack(
            HEADER_FORMAT,
            MAGIC_BYTES,
            self.version,
            self.command_count,
            self.timestamp_epoch,
        )

    @classmethod
    def unpack(cls, raw: bytes) -> "SessionHeader":
        """Membongkar 18 byte mentah menjadi objek SessionHeader dengan validasi magic bytes."""
        if len(raw) < HEADER_SIZE:
            raise ValueError(f"truncated header: expected {HEADER_SIZE} bytes, got {len(raw)}")
        magic, version, command_count, timestamp_epoch = struct.unpack(
            HEADER_FORMAT, raw[:HEADER_SIZE]
        )
        if magic != MAGIC_BYTES:
            raise ValueError(f"invalid magic bytes: {magic!r}")
        return cls(
            version=version,
            command_count=command_count,
            timestamp_epoch=timestamp_epoch,
        )
