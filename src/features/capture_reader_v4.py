"""Streaming capture framing reader, V4 initial supported subset."""
from dataclasses import dataclass
from pathlib import Path
import struct

MAX_BLOCK = 16 * 1024 * 1024
SHB = b'\x0a\x0d\x0d\x0a'
PCAP = {b'\xd4\xc3\xb2\xa1': ('<', 1000), b'\xa1\xb2\xc3\xd4': ('>', 1000),
        b'\x4d\x3c\xb2\xa1': ('<', 1), b'\xa1\xb2\x3c\x4d': ('>', 1)}

class CaptureError(ValueError):
    """Malformed or unsupported capture framing."""

@dataclass(frozen=True, slots=True)
class Frame:
    number: int
    timestamp_ns: int
    captured_length: int
    original_length: int
    link_type: int
    section: int
    interface: int
    data: bytes


def _read(f, n):
    if n < 0 or n > MAX_BLOCK:
        raise CaptureError(f'Invalid/unsupported read length {n} at {f.tell()}')
    b = f.read(n)
    if len(b) != n:
        raise CaptureError(f'Truncated record at offset {f.tell()} (expected {n}, got {len(b)})')
    return b


def _options(data, endian):
    pos = 0
    while pos < len(data):
        if len(data) - pos < 4:
            raise CaptureError('Truncated option header')
        code, size = struct.unpack_from(endian+'HH', data, pos)
        pos += 4
        if code == 0:
            if size != 0 or any(data[pos:]):
                raise CaptureError('Invalid end-of-options')
            return
        padded = (size + 3) & ~3
        if pos+padded > len(data):
            raise CaptureError('Truncated option value')
        yield code, data[pos:pos+size]
        pos += padded


def _classic(f, magic):
    endian, factor = PCAP[magic]
    major, minor, _, _, snap, link = struct.unpack(endian+'HHIIII', _read(f,20))
    if (major,minor) != (2,4) or not snap:
        raise CaptureError('Unsupported classic PCAP version/snaplen')
    if link >> 16:
        raise CaptureError('Classic PCAP link-type additional information not supported')
    number = 0
    while (head := f.read(16)):
        if len(head) != 16:
            raise CaptureError('Truncated classic PCAP record header')
        sec, sub, cap, orig = struct.unpack(endian+'IIII', head)
        if sub >= 1_000_000_000//factor or cap > snap:
            raise CaptureError('Invalid classic PCAP timestamp fraction or snaplen')
        payload = _read(f, cap)
        number += 1
        yield Frame(number, sec*1_000_000_000 + sub*factor, cap, orig, link, 0, 0, payload)


def _ng(f, magic):
    endian = None
    interfaces = []
    number = 0
    section = -1
    while magic:
        if len(magic) != 4:
            raise CaptureError('Truncated block type')
        length_raw = _read(f,4)
        if magic == SHB:
            bom = _read(f,4)
            endian = {b'\x4d\x3c\x2b\x1a':'<', b'\x1a\x2b\x3c\x4d':'>'}.get(bom)
            if endian is None:
                raise CaptureError('Invalid section byte order magic')
            length = struct.unpack(endian+'I',length_raw)[0]
            if length < 28 or length % 4 or length > MAX_BLOCK:
                raise CaptureError('Invalid/unsupported section block length')
            rest = _read(f,length-12)
            if struct.unpack_from(endian+'I',rest,len(rest)-4)[0] != length:
                raise CaptureError('Section block length mismatch')
            if struct.unpack_from(endian+'HH',rest) != (1,0):
                raise CaptureError('Unsupported PCAPNG version')
            interfaces = []
            section += 1
        else:
            if endian is None:
                raise CaptureError('Missing section header')
            kind = struct.unpack(endian+'I',magic)[0]
            length = struct.unpack(endian+'I',length_raw)[0]
            if length < 12 or length % 4 or length > MAX_BLOCK:
                raise CaptureError(f'Invalid/unsupported block length {length}')
            rest = _read(f,length-8)
            if struct.unpack_from(endian+'I',rest,len(rest)-4)[0] != length:
                raise CaptureError(f'Block length mismatch at {f.tell()}')
            body = memoryview(rest)[:-4]
            if kind == 1:
                if len(body) < 8:
                    raise CaptureError('Truncated interface description')
                link, _, snap = struct.unpack_from(endian+'HHI',body)
                factor, offset = 1000, 0
                seen = set()
                for code, value in _options(body[8:], endian):
                    if code in (9,14):
                        if code in seen:
                            raise CaptureError('Repeated timestamp option')
                        seen.add(code)
                    if code == 9:
                        if len(value) != 1 or value[0] > 9:
                            raise CaptureError('Unsupported timestamp resolution (decimal <=9 only)')
                        factor = 10**(9-value[0])
                    elif code == 14:
                        if len(value) != 8:
                            raise CaptureError('Invalid timestamp offset')
                        offset = struct.unpack(endian+'q',value)[0]*1_000_000_000
                interfaces.append((link,snap,factor,offset))
            elif kind == 6:
                if len(body) < 20:
                    raise CaptureError('Truncated enhanced packet header')
                iid, hi, lo, cap, orig = struct.unpack_from(endian+'IIIII',body)
                if iid >= len(interfaces):
                    raise CaptureError('Unknown packet interface')
                link,snap,factor,offset = interfaces[iid]
                if (snap and cap > snap) or 20+((cap+3)&~3) > len(body):
                    raise CaptureError('Invalid captured packet length')
                number += 1
                yield Frame(number, ((hi<<32)|lo)*factor+offset,cap,orig,link,section,iid,bytes(body[20:20+cap]))
            elif kind in (2,3):
                raise CaptureError(f'Unsupported legacy/simple packet block type {kind}')
            elif kind not in (4,5,10,0x00000bad,0x40000bad):
                raise CaptureError(f'Unsupported block type {kind:#x}')
        magic = f.read(4)


def read_frames(path):
    """Yield complete frames in file order; no filtering or timestamp repair."""
    with Path(path).open('rb', buffering=1024*1024) as f:
        magic = _read(f,4)
        if magic in PCAP:
            yield from _classic(f,magic)
        elif magic == SHB:
            yield from _ng(f,magic)
        else:
            raise CaptureError('Unknown capture magic')
