import struct
import tempfile
import unittest
from pathlib import Path
from src.features.capture_reader_v4 import read_frames, CaptureError
from tools.v4_capture_audit import audit, LOW


def block(kind,body,e='<'):
    n=12+len(body)
    return struct.pack(e+'II',kind,n)+body+struct.pack(e+'I',n)


def ng(times=(1_000_000,2_000_000),e='<',res=6,offset=0):
    sh=block(0x0a0d0d0a,struct.pack(e+'IHHq',0x1a2b3c4d,1,0,-1),e)
    opts=struct.pack(e+'HHB3xHHqHH',9,1,res,14,8,offset,0,0)
    idb=block(1,struct.pack(e+'HHI',1,0,65535)+opts,e)
    packets=b''.join(block(6,struct.pack(e+'IIIII',0,t>>32,t&0xffffffff,3,5)+b'abc\0',e) for t in times)
    return sh+idb+packets


def classic(e='<',nano=False):
    return struct.pack(e+'IHHIIII',0xa1b23c4d if nano else 0xa1b2c3d4,2,4,0,0,65535,1)+struct.pack(e+'IIII',1,0,3,5)+b'abc'+struct.pack(e+'IIII',2,0,3,5)+b'abc'

class ReaderTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'capture.bin'
    def frames(self,data):
        self.path.write_bytes(data)
        return list(read_frames(self.path))
    def test_parity_endianness_and_magic(self):
        expected=self.frames(classic())
        for data in (classic('>'),classic(nano=True),ng(),ng(e='>'),ng((10**9,2*10**9),res=9)):
            self.assertEqual(self.frames(data),expected)
    def test_offset_and_section_reset(self):
        f=self.frames(ng()+ng(e='>',offset=5))
        self.assertEqual([r.number for r in f],[1,2,3,4])
        self.assertEqual([r.section for r in f],[0,0,1,1])
        self.assertEqual(f[2].timestamp_ns,6*10**9)
    def test_prefix(self):
        self.assertEqual(self.frames(ng((1,2)))[:1],self.frames(ng((1,))))
    def test_truncated_tail(self):
        self.path.write_bytes(ng()[:-2])
        it=read_frames(self.path)
        self.assertEqual(next(it).number,1)
        with self.assertRaises(CaptureError): next(it)
        r=audit(self.path)
        self.assertEqual((r['status'],r['frames']),('read_error',1))
    def test_bad_footer(self):
        with self.assertRaises(CaptureError): self.frames(ng()[:-4]+b'\0'*4)
    def test_unsupported_resolution(self):
        with self.assertRaises(CaptureError): self.frames(ng(res=10))
    def test_unsupported_block(self):
        with self.assertRaises(CaptureError): self.frames(ng()+block(3,b'\0'*8))
    def test_audit_counts(self):
        t=LOW//1000
        self.path.write_bytes(ng((t+2_000_000,t,t,1,t+301_000_000)))
        r=audit(self.path)
        self.assertEqual((r['frames'],r['inversions'],r['timestamp_ties'],r['outside_screening_range'],r['truncated_frames'],r['valid_gaps_gt_300s']),(5,2,1,1,5,1))
    def test_unknown_magic(self):
        with self.assertRaises(CaptureError): self.frames(b'xxxx')

if __name__=='__main__': unittest.main()
