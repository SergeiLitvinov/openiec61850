import ctypes as C
from concurrent.futures import ThreadPoolExecutor
import gc
import itertools
import os
import unittest

from openiec61850 import Error, Library, Span
from openiec61850_sv import SampleLayout, SampleType as T


class NativeSampleLayout(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = Library(os.environ["OPENIEC61850_LIBRARY"])

    def test_span_abi_layout(self):
        self.assertEqual(C.sizeof(Span), 2 * C.sizeof(C.c_size_t))
        self.assertEqual(C.alignment(Span), C.alignment(C.c_size_t))
        self.assertEqual(Span.data.offset, 0)
        self.assertEqual(Span.length.offset, C.sizeof(C.c_size_t))

    def test_mixed_widths_round_trip_exact_wire(self):
        layout = SampleLayout(self.library, [
            T.I8, T.I16, T.I24, T.I32, T.I64, T.U8, T.U16, T.U24, T.U32, T.U64,
            T.F32, T.F64, T.QUALITY, T.UTC,
        ])
        values = (-128, -32768, -8388608, -(1 << 31), -(1 << 63),
                  0xff, 0xffff, 0xffffff, 0xffffffff, (1 << 64) - 1,
                  0x7fc01234, 0x7ff8000012345678, 0xff008000, 0x0102030405060708)
        expected = bytes.fromhex(
            "80 8000 800000 80000000 8000000000000000 "
            "ff ffff ffffff ffffffff ffffffffffffffff "
            "7fc01234 7ff8000012345678 ff008000 0102030405060708"
        )
        self.assertEqual(layout.byte_length, len(expected))
        self.assertEqual(layout.encode(values), expected)
        self.assertEqual(layout.decode(memoryview(expected)), values)

    def test_maximum_layout_capacity(self):
        layout = SampleLayout(self.library, itertools.repeat(T.U64, 1024))
        values = (0x0102030405060708,) * 1024
        expected = bytes.fromhex("0102030405060708") * 1024
        self.assertEqual(layout.byte_length, 8192)
        self.assertEqual(layout.encode(values), expected)
        self.assertEqual(layout.decode(expected), values)

    def test_validation_does_not_truncate_or_wrap(self):
        layout = SampleLayout(self.library, [T.I24, T.U24])
        for values in ((-8_388_609, 0), (8_388_608, 0), (0, 16_777_216)):
            with self.assertRaises(Error):
                layout.encode(values)
        for values in ((0, -1), (0, 1 << 64), (0,), itertools.repeat(0)):
            with self.assertRaises(ValueError):
                layout.encode(values)
        with self.assertRaises(TypeError):
            layout.encode((0, 1.5))
        with self.assertRaises(ValueError):
            layout.decode(bytes(5))
        with self.assertRaises(ValueError):
            SampleLayout(self.library, itertools.repeat(T.I8))
        self.assertEqual(layout.decode(layout.encode((-1, 0))), (-1, 0))

    def test_shared_layout_survives_concurrent_calls_and_collection(self):
        fields = [T.I24, T.U64, T.QUALITY]
        layout = SampleLayout(Library(os.environ["OPENIEC61850_LIBRARY"]), iter(fields))
        fields.clear()

        def round_trip(index):
            if index % 16 == 0:
                gc.collect()
            values = (-index, (1 << 64) - 1 - index, 0x80000000 | index)
            expected = (values[0].to_bytes(3, "big", signed=True)
                        + values[1].to_bytes(8, "big")
                        + values[2].to_bytes(4, "big"))
            self.assertEqual(layout.encode(values), expected)
            self.assertEqual(layout.decode(expected), values)

        with ThreadPoolExecutor(max_workers=4) as workers:
            list(workers.map(round_trip, range(128)))
