"""Explicit raw Sampled Values layouts over the native SV field codec."""

import ctypes as C
from enum import IntEnum
from itertools import islice

from openiec61850 import Error, Span


class SampleType(IntEnum):
    I8 = 1
    I16 = 2
    I32 = 3
    I64 = 4
    U8 = 5
    U16 = 6
    U32 = 7
    F32 = 8
    F64 = 9
    QUALITY = 10
    UTC = 11
    U64 = 12
    I24 = 13
    U24 = 14


_WIDTHS = (0, 1, 2, 4, 8, 1, 2, 4, 4, 8, 4, 8, 8, 3, 3)
_SIGNED = frozenset((SampleType.I8, SampleType.I16, SampleType.I24, SampleType.I32, SampleType.I64))
_WORD_MASK = (1 << 64) - 1


class SampleLayout:
    """Encode and decode complete samples in the declared field order.

    Floats and Quality use raw bits. UTC uses one unsigned word with the first
    wire octet in its most significant byte. Signed fields use Python integers.
    """

    def __init__(self, library, fields):
        self._fields = tuple(SampleType(field) for field in islice(fields, 1025))
        if not 1 <= len(self._fields) <= 1024:
            raise ValueError("SV requires 1 to 1024 fields")
        self._library = library
        self._size = sum(_WIDTHS[field] for field in self._fields)
        self._codes = (C.c_uint8 * len(self._fields))(*self._fields)
        self._layout = Span(C.addressof(self._codes), len(self._fields))
        self._encode = self._native("encode", [Span, C.POINTER(C.c_uint64), C.c_size_t, C.c_void_p, C.c_size_t])
        self._decode = self._native("decode", [Span, Span, C.POINTER(C.c_uint64), C.c_size_t])

    def _native(self, operation, arguments):
        name = "openiec61850_sv_sample_" + operation
        try:
            function = getattr(self._library.native, name)
        except AttributeError as error:
            raise NotImplementedError(f"Native library does not export {name}") from error
        function.argtypes = arguments
        function.restype = C.c_int32
        return function

    @property
    def byte_length(self):
        return self._size

    def encode(self, values):
        """Return bytes for all fields. Native range checks apply to each width."""
        count = len(self._fields)
        values = tuple(islice(values, count + 1))
        if len(values) != count:
            raise ValueError("SV value count differs from layout")
        words = (C.c_uint64 * count)()
        for index, (field, value) in enumerate(zip(self._fields, values)):
            if type(value) is not int:
                raise TypeError("SV field values must be integers or raw integer bit patterns")
            low, high = (-(1 << 63), (1 << 63) - 1) if field in _SIGNED else (0, _WORD_MASK)
            if not low <= value <= high:
                raise ValueError("SV field value exceeds the ABI word range")
            words[index] = value & _WORD_MASK
        output = C.create_string_buffer(self._size)
        status = self._encode(self._layout, words, count, output, self._size)
        if status:
            raise Error(status)
        return output.raw

    def decode(self, sample):
        """Return the fields as a tuple, preserving all integer and raw bit values."""
        sample = memoryview(sample)
        if sample.nbytes != self._size:
            raise ValueError("SV sample length differs from layout")
        packet = C.create_string_buffer(sample.tobytes(), self._size)
        count = len(self._fields)
        words = (C.c_uint64 * count)()
        status = self._decode(self._layout, Span(C.addressof(packet), self._size), words, count)
        if status:
            raise Error(status)
        return tuple(C.c_int64(word).value if field in _SIGNED else word
                     for field, word in zip(self._fields, words))
