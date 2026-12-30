"""x86-64 instruction decoder, 64-bit mode only.

Decodes one instruction at a time. An instruction is laid out as::

    [legacy prefixes] [REX] opcode [ModRM [SIB] [displacement]] [immediate]

Only the opcodes in :mod:`binlens.x86.opcodes` are decoded; anything else raises
:class:`UnsupportedInstruction` instead of being guessed at.

Out of scope: SSE/AVX (VEX/EVEX), x87, and 16-bit and 32-bit modes.
"""

from __future__ import annotations

from binlens.x86.errors import InvalidInstruction, TruncatedInstruction, UnsupportedInstruction
from binlens.x86.instruction import (
    ImmediateOperand,
    Instruction,
    MemoryOperand,
    Operand,
    RegisterOperand,
    RelativeOperand,
)
from binlens.x86.opcodes import GROUPS, ONE_BYTE, TWO_BYTE, TWO_BYTE_GROUPS, OpSpec
from binlens.x86.registers import EIP, GPR8, RIP, Register, gpr

MAX_LENGTH = 15

# In 64-bit mode only FS and GS are real segment overrides. The other four are null prefixes
# (AMD64 manual vol. 3, 1.2.4): they change nothing, and don't cancel an FS or GS before them.
_SEGMENT_PREFIXES = {0x64: "fs", 0x65: "gs"}
_NULL_PREFIXES = {0x26, 0x2E, 0x36, 0x3E}  # ES, CS, SS, DS

_REX_W, _REX_R, _REX_X, _REX_B = 8, 4, 2, 1

Bytes = bytes | bytearray | memoryview


class _Reader:
    """Cursor over one instruction, enforcing the input end and the 15-byte limit."""

    __slots__ = ("_data", "_start", "pos")

    def __init__(self, data: Bytes, start: int) -> None:
        self._data = data
        self._start = start
        self.pos = start

    def _take(self, n: int) -> int:
        pos = self.pos
        if pos + n - self._start > MAX_LENGTH:
            raise InvalidInstruction(f"longer than {MAX_LENGTH} bytes", self._start)
        if pos + n > len(self._data):
            raise TruncatedInstruction("input ends mid-instruction", self._start)
        self.pos = pos + n
        return pos

    def u8(self) -> int:
        return self._data[self._take(1)]

    def signed(self, n: int) -> int:
        pos = self._take(n)
        return int.from_bytes(self._data[pos : pos + n], "little", signed=True)

    def unsigned(self, n: int) -> int:
        pos = self._take(n)
        return int.from_bytes(self._data[pos : pos + n], "little")


def decode(data: Bytes, offset: int = 0, address: int = 0) -> Instruction:
    """Decode the instruction starting at ``data[offset]``.

    ``address`` is the virtual address of ``data[offset]``; it sets ``Instruction.address`` and
    so the targets of RIP-relative operands.

    Raises a :class:`~binlens.x86.errors.DecodeError` subclass for input that does not decode.
    Never reads past the end of ``data`` or more than 15 bytes from ``offset``.
    """
    if not 0 <= offset <= len(data):
        raise ValueError(f"offset {offset} is outside a {len(data)}-byte buffer")
    reader = _Reader(data, offset)

    # Legacy prefixes, then REX. Within a prefix group the last one wins. REX only counts
    # directly before the opcode: a legacy prefix after it cancels it.
    opsize_override = addrsize_override = lock = False
    rep: int | None = None
    segment: str | None = None
    rex: int | None = None
    while True:
        byte = reader.u8()
        if 0x40 <= byte <= 0x4F:
            rex = byte
            continue
        if byte == 0x66:
            opsize_override = True
        elif byte == 0x67:
            addrsize_override = True
        elif byte == 0xF0:
            lock = True
        elif byte in (0xF2, 0xF3):
            rep = byte
        elif byte in _SEGMENT_PREFIXES:
            segment = _SEGMENT_PREFIXES[byte]
        elif byte not in _NULL_PREFIXES:
            break
        rex = None
    opcode = byte

    # A 0f escape selects the two-byte tables. From here on `opcode` is the last opcode byte,
    # which is the one that can carry a register number.
    two_byte = opcode == 0x0F
    if two_byte:
        opcode = reader.u8()
        groups, table, name = TWO_BYTE_GROUPS, TWO_BYTE, f"0f {opcode:02x}"
    else:
        groups, table, name = GROUPS, ONE_BYTE, f"{opcode:02x}"

    modrm: int | None = None
    if (group := groups.get(opcode)) is not None:  # ModRM.reg completes the opcode
        modrm = reader.u8()
        reg_field = (modrm >> 3) & 7
        spec = group.get(reg_field)
        if spec is None:
            raise UnsupportedInstruction(f"opcode {name} /{reg_field}", offset)
    else:
        found = table.get(opcode)
        if found is None:
            raise UnsupportedInstruction(f"opcode {name}", offset)
        spec = found
        if spec.has_modrm:
            modrm = reader.u8()

    if rep == 0xF2 or (rep == 0xF3 and not spec.allow_rep):
        raise UnsupportedInstruction(f"{rep:02x} prefix on {spec.mnemonic}", offset)
    if opsize_override and not spec.allow_opsize_override:
        raise UnsupportedInstruction(f"66 prefix on {spec.mnemonic}", offset)

    rex_bits = rex or 0
    has_rex = rex is not None
    if not two_byte and opcode == 0x90 and rex_bits & _REX_B:
        raise UnsupportedInstruction("90 with REX.B (xchg r8, rax)", offset)
    if rex_bits & _REX_W:
        opsize = 64  # REX.W takes priority over 66
    elif opsize_override:
        opsize = 16
    else:
        opsize = 64 if spec.default64 else 32
    addrsize = 32 if addrsize_override else 64

    # ModRM.rm (with SIB and displacement) comes before any immediate in the byte stream,
    # so decode it first whatever its position in the operand list.
    rm_operand: Operand | None = None
    for kind in spec.operands:
        if kind[0] == "E":
            assert modrm is not None
            size = 8 if kind == "Eb" else opsize
            rm_operand = _decode_rm(reader, modrm, rex_bits, has_rex, size, addrsize, segment)
        elif kind == "M":
            assert modrm is not None
            if modrm >> 6 == 3:
                raise InvalidInstruction(f"{spec.mnemonic} with a register operand", offset)
            # Only the address is used, so there is no access size. A segment override has no
            # effect on the result, but it is in the bytes, so keep it visible.
            rm_operand = _decode_rm(reader, modrm, rex_bits, has_rex, None, addrsize, segment)

    operands = tuple(
        _operand(kind, reader, spec, opcode, modrm, rm_operand, rex_bits, has_rex, opsize)
        for kind in spec.operands
    )

    if lock:
        if not spec.lockable:
            raise InvalidInstruction(f"LOCK prefix on {spec.mnemonic}", offset)
        if not isinstance(operands[0], MemoryOperand):
            raise InvalidInstruction(f"LOCK {spec.mnemonic} without a memory destination", offset)

    mnemonic = spec.mnemonic
    if spec.sized_mnemonics:
        mnemonic = spec.sized_mnemonics[{16: 0, 32: 1, 64: 2}[opsize]]
    prefixes = ("lock",) if lock else ("rep",) if rep == 0xF3 else ()
    return Instruction(
        address=address,
        raw=bytes(data[offset : reader.pos]),
        mnemonic=mnemonic,
        operands=operands,
        prefixes=prefixes,
    )


def _operand(
    kind: str,
    reader: _Reader,
    spec: OpSpec,
    opcode: int,
    modrm: int | None,
    rm_operand: Operand | None,
    rex: int,
    has_rex: bool,
    opsize: int,
) -> Operand:
    match kind:
        case "Eb" | "Ev" | "M":
            assert rm_operand is not None
            return rm_operand
        case "Gb" | "Gv":
            assert modrm is not None
            number = ((modrm >> 3) & 7) | (8 if rex & _REX_R else 0)
            return RegisterOperand(gpr(number, 8 if kind == "Gb" else opsize, rex=has_rex))
        case "Zb" | "Zv":
            number = (opcode & 7) | (8 if rex & _REX_B else 0)
            return RegisterOperand(gpr(number, 8 if kind == "Zb" else opsize, rex=has_rex))
        case "AL":
            return RegisterOperand(GPR8[0])
        case "rAX":
            return RegisterOperand(gpr(0, opsize))
        case "Ib":
            return _immediate(reader.signed(1), 8)
        case "sIb":
            return _immediate(reader.signed(1), opsize)
        case "Iw":
            return _immediate(reader.unsigned(2), 16)
        case "Iz":
            return _immediate(reader.signed(2 if opsize == 16 else 4), opsize)
        case "Iv":
            return _immediate(reader.signed(opsize // 8), opsize)
        case "Jb":
            return RelativeOperand(reader.signed(1), 8)
        case "Jz":  # 32 bits: a 16-bit form would need a 66 prefix, which branches reject
            return RelativeOperand(reader.signed(4), 32)
    raise AssertionError(f"{spec.mnemonic}: unknown operand kind {kind!r}")


def _immediate(value: int, size: int) -> ImmediateOperand:
    return ImmediateOperand(value & ((1 << size) - 1), size)


def _decode_rm(
    reader: _Reader,
    modrm: int,
    rex: int,
    has_rex: bool,
    size: int | None,
    addrsize: int,
    segment: str | None,
) -> Operand:
    """The operand named by ModRM.mod/rm, reading any SIB byte and displacement.

    ``size`` is None for an address that is never accessed (lea); then mod must not be 3.
    """
    mod, rm = modrm >> 6, modrm & 7
    b_ext = 8 if rex & _REX_B else 0
    if mod == 3:
        assert size is not None
        return RegisterOperand(gpr(rm | b_ext, size, rex=has_rex))

    # The special cases below test the raw 3-bit fields, before REX.B is applied. That is why
    # r12 needs a SIB byte like rsp, and [r13] needs a displacement like rbp.
    base: Register | None
    index: Register | None = None
    scale = 1
    disp = 0
    if rm == 4:  # a SIB byte follows
        sib = reader.u8()
        index_number = ((sib >> 3) & 7) | (8 if rex & _REX_X else 0)
        if index_number != 4:  # index 100 means "none"; with REX.X it is r12, a real index
            index = gpr(index_number, addrsize)
            scale = 1 << (sib >> 6)
        if sib & 7 == 5 and mod == 0:  # no base register, disp32 instead
            base = None
            disp = reader.signed(4)
        else:
            base = gpr((sib & 7) | b_ext, addrsize)
    elif rm == 5 and mod == 0:  # RIP-relative, disp32
        base = RIP if addrsize == 64 else EIP
        disp = reader.signed(4)
    else:
        base = gpr(rm | b_ext, addrsize)

    if mod == 1:
        disp = reader.signed(1)
    elif mod == 2:
        disp = reader.signed(4)

    return MemoryOperand(
        size=size,
        base=base,
        index=index,
        scale=scale,
        disp=disp,
        segment=segment,
        address_size=addrsize,
    )
