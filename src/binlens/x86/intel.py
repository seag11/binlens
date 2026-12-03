"""Intel-syntax text: lower-case, hex immediates, explicit memory sizes."""

from __future__ import annotations

from binlens.x86.instruction import (
    ImmediateOperand,
    Instruction,
    MemoryOperand,
    Operand,
    RegisterOperand,
    RelativeOperand,
)

_PTR = {8: "byte", 16: "word", 32: "dword", 64: "qword"}

# Listing columns. Up to 8 bytes fit on an instruction's line; longer instructions continue
# on extra lines underneath, as objdump does, so the mnemonic column always lines up.
_BYTES_PER_LINE = 8
_BYTES_WIDTH = 3 * _BYTES_PER_LINE - 1
_MNEMONIC_WIDTH = 5


def format_operand(operand: Operand, insn: Instruction) -> str:
    """One operand of ``insn``, which is needed to resolve branch targets."""
    match operand:
        case RegisterOperand(reg=reg):
            return reg.name
        case ImmediateOperand(value=value):
            return f"{value:#x}"
        case MemoryOperand():
            return _format_memory(operand)
        case RelativeOperand():  # shown as the absolute target, like Capstone and objdump
            return f"{insn.branch_target:#x}"
    raise TypeError(f"not an operand: {operand!r}")


def _operands(insn: Instruction) -> str:
    return ", ".join(format_operand(op, insn) for op in insn.operands)


def _format_memory(op: MemoryOperand) -> str:
    terms = []
    if op.base is not None:
        terms.append(op.base.name)
    if op.index is not None:
        terms.append(op.index.name if op.scale == 1 else f"{op.index.name}*{op.scale}")

    if not terms:  # absolute address
        inner = f"{op.disp & ((1 << op.address_size) - 1):#x}"
    else:
        inner = "+".join(terms)
        if op.disp > 0:
            inner += f"+{op.disp:#x}"
        elif op.disp < 0:
            inner += f"-{-op.disp:#x}"

    address = f"{op.segment}:[{inner}]" if op.segment else f"[{inner}]"
    if op.size is None:  # lea: an address, not a memory access
        return address
    return f"{_PTR[op.size]} ptr {address}"


def format_instruction(insn: Instruction) -> str:
    """``mov rax, qword ptr [rsp+0x8]``"""
    head = " ".join((*insn.prefixes, insn.mnemonic))
    if not insn.operands:
        return head
    return f"{head} {_operands(insn)}"


def format_listing_line(insn: Instruction) -> str:
    """``0x140001000  48 8b 44 24 08           mov   rax, qword ptr [rsp+0x8]``

    RIP-relative operands get their resolved address as a trailing comment. Instructions
    longer than 8 bytes take more than one line: the rest of their bytes follow underneath.
    """
    head = " ".join((*insn.prefixes, insn.mnemonic))
    text = f"{head:<{_MNEMONIC_WIDTH}} {_operands(insn)}"
    line = _columns(insn.address, insn.raw[:_BYTES_PER_LINE].hex(" "), text.rstrip())
    targets = [
        target
        for op in insn.operands
        if isinstance(op, MemoryOperand) and (target := insn.memory_target(op)) is not None
    ]
    if targets:
        line += "  ; " + ", ".join(f"{target:#x}" for target in targets)
    lines = [line]
    for start in range(_BYTES_PER_LINE, insn.length, _BYTES_PER_LINE):
        chunk = insn.raw[start : start + _BYTES_PER_LINE]
        lines.append(f"{insn.address + start:#010x}  {chunk.hex(' ')}")
    return "\n".join(lines)


def format_bad_line(address: int, byte: int, reason: str) -> str:
    """A listing line for a byte that did not decode."""
    return _columns(address, f"{byte:02x}", f"{'(bad)':<{_MNEMONIC_WIDTH}}  ; {reason}")


def _columns(address: int, hex_bytes: str, text: str) -> str:
    return f"{address:#010x}  {hex_bytes:<{_BYTES_WIDTH}}  {text}"
