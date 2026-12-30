"""Hand-checked encodings, chosen to hit each ModRM/SIB/REX/prefix rule at least once."""

import pytest

from binlens.x86 import (
    ImmediateOperand,
    InvalidInstruction,
    MemoryOperand,
    RegisterOperand,
    RelativeOperand,
    TruncatedInstruction,
    UnsupportedInstruction,
    decode,
    format_instruction,
)
from binlens.x86.registers import GPR64, RIP

# (hex bytes, expected Intel text). Each case is exactly one instruction.
CASES = [
    # --- mov: register forms, operand sizes, REX ---
    ("89 c3", "mov ebx, eax"),
    ("48 89 c3", "mov rbx, rax"),
    ("66 89 c3", "mov bx, ax"),
    ("88 c3", "mov bl, al"),
    ("4d 89 c8", "mov r8, r9"),  # REX.R extends reg, REX.B extends rm
    ("8b c3", "mov eax, ebx"),
    ("66 48 89 c3", "mov rbx, rax"),  # REX.W beats 66
    ("48 66 89 c3", "mov bx, ax"),  # REX not directly before the opcode is ignored
    ("48 40 89 c3", "mov ebx, eax"),  # only the last REX counts
    # --- byte registers: ah/ch/dh/bh vs spl/bpl/sil/dil ---
    ("88 e0", "mov al, ah"),
    ("40 88 e0", "mov al, spl"),
    ("41 88 c0", "mov r8b, al"),
    ("44 88 e0", "mov al, r12b"),
    # --- memory: ModRM / SIB / displacement ---
    ("48 8b 44 24 08", "mov rax, qword ptr [rsp+0x8]"),  # the worked example in PLAN.md
    ("48 8b 00", "mov rax, qword ptr [rax]"),
    ("48 8b 45 f8", "mov rax, qword ptr [rbp-0x8]"),  # disp8 is signed
    ("48 8b 85 00 01 00 00", "mov rax, qword ptr [rbp+0x100]"),  # disp32
    ("48 8b 44 88 10", "mov rax, qword ptr [rax+rcx*4+0x10]"),
    ("8b 04 24", "mov eax, dword ptr [rsp]"),  # SIB index 100: no index
    ("4a 8b 04 24", "mov rax, qword ptr [rsp+r12]"),  # ...unless REX.X makes it r12
    ("49 8b 04 24", "mov rax, qword ptr [r12]"),  # r12 base needs a SIB byte, like rsp
    ("49 8b 45 00", "mov rax, qword ptr [r13]"),  # r13 base needs a displacement, like rbp
    ("8b 04 25 78 56 34 12", "mov eax, dword ptr [0x12345678]"),  # SIB, no base, no index
    ("41 8b 04 25 78 56 34 12", "mov eax, dword ptr [0x12345678]"),  # REX.B doesn't give r13
    ("8b 04 8d 00 10 00 00", "mov eax, dword ptr [rcx*4+0x1000]"),  # SIB, no base
    ("8b 04 25 00 00 00 80", "mov eax, dword ptr [0xffffffff80000000]"),  # disp32 sign-extends
    ("48 8b 05 10 00 00 00", "mov rax, qword ptr [rip+0x10]"),
    ("49 8b 05 10 00 00 00", "mov rax, qword ptr [rip+0x10]"),  # REX.B doesn't give r13
    ("48 89 0d f0 ff ff ff", "mov qword ptr [rip-0x10], rcx"),
    # --- address-size and segment prefixes ---
    ("67 8b 00", "mov eax, dword ptr [eax]"),
    ("67 8b 05 10 00 00 00", "mov eax, dword ptr [eip+0x10]"),
    ("67 8b 04 25 00 00 00 80", "mov eax, dword ptr [0x80000000]"),
    ("65 48 8b 04 25 60 00 00 00", "mov rax, qword ptr gs:[0x60]"),  # PEB pointer on x64 Windows
    ("64 8b 00", "mov eax, dword ptr fs:[rax]"),
    ("3e 8b 00", "mov eax, dword ptr [rax]"),  # DS override does nothing in 64-bit mode
    ("64 65 8b 00", "mov eax, dword ptr gs:[rax]"),  # of fs and gs, the last one wins
    ("65 64 8b 00", "mov eax, dword ptr fs:[rax]"),
    ("48 3e 89 c3", "mov ebx, eax"),  # a do-nothing prefix still cancels an earlier REX
    # --- mov immediates ---
    ("b8 78 56 34 12", "mov eax, 0x12345678"),
    ("66 b8 34 12", "mov ax, 0x1234"),
    ("48 b8 88 77 66 55 44 33 22 11", "movabs rax, 0x1122334455667788"),
    ("49 bf 01 00 00 00 00 00 00 00", "movabs r15, 0x1"),
    ("41 b8 01 00 00 00", "mov r8d, 0x1"),
    ("b0 05", "mov al, 0x5"),
    ("b4 05", "mov ah, 0x5"),
    ("40 b4 05", "mov spl, 0x5"),
    ("41 b0 05", "mov r8b, 0x5"),
    ("c6 00 05", "mov byte ptr [rax], 0x5"),
    ("66 c7 00 34 12", "mov word ptr [rax], 0x1234"),
    ("c7 00 01 00 00 00", "mov dword ptr [rax], 0x1"),
    ("48 c7 c0 ff ff ff ff", "mov rax, 0xffffffffffffffff"),  # imm32 sign-extends to 64
    ("c7 44 24 08 2a 00 00 00", "mov dword ptr [rsp+0x8], 0x2a"),
    ("c7 05 10 00 00 00 01 00 00 00", "mov dword ptr [rip+0x10], 0x1"),
    # --- add ---
    ("00 c8", "add al, cl"),
    ("01 c8", "add eax, ecx"),
    ("48 01 c8", "add rax, rcx"),
    ("02 03", "add al, byte ptr [rbx]"),
    ("03 45 f8", "add eax, dword ptr [rbp-0x8]"),
    ("04 05", "add al, 0x5"),
    ("05 78 56 34 12", "add eax, 0x12345678"),
    ("66 05 34 12", "add ax, 0x1234"),
    ("48 05 ff ff ff ff", "add rax, 0xffffffffffffffff"),
    ("80 c1 05", "add cl, 0x5"),
    ("81 c1 78 56 34 12", "add ecx, 0x12345678"),
    ("48 81 c4 00 01 00 00", "add rsp, 0x100"),
    ("48 83 c4 28", "add rsp, 0x28"),
    ("83 c0 ff", "add eax, 0xffffffff"),  # imm8 sign-extends to the operand size
    ("66 83 c0 ff", "add ax, 0xffff"),
    ("48 83 c0 ff", "add rax, 0xffffffffffffffff"),
    ("f0 01 08", "lock add dword ptr [rax], ecx"),
    ("f0 48 83 00 01", "lock add qword ptr [rax], 0x1"),
    # --- the rest of the arithmetic/logic family: same layout as add ---
    ("09 c8", "or eax, ecx"),
    ("11 c8", "adc eax, ecx"),
    ("19 c8", "sbb eax, ecx"),
    ("21 c8", "and eax, ecx"),
    ("29 c8", "sub eax, ecx"),
    ("31 c0", "xor eax, eax"),
    ("33 c9", "xor ecx, ecx"),  # from the example listing in PLAN.md
    ("39 c8", "cmp eax, ecx"),
    ("0a 03", "or al, byte ptr [rbx]"),
    ("22 c1", "and al, cl"),
    ("2b 4d fc", "sub ecx, dword ptr [rbp-0x4]"),
    ("48 3b 45 f0", "cmp rax, qword ptr [rbp-0x10]"),
    ("0c 01", "or al, 0x1"),
    ("14 01", "adc al, 0x1"),
    ("1c 01", "sbb al, 0x1"),
    ("24 0f", "and al, 0xf"),
    ("2c 01", "sub al, 0x1"),
    ("34 01", "xor al, 0x1"),
    ("3c 05", "cmp al, 0x5"),
    ("0d 00 00 01 00", "or eax, 0x10000"),
    ("2d 10 00 00 00", "sub eax, 0x10"),
    ("66 25 ff 00", "and ax, 0xff"),
    ("48 3d ff ff ff ff", "cmp rax, 0xffffffffffffffff"),
    ("80 e1 0f", "and cl, 0xf"),
    ("80 f9 05", "cmp cl, 0x5"),
    ("81 e1 ff 00 00 00", "and ecx, 0xff"),
    ("83 c8 01", "or eax, 0x1"),
    ("48 83 d0 00", "adc rax, 0x0"),
    ("83 d8 01", "sbb eax, 0x1"),
    ("48 83 e4 f0", "and rsp, 0xfffffffffffffff0"),
    ("48 83 ec 30", "sub rsp, 0x30"),  # from basic.exe
    ("83 f0 01", "xor eax, 0x1"),
    ("83 7d f8 0a", "cmp dword ptr [rbp-0x8], 0xa"),  # from basic.exe
    ("f0 29 08", "lock sub dword ptr [rax], ecx"),
    ("f0 83 28 01", "lock sub dword ptr [rax], 0x1"),
    ("f0 48 31 08", "lock xor qword ptr [rax], rcx"),
    # --- push / pop: 64-bit by default, 66 makes them 16-bit ---
    ("55", "push rbp"),  # from basic.exe
    ("50", "push rax"),  # from basic.exe
    ("5d", "pop rbp"),  # from basic.exe
    ("41 57", "push r15"),
    ("41 5c", "pop r12"),
    ("48 50", "push rax"),  # REX.W changes nothing here
    ("66 50", "push ax"),
    ("66 41 58", "pop r8w"),
    ("6a 10", "push 0x10"),
    ("6a ff", "push 0xffffffffffffffff"),  # imm8 sign-extends to 64 bits
    ("66 6a ff", "push 0xffff"),
    ("68 78 56 34 12", "push 0x12345678"),
    ("68 00 00 00 80", "push 0xffffffff80000000"),  # imm32 sign-extends too
    ("66 68 34 12", "push 0x1234"),
    ("ff 30", "push qword ptr [rax]"),
    ("ff 75 f8", "push qword ptr [rbp-0x8]"),
    ("41 ff 34 24", "push qword ptr [r12]"),
    ("66 ff 30", "push word ptr [rax]"),
    ("ff f0", "push rax"),  # the ModRM form of push rax
    ("8f 00", "pop qword ptr [rax]"),
    ("8f c0", "pop rax"),
    # --- lea: an address, so no size and no memory access ---
    ("48 8d 6c 24 30", "lea rbp, [rsp+0x30]"),  # from basic.exe
    ("48 8d 05 10 00 00 00", "lea rax, [rip+0x10]"),
    ("8d 04 89", "lea eax, [rcx+rcx*4]"),  # the multiply-by-5 idiom
    ("48 8d 04 cd 00 00 00 00", "lea rax, [rcx*8]"),
    ("4c 8d 4c 24 20", "lea r9, [rsp+0x20]"),
    ("66 8d 00", "lea ax, [rax]"),
    ("67 48 8d 00", "lea rax, [eax]"),
    ("65 48 8d 00", "lea rax, gs:[rax]"),  # shown, though it doesn't change the result
    # --- direct branches: targets count from the end of the instruction (address 0 here) ---
    ("e8 00 00 00 00", "call 0x5"),
    ("e8 fb ff ff ff", "call 0x0"),  # a negative displacement
    ("e9 00 01 00 00", "jmp 0x105"),
    ("eb fe", "jmp 0x0"),  # jumps to itself
    ("eb 00", "jmp 0x2"),
    ("0f 84 10 00 00 00", "je 0x16"),
    ("40 eb 00", "jmp 0x3"),  # a REX prefix lengthens the instruction, so the target moves
    # --- indirect branches ---
    ("ff d0", "call rax"),
    ("41 ff d3", "call r11"),
    ("48 ff e0", "jmp rax"),  # REX.W changes nothing here
    ("ff 15 10 00 00 00", "call qword ptr [rip+0x10]"),  # how compiled code calls imports
    ("ff 25 10 00 00 00", "jmp qword ptr [rip+0x10]"),
    ("ff 24 c5 00 10 00 00", "jmp qword ptr [rax*8+0x1000]"),  # a jump table
    # --- test: an and that only sets flags ---
    ("85 c0", "test eax, eax"),
    ("48 85 c0", "test rax, rax"),
    ("84 c0", "test al, al"),
    ("85 4d f8", "test dword ptr [rbp-0x8], ecx"),
    ("a8 01", "test al, 0x1"),
    ("a9 00 01 00 00", "test eax, 0x100"),
    ("48 a9 ff ff ff ff", "test rax, 0xffffffffffffffff"),
    ("f6 c1 01", "test cl, 0x1"),
    ("f6 45 f8 80", "test byte ptr [rbp-0x8], 0x80"),
    ("f7 c1 00 00 00 80", "test ecx, 0x80000000"),
    ("48 f7 c1 ff 00 00 00", "test rcx, 0xff"),
    ("66 f7 c1 34 12", "test cx, 0x1234"),
    # --- nop and int3: what compilers pad with ---
    ("90", "nop"),
    ("66 90", "nop"),
    ("48 90", "nop"),  # REX.W alone is still a nop; only REX.B changes it
    ("0f 1f 00", "nop dword ptr [rax]"),
    ("0f 1f 40 00", "nop dword ptr [rax]"),
    ("0f 1f 44 00 00", "nop dword ptr [rax+rax]"),
    ("66 0f 1f 44 00 00", "nop word ptr [rax+rax]"),
    ("0f 1f 80 00 00 00 00", "nop dword ptr [rax]"),
    ("0f 1f 84 00 00 00 00 00", "nop dword ptr [rax+rax]"),
    # The 10-byte form GCC and clang use. The cs override is part of the padding; binlens
    # only shows fs and gs overrides, so it doesn't appear.
    ("66 2e 0f 1f 84 00 00 00 00 00", "nop word ptr [rax+rax]"),
    ("cc", "int3"),
    # --- cwd / cdq / cqo: one opcode, named by operand size ---
    ("66 99", "cwd"),
    ("99", "cdq"),
    ("48 99", "cqo"),
    ("66 48 99", "cqo"),  # REX.W beats 66
    # --- ret ---
    ("c3", "ret"),
    ("c2 08 00", "ret 0x8"),
    ("f3 c3", "rep ret"),
    ("40 c3", "ret"),  # a REX prefix with nothing to extend is harmless
    # --- the 15-byte limit, exactly ---
    ("66 " * 13 + "89 c3", "mov bx, ax"),
]

# All 16 conditional jumps, short (70+cc rel8) and near (0f 80+cc rel32), displacement 0.
_CONDITIONS = "o no b ae e ne be a s ns p np l ge le g".split()
CASES += [(f"{0x70 + cc:02x} 00", f"j{name} 0x2") for cc, name in enumerate(_CONDITIONS)]
CASES += [
    (f"0f {0x80 + cc:02x} 00 00 00 00", f"j{name} 0x6") for cc, name in enumerate(_CONDITIONS)
]


@pytest.mark.parametrize(("hex_bytes", "text"), CASES, ids=[text for _, text in CASES])
def test_decode(hex_bytes: str, text: str) -> None:
    data = bytes.fromhex(hex_bytes)
    insn = decode(data)
    assert format_instruction(insn) == text
    assert insn.raw == data


def test_operand_structure_for_sib_no_base() -> None:
    # 41 8b 04 25: REX.B is set but SIB base=101 with mod=00 still means "no base".
    insn = decode(bytes.fromhex("41 8b 04 25 78 56 34 12"))
    assert insn.operands[1] == MemoryOperand(
        size=32, base=None, index=None, scale=1, disp=0x12345678
    )


def test_operand_structure_for_r13_index() -> None:
    # REX.X turns SIB index 101 into r13; base=101 with mod=00 means no base.
    insn = decode(bytes.fromhex("42 8b 04 2d 00 00 00 00"))
    mem = insn.operands[1]
    assert isinstance(mem, MemoryOperand)
    assert mem.base is None
    assert mem.index == GPR64[13]
    assert mem.disp == 0


def test_gs_operand_records_segment() -> None:
    insn = decode(bytes.fromhex("65 48 8b 04 25 60 00 00 00"))
    assert insn.operands == (
        RegisterOperand(GPR64[0]),
        MemoryOperand(size=64, base=None, index=None, scale=1, disp=0x60, segment="gs"),
    )


def test_lea_operand_has_no_access_size() -> None:
    insn = decode(bytes.fromhex("48 8d 6c 24 30"))
    assert insn.operands[1] == MemoryOperand(
        size=None, base=GPR64[4], index=None, scale=1, disp=0x30
    )


def test_call_target_in_basic_exe() -> None:
    # The call in basic.exe's loop goes to the add() helper at 0x140001040.
    insn = decode(bytes.fromhex("e8 17 00 00 00"), address=0x140001024)
    assert insn.operands == (RelativeOperand(0x17, 32),)
    assert insn.branch_target == 0x140001040


def test_backward_jump_target() -> None:
    # basic.exe's loop jumps back to its compare.
    insn = decode(bytes.fromhex("eb e1"), address=0x140001035)
    assert insn.branch_target == 0x140001018


def test_branch_target_wraps_at_64_bits() -> None:
    insn = decode(bytes.fromhex("e8 f6 ff ff ff"))
    assert insn.branch_target == 0xFFFF_FFFF_FFFF_FFFB


def test_no_branch_target_for_indirect_or_non_branches() -> None:
    assert decode(bytes.fromhex("ff d0")).branch_target is None
    assert decode(bytes.fromhex("c3")).branch_target is None


@pytest.mark.parametrize("null_prefix", ["26", "2e", "36", "3e"], ids=["es", "cs", "ss", "ds"])
@pytest.mark.parametrize("order", ["65 {}", "{} 65"])
def test_null_segment_prefix_does_not_hide_gs(null_prefix: str, order: str) -> None:
    # es/cs/ss/ds overrides are null prefixes in 64-bit mode, so this still reads the PEB
    # pointer. Letting them cancel gs would hide that read behind one junk byte.
    insn = decode(bytes.fromhex(order.format(null_prefix) + "48 8b 04 25 60 00 00 00"))
    assert format_instruction(insn) == "mov rax, qword ptr gs:[0x60]"


def test_immediate_signed_view() -> None:
    insn = decode(bytes.fromhex("48 83 c4 f8"))
    imm = insn.operands[1]
    assert isinstance(imm, ImmediateOperand)
    assert imm.value == 0xFFFF_FFFF_FFFF_FFF8
    assert imm.signed == -8


def test_rip_relative_target_counts_from_end_of_instruction() -> None:
    # Ten bytes long, including the trailing imm32, so the target is address + 10 + 0x10.
    insn = decode(bytes.fromhex("c7 05 10 00 00 00 01 00 00 00"), address=0x1000)
    mem = insn.operands[0]
    assert isinstance(mem, MemoryOperand) and mem.base is RIP
    assert insn.memory_target(mem) == 0x101A


def test_memory_target_is_none_for_other_operands() -> None:
    insn = decode(bytes.fromhex("48 8b 00"))
    mem = insn.operands[1]
    assert isinstance(mem, MemoryOperand)
    assert insn.memory_target(mem) is None


def test_offset_and_address() -> None:
    data = bytes.fromhex("90 90 48 83 c4 28 c3")
    insn = decode(data, offset=2, address=0x140001002)
    assert insn.address == 0x140001002
    assert insn.raw == bytes.fromhex("48 83 c4 28")
    assert insn.next_address == 0x140001006


def test_offset_outside_buffer() -> None:
    with pytest.raises(ValueError):
        decode(b"\xc3", offset=2)


@pytest.mark.parametrize(
    "hex_bytes",
    [
        "",
        "48",  # REX, then nothing
        "66 66",
        "8b",  # missing ModRM
        "8b 04",  # missing SIB
        "8b 44 24",  # missing disp8
        "8b 05 10 00",  # incomplete disp32
        "b8 01 02",  # incomplete imm32
        "48 b8 01 02 03 04 05 06 07",  # incomplete imm64
        "c2 08",  # incomplete imm16
        "6a",  # push imm8 without the immediate
        "68 01 02 03",
        "ff",  # missing ModRM
        "8d 44 24",  # lea with its disp8 missing
        "0f",  # escape byte, then nothing
        "e8 00 00 00",
        "eb",
        "0f 84 00 00",
        "0f 1f",  # long nop without its ModRM
        "0f 1f 44 00",  # ...or its disp8
        "f6 c1",  # test without its imm8
        "c7 05 10 00 00 00 01",  # disp32 present, imm32 incomplete
    ],
)
def test_truncated(hex_bytes: str) -> None:
    with pytest.raises(TruncatedInstruction):
        decode(bytes.fromhex(hex_bytes))


@pytest.mark.parametrize(
    "hex_bytes",
    [
        "66 " * 14 + "89 c3",  # 16 bytes
        "66 " * 15 + "89 c3",  # limit hit while still reading prefixes
        "f0 01 c8",  # LOCK with a register destination
        "f0 89 08",  # mov is not lockable
        "f0 c3",
        "f0 03 08",  # the register-destination form of add
        "f0 39 08",  # cmp only reads memory
        "f0 83 38 01",
        "8d c0",  # lea needs a memory operand
        "48 8d c8",
        "f0 50",  # push is not lockable
        "f0 ff 30",
        "f0 e8 00 00 00 00",
        "f0 85 00",  # test only reads its operands
        "f0 90",
        "f0 cc",
    ],
)
def test_invalid(hex_bytes: str) -> None:
    with pytest.raises(InvalidInstruction):
        decode(bytes.fromhex(hex_bytes))


@pytest.mark.parametrize(
    "hex_bytes",
    [
        "f4",  # hlt: not in the table
        "41 90",  # xchg r8, rax: 90 is only a nop without REX.B
        "f3 90",  # pause
        "0f 1f c8",  # 0f 1f /1: only /0 is the documented nop
        "0f 18 00",  # prefetchnta
        "f7 d8",  # neg (f7 /3): only /0 (test) of that group so far
        "98",  # cdqe: not in the table yet
        "0f 0b",  # ud2: not in the two-byte table yet
        "0f 38 00 c0",  # three-byte opcode map (SSSE3 pshufb): out of scope
        "66 e8 00 00",  # 16-bit call: Intel and AMD disagree
        "66 ff d0",
        "f2 e8 00 00 00 00",  # bnd call (MPX)
        "ff 18",  # far call (ff /3)
        "e3 00",  # jrcxz: not in the table yet
        "d1 e0",  # shl: not in the table yet
        "ff c0",  # inc (ff /0): only /6 (push) of that group so far
        "8f c8",  # 8f with reg != 0 starts an AMD XOP instruction: out of scope
        "82 c0 01",  # an alias of 80 that 64-bit mode removed
        "c7 c8 00 00 00 00",  # C7 /1 is not mov
        "66 c3",  # 16-bit ret: Intel and AMD disagree
        "f2 c3",  # bnd ret
        "f3 89 c3",  # rep on mov
        "c5 f8 77",  # VEX (vzeroupper): out of scope
    ],
)
def test_unsupported(hex_bytes: str) -> None:
    with pytest.raises(UnsupportedInstruction):
        decode(bytes.fromhex(hex_bytes))


def test_long_buffer_does_not_affect_limit_error() -> None:
    # Truncation and the 15-byte limit are independent: plenty of input left, still too long.
    with pytest.raises(InvalidInstruction):
        decode(bytes.fromhex("66 " * 14 + "89 c3") + bytes(100))
