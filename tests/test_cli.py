from pathlib import Path

import pytest
from pebuild import make_pe

from binlens.cli import main


def run(capsys: pytest.CaptureFixture[str], *argv: str) -> list[str]:
    assert main(list(argv)) == 0
    return capsys.readouterr().out.splitlines()


def test_hex_listing_layout(capsys: pytest.CaptureFixture[str]) -> None:
    lines = run(capsys, "hex", "48 83 c4 28", "c3", "--address", "0x140001000")
    assert lines == [
        "0x140001000  48 83 c4 28              add   rsp, 0x28",
        "0x140001004  c3                       ret",
    ]


def test_rip_relative_target_comment(capsys: pytest.CaptureFixture[str]) -> None:
    lines = run(capsys, "hex", "48 8b 05 f9 0f 00 00", "--address", "0x140001000")
    assert lines == [
        "0x140001000  48 8b 05 f9 0f 00 00     mov   rax, qword ptr [rip+0xff9]  ; 0x140002000",
    ]


def test_long_instructions_continue_on_the_next_line(capsys: pytest.CaptureFixture[str]) -> None:
    # 10 bytes: the first 8 share the instruction's line, the last 2 follow at their address.
    lines = run(capsys, "hex", "48 b8 88 77 66 55 44 33 22 11 c3", "--address", "0x1000")
    assert lines == [
        "0x00001000  48 b8 88 77 66 55 44 33  movabs rax, 0x1122334455667788",
        "0x00001008  22 11",
        "0x0000100a  c3                       ret",
    ]


def test_maximum_length_instruction_takes_two_lines(capsys: pytest.CaptureFixture[str]) -> None:
    lines = run(capsys, "hex", "66 " * 13 + "89 c3")
    assert lines == [
        "0x00000000  66 66 66 66 66 66 66 66  mov   bx, ax",
        "0x00000008  66 66 66 66 66 89 c3",
    ]


def test_bad_bytes_are_skipped_one_at_a_time(capsys: pytest.CaptureFixture[str]) -> None:
    lines = run(capsys, "hex", "90 c3")
    assert lines == [
        "0x00000000  90                       (bad)  ; opcode 90",
        "0x00000001  c3                       ret",
    ]


def test_raw_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    blob = tmp_path / "code.bin"
    blob.write_bytes(bytes.fromhex("cc cc 48 89 c3 c3"))
    lines = run(capsys, "raw", str(blob), "--offset", "2", "--address", "0x1000")
    assert lines == [
        "0x00001000  48 89 c3                 mov   rbx, rax",
        "0x00001003  c3                       ret",
    ]


def test_exe(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    exe = tmp_path / "tiny.exe"
    exe.write_bytes(make_pe(bytes.fromhex("48 83 c4 28 c3")))
    lines = run(capsys, "exe", str(exe))
    assert lines == [
        "; entry point 0x140001000",
        ";",
        "; sections (entropy in bits per byte, 0-8)",
        # Five different byte values: log2(5) = 2.32.
        ";   .text     0x140001000       0x5 bytes  r-x  entropy 2.32 (too small to judge)",
        "",
        "; section .text  0x140001000  0x5 bytes",
        "0x140001000  48 83 c4 28              add   rsp, 0x28",
        "0x140001004  c3                       ret",
    ]


def test_exe_rejects_non_pe(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "not.exe"
    path.write_bytes(b"hello")
    with pytest.raises(SystemExit) as exc:
        main(["exe", str(path)])
    assert exc.value.code == 1
    assert "no MZ signature" in capsys.readouterr().err


def test_invalid_hex_is_a_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["hex", "zz"])
    assert exc.value.code == 2
