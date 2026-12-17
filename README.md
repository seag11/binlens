# binlens

A static analyzer for Windows x86-64 executables, built on a from-scratch disassembler.

**Status: early.** The x86-64 decoder handles `mov`, `lea`, `push`, `pop`, `test`, `cwd`/`cdq`/`cqo`, the arithmetic/logic group (`add`, `or`, `adc`, `sbb`, `and`, `sub`, `xor`, `cmp`), control flow (`call`, `jmp`, conditional jumps, `ret`), and padding (`nop`, `int3`) so far. A minimal PE reader (headers and section table) supplies it with the code from an `.exe`. Import parsing, following jumps and calls instead of decoding front to back, and capability detection come next; see [PLAN.md](PLAN.md) for the roadmap.

## Usage

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```
uv sync
uv run binlens hex "48 83 c4 28 c3" --address 0x140001000
```

```
0x140001000  48 83 c4 28              add   rsp, 0x28
0x140001004  c3                       ret
```

`binlens exe FILE` lists the sections of a 64-bit Windows `.exe` with their permissions and entropy, then disassembles the executable ones, and `binlens raw FILE [--offset N] [--address A]` treats any file as raw code bytes. Bytes that don't decode are listed as `(bad)` with the reason.

## Scope

64-bit mode only, Intel syntax. Not supported: SSE/AVX (VEX/EVEX), x87, and 16-bit and 32-bit modes.

## Development

```
uv run pytest
```

The tests combine hand-checked encodings with Hypothesis property tests: any input must either decode or be rejected, without reading past the input or past the 15-byte instruction limit.

Test programs are small C files in `tests/fixtures/src/`, compiled for Windows x86-64 with the zig version pinned in `uv.lock`, with no C runtime linked in:

```
uv run python scripts/build_fixtures.py
```

## License

MIT. See [LICENSE](LICENSE).
