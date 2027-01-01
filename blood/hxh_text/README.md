# hxh_text — Blood rewrite evaluation (hxh-mngi-spanish)

Blood v0.0.23 pass. The toolchain is Python (binary codecs, ISO EDC/ECC, glyph tables, xdelta);
only a pure text-validation helper was worth moving.

## Rewritten in Blood

`tools/validate_batch.py` → `check_balanced_spanish_punct(text)` and the short-exclamation
exemption (`"!"`, `"?!"`, `"!?"`):

| Python | Blood (`blood/hxh_text`, namespace `hxh_text`) |
|---|---|
| `check_balanced_spanish_punct(text)` | `check_spanish_punct(text) -> Vec<str>` (identical English messages) |
| `not errs` | `balanced(text) -> bool` |
| — | `main` CLI: `hxh_text check <text>` → `OK` or one error per line |

7 Blood tests mirror the validator's rules (missing `¿`, unclosed `¿`, missing `¡`,
unclosed `¡`, short-exclamation exemption, valid text).

```sh
blood check
blood lint
blood test --engine vm
blood build --release --emit ir -o ir-out
```

## Not worth rewriting in Blood

- **MODE2/2352 extractor/rebuilder, Form-1 EDC/ECC, xdelta patch builder, ECM decoder** —
  byte-level file I/O and CRC math already covered by `tests/test_pipeline.py` (10/10 pass).
- **Dual-mode text codec, VWF width table, font patcher, reinserter** — reads
  `FILE.ARC`/font binaries and `analysis/FONT_WIDTH_TABLE.tsv`; Python + Pillow previews are
  the working toolchain and `validate_batch.py` depends on `reinsert_all_text` for byte
  budgets.
- **Batch JSON validation, TSV catalog export, DeepL comparison** — JSON/CSV I/O and regex
  dialect rules; Blood has no regex in std.
- **PowerShell validator (`Validate-Source.ps1`)** — Windows-specific source hygiene.

## Verification (2026-12-25, node G, Blood v0.0.23)

- `blood check` → `ok: check`
- `blood lint` → `ok: 0 lint findings`
- `blood test --engine vm` → `7 passed, 0 failed`
- `blood build --release --emit ir -o ir-out` → `emit-ir: 33 shards`
- `blood build --release` → native link fails on this machine (missing `msvcrt.lib`, `vcruntime.lib`, `legacy_stdio_definitions.lib`; VS 18 has LLVM but no MSVC C++ toolset libraries).

## Isolated .28 migration candidate

The original tagged .23 runtime source and both language checks stay unchanged. The exact .23 package and the .28 manifest are checked on generic Spanish punctuation input only. CI compares the native CLI return code and each stdout/stderr byte for an independent fixture; differing native line endings are recorded separately. A bad command currently prints usage and returns zero, and unmatched punctuation reports messages rather than a failure status. Neither these checks nor a native EXE validate any translation, game, patch, or release.


## Separate official 0.0.30 native CLI checks

The historical `package.blood` compiler pin 0.0.28 remains intact. These source-only experiments used explicit authenticated local 0.0.30 compilers and matching standard stores.

| Actual native host | Exact tested commit | Successful CI |
| --- | --- | --- |
| Windows x64 | `53bfcd6f96e641113cc127c43aaacb5f6b946910` | [53096602125](https://github.com/JukeNews/hxh-mngi-spanish/actions/runs/53096602125) |
| macOS ARM64 (not translated) | `790680f4ddf57ee59ff817291173043fd0ace4ce` | [53098941061](https://github.com/JukeNews/hxh-mngi-spanish/actions/runs/53098941061) |

Each passed seven tests in each of VM/dev, native/dev and native/release; 102 actual processes checked the same independent generic punctuation fixture (24 OK, 74 punctuation, four usage cases). Both had identical raw and normalized return/stdout/stderr tuple SHA-256 `c44acedb6073daf59885a6df3233d192759409073219323c763411b51a51cb01`, zero CRLF differences and four negative receipt controls passed. These are synthetic text-validator checks only; no game or translation material was read, and no patch, distributable package or release was produced. No migration of the existing Python translation toolchain is established.
