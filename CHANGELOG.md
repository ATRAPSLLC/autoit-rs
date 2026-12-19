# Changelog

## 0.2.0

### Breaking

- Added `ScriptDecodeError::DecompressionFailed`. Code that matches on
  `ScriptDecodeError` exhaustively needs a new arm. Scripts whose record failed
  to decompress now report this error. Previously the crate tried to decode the
  undecompressed bytes as text.
- Added `ScriptTextEncoding::Windows1252`. Code that matches on
  `ScriptTextEncoding` exhaustively needs a new arm.

### Fixed

- AU3 record `FILETIME` timestamps (creation and last-write) are now read with
  the high dword first, which is the order AutoIt stores them in. Earlier
  versions swapped the two halves and returned meaningless timestamps.
- Integer tokens now render as signed values, matching AutoIt semantics. For
  example, `0xFFFFFFFF` renders as `-1`.
- Token string decoding works for strings longer than `u16::MAX` units, and
  invalid UTF-16 is decoded lossily instead of failing the whole stream.
- The tokenizer now accepts streams whose `line_count` header has been
  inflated (an anti-decompiler trick), as long as the data ends cleanly after
  a completed line.
- PE resource name lookup is case-insensitive.
- When both the PE resource scan and the raw scan find a payload stream, the
  stream is parsed with the encoding the scan detected instead of always EA06.
  A stream found by both scans is recorded once, and records from every
  distinct stream start are now parsed, not just the first.
- Rendered source now indents `With` / `EndWith` and `Volatile Func` blocks
  correctly, and keeps property access (`$obj.Prop`) attached to the object.
- Plain-text scripts that are not valid UTF-8 are decoded as Windows-1252
  (`ScriptTextEncoding::Windows1252`) instead of having their high bytes
  replaced with `U+FFFD`.

### Added

- `TokenSpan` and `TokenStream::spans()`: the byte offset, length, and 1-based
  source line of every token.
- `Script` provenance accessors: `subtype()`, `is_autoit3_script()`,
  `encoding()`, `decompression_status()`, and `checksum_valid()`.
- `AutoItBinary::pe_is_64bit()` reports PE32 vs PE32+. It works even for PEs with
  no resource directory.
- `token::tables` is now public. It adds `lookup_keyword`, `lookup_function`,
  and `lookup_macro` (case-insensitive lookups that don't allocate) and
  legacy v3.2.x function and macro names used for canonicalization.

### Changed

- Keyword, function, and macro canonicalization uses sorted tables with binary
  search instead of linear scans.
- The crate still has no runtime dependencies, and the CI actions are already
  at their latest major versions.

## 0.1.2

- Bumped `actions/checkout` from v4 to v7 in the CI and publish workflows. The
  crate still has no runtime dependencies.
- Fixed lints reported by newer Clippy (`chunks_exact_to_as_chunks`,
  `map_or_identity`). UTF-16 decoding now uses `as_chunks`, which removes the
  unreachable per-chunk conversion fallbacks. No behaviour change.
- Replaced em-dashes and en-dashes in docs, comments, and the changelog with
  plain hyphens. No functional change.

## 0.1.1

- Recorded ATRAPS LLC as copyright holder and added a `NOTICE` file. No functional change.
- Dropped the deprecated `authors` field and repointed `repository` at the organisation.
- Publishing now uses crates.io trusted publishing instead of a stored registry token.

## 0.1.0

Initial release. Extracts and inspects compiled AutoIt (and AutoHotkey-classic)
payloads without executing them.

### Supported formats

- **EA04** - AutoIt v3.1.x (3.1.0, 3.1.1).
- **EA05** - AutoIt v3.2.0 - v3.2.4.x.
- **EA06** - AutoIt v3.2.6 and later (through v3.3.18.0), including tokenized
  scripts.
- **JB01** - AutoHotkey-classic (1.0.x) and AutoIt v2-era payloads, including
  the adaptive-Huffman compression.

Containers: PE executables, `.a3x` files, and carved record streams.

### Capabilities

- Container recognition and an observation log of concrete recognition facts.
- Record parsing with per-record metadata: subtype, stored name/path,
  timestamps, sizes, checksum status, and encryption/compression profiles.
- Decryption (EA05/EA04/JB01 MT stream, EA06 LAME stream) and decompression
  (EA04/EA05/EA06 LZ, JB00/JB01 adaptive Huffman).
- Script recovery: plain, UTF-16, and tokenized scripts, with EA06
  detokenization to source-like text and a structured token stream.
- `FileInstall` and other embedded artifacts preserved as named byte blobs.
- Opt-in raw string extraction over recovered payload bytes.
- Tolerant parsing that preserves records recovered before a malformed one and
  reports structured diagnostics.

Packed or protected binaries (e.g. UPX) may need external unpacking first.
Password-protected EA04/JB01 scripts are not decrypted.
