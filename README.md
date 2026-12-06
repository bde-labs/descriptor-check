# descriptor-check

Catch broken Bitcoin output descriptors (bad checksums, malformed keys, misplaced `tr()`) before they reach a wallet, fully offline.

[![Checks](https://github.com/bde-labs/descriptor-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/descriptor-check/actions/workflows/checks.yml) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

An offline Python 3 library and CLI for Bitcoin output descriptor syntax and checksum checking only. It uses only public BIP example keys. It does not derive addresses, generate scripts, handle keys or funds, or prove spendability. This is not wallet or financial advice.

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.10+, zero dependencies):

```sh
# Run without installing
uvx --from git+https://github.com/bde-labs/descriptor-check descriptor-check --require-checksum path/to/descriptors.txt

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/descriptor-check
descriptor-check --json --require-checksum path/to/descriptors.txt

# Or clone the repository and run the module on bundled samples
git clone https://github.com/bde-labs/descriptor-check.git && cd descriptor-check
python3 -B -m descriptor_check --require-checksum samples/public.txt
python3 -B -m descriptor_check samples/broken.txt
bash check
```

Example output for `samples/broken.txt` (exit status 1):

```text
samples/broken.txt:2 checksum error: Multiple '#' symbols
samples/broken.txt:3 checksum error: Expected 8 character checksum, not 7 characters
samples/broken.txt:4 checksum error: Invalid checksum character 'M'
samples/broken.txt:5 checksum error: Invalid characters in payload
samples/broken.txt:6 checksum error: Provided checksum '89f8spxm' does not match computed checksum 'xj8ljs75'
samples/broken.txt:7 key-expr error: Invalid key origin fingerprint 'deadbef' (expected 8 hex characters)
samples/broken.txt:8 key-form error: Invalid xpub base58check: invalid base58check checksum
samples/broken.txt:9 tr-rules error: tr() is only valid as a top-level expression
samples/broken.txt:10 script-expr error: Uncompressed WIF key is not allowed in this SegWit descriptor
samples/broken.txt:11 script-expr warning: unknown expression, not checked
SUMMARY files=1 descriptors=10 errors=9 warnings=1
```

`samples/public.txt` prints only `SUMMARY files=1 descriptors=29 errors=0 warnings=0` and exits 0.

## Usage and exit codes

Run `python3 -B -m descriptor_check --require-checksum samples/public.txt` or add `--json` for structured output. Findings have errors or warnings; errors return status 1, input or command errors return 2, and otherwise the status is 0. Run `bash check` for the offline tests.

## Attribution

The checksum constants `INPUT_CHARSET`, `CHECKSUM_CHARSET`, and `GENERATOR`, and the design of `descsum_polymod` and `descsum_expand`, are derived from BIP 380, published under the BSD 2-Clause License. The test vectors are from BIP 380 and BIP 386, also under the BSD 2-Clause License.

BSD 2-Clause License: Redistribution and use in source and binary forms, with or without modification, are permitted provided that the copyright notice, this list of conditions and the disclaimer are retained in source distributions and reproduced in documentation or other materials for binary distributions. THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

## Contributing

Bug reports, new test vectors, and descriptor edge cases are welcome. Open an issue at https://github.com/bde-labs/descriptor-check/issues or start a conversation at https://github.com/bde-labs/descriptor-check/discussions. Run `bash check` before you send a pull request.
