# Static Windows PE Program-Graph Dataset

This repository provides a standalone static Windows PE program-graph dataset release, including fixed temporal split manifests, split summary statistics, a manifest validator, and the `ProgramSSA` protobuf schema and parser.

> **No original binaries redistributed:** For safety and licensing reasons, this dataset does **not** include original Windows PE binaries (benign or malicious). Only statically recovered `ProgramSSA` protobuf representations and metadata manifests are released.

## ProgramSSA download (IEEE DataPort)

The gzip-compressed `ProgramSSA` protobuf files for the 314,616 samples (~152 GiB packaged; benign samples irreversibly sanitized) are hosted on **IEEE DataPort**:

- **IEEE DataPort DOI:** [10.21227/5kmw-7n57](https://dx.doi.org/10.21227/5kmw-7n57)

After downloading and extracting the archive, place the files under `programs/<sha256>` relative to this directory.

## Splits and dataset summary

The six CSVs in `manifests/` use a unified 7-column schema (`sha256`, `out`, `timestamp`, `family`, `positives`, `system`, `cfg_node`) and preserve sample IDs, relative `ProgramSSA` paths, timestamps, AVClass2 family labels, VirusTotal positive counts, PE subsystem/bitness tags, whole-program CFG node counts, and row order. Benign candidates came from Windows system images, open-source projects, and commercial software; malware candidates came from VirusTotal and VirusShare. Retained benign and malicious files have zero and more than 15 VirusTotal detections, respectively. Deduplication retained the earliest file for each distinct P-Code signature.

| Split | Benign | Malware | Total |
| --- | ---: | ---: | ---: |
| Train | 42,466 | 46,334 | 88,800 |
| Validation | 35,019 | 38,209 | 73,228 |
| Test | 72,971 | 79,617 | 152,588 |
| Total | 150,456 | 164,160 | 314,616 |

Benign and malicious files were ordered separately by time. `berbew` and `virlock` were held out of training and appear only in validation or test.

## File layout and validation

In each manifest CSV, `out` points to the recovered `ProgramSSA` file (`../programs/<sha256>`, resolved relative to `manifests/`). Original PE binary paths are omitted because raw PE files are not distributed; if you separately supply PE binaries for raw-byte/EMBER baselines, place them under `binaries/<sha256>` relative to this directory.

Run validation from the dataset root (or repository root):

```sh
python scripts/validate_manifests.py
```

Add `--require-programs` after placing the downloaded `ProgramSSA` files under `programs/<sha256>`, or `--require-binaries` if you supply PE binaries locally. Add `--skip-checksums` if you edit manifest paths.

## ProgramSSA protobuf schema and parsing

Each file under `programs/<sha256>` is a **gzip-compressed proto3** serialization of the `program.ProgramSSA` message defined in `schema/program.proto` (precompiled Python bindings are provided in `schema/program_pb2.py`).

### Message hierarchy

- **`ProgramSSA`** (top-level message)
  - `arch`: target architecture (`ARCH_X86`, `ARCH_X86_64`, `ARCH_OTHER`).
  - `functions`: recovered internal `Function` list.
  - `mnemonic_table`, `string_table`: interned string tables referenced by `Instruction.mnemonic_id` and `OperandPiece.text_id` (`string_table` is cleared in sanitized benign samples).
  - `extra_function`: external/imported function table (`ExtraFunction` with `dll`, `name`, and `addr`).
- **`Function`**: `name`, entry address `entry`, `name_source`, and `blocks` (`repeated BasicBlock`).
- **`BasicBlock`**: block `id`, address range `[start, stop]`, intra-function CFG successors `succs` (referencing sibling `BasicBlock.id` values), P-Code operations `ops` (`repeated PcodeOp`), and disassembly `asm` (`repeated Instruction`).
- **`PcodeOp`**: `id` (`OpId`), `opcode` / `opcode_id` (`PcodeOpCodeID`), operand `inputs` and optional `output` (`Varnode` with `space`, `offset`, `size`, `flags`), and optional `call_target`.
  - **Call resolution:** When `op.HasField("call_target")`, `op.call_target` is matched against internal `Function.entry` addresses to build internal call edges; otherwise it is matched against `ExtraFunction.addr` to resolve external API calls (`dll!name`).

### Schema notes and benign sanitization

- **Legacy / unused fields:** `PcodeOpCode` (`PcodeOp.opcode`), `ExternalDecl`, and `PcodeOp.extern_id` are legacy definitions retained only for schema compatibility (alongside `reserved` fields `decompiled` and `extern_table`). Always decode P-Code opcodes using `PcodeOp.opcode_id` (`PcodeOpCodeID`) and resolve external APIs via `call_target` against `ProgramSSA.extra_function`. `Varnode.defi`, `Varnode.final_register`, and `Function.name_source` are not used by the benchmark models.
- **Benign sample sanitization:** To avoid redistributing copyright-sensitive benign binary content while preserving 100% graph/feature equivalence, the 150,456 benign `ProgramSSA` files have `string_table` cleared (`text_id = 0`), internal `Function.name` anonymized (`sub_<idx>`, preserving `entry_*` / `tls_callback_*`), block/instruction addresses zeroed, function/external/call-target addresses monotonically remapped, `PcodeOp.id` and `Varnode.defi` cleared, non-zero `RAM`/`CONST` offsets normalized to `1`, and immediate operands bucketed.

### Minimal Python parsing example

Install `protobuf` (e.g., `pip install protobuf`) and load a sample as follows:

```python
import gzip
from pathlib import Path
from schema import program_pb2


def load_program(path: str | Path, gzip_compressed: bool = True) -> program_pb2.ProgramSSA:
    raw = gzip.open(path, "rb").read() if gzip_compressed else Path(path).read_bytes()
    prog = program_pb2.ProgramSSA()
    prog.ParseFromString(raw)
    return prog


prog = load_program("programs/<sha256>")
ext_by_addr = {e.addr: (e.dll, e.name) for e in prog.extra_function if e.addr}
func_entries = {fn.entry for fn in prog.functions}

print(f"Arch: {program_pb2.Arch.Name(prog.arch)}, Functions: {len(prog.functions)}")
for fn in prog.functions[:3]:
    num_ops = sum(len(bb.ops) for bb in fn.blocks)
    print(f"  {fn.name} @ 0x{fn.entry:x}: {len(fn.blocks)} BBs, {num_ops} P-Code ops")
```

To regenerate `schema/program_pb2.py` with a different `protoc` / `protobuf` version:

```sh
protoc -I schema --python_out=schema schema/program.proto
```

## License

The manifests, schema, and validation scripts in this repository are released under the [MIT License](LICENSE). The separately hosted `ProgramSSA` protobuf archives on IEEE DataPort are provided strictly for non-commercial academic research.
