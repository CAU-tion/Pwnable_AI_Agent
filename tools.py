"""File analysis and exploit authoring tools for a local Pwnable/CTF agent.

Files stay inside <project>/workspace. get_exploit_template, write_exploit and
validate_exploit never execute code. run_exploit executes a validated
exploit.py with a time limit (disable with --no-exec); it is not a sandbox.
"""

from __future__ import annotations

import ast
import hashlib
import json
import operator
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

# Always anchored to this module's directory, not the process working directory.
WORKSPACE = (Path(__file__).resolve().parent / "workspace").resolve()
MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MiB per inspected file
MAX_OUTPUT = 8000                 # characters returned to the LLM per tool call
COMMAND_TIMEOUT = 10              # seconds per external command
MAX_EXPLOIT_SIZE = 64 * 1024       # UTF-8 bytes per generated script


def _safe_file(path: str) -> Path:
    """Accept workspace-relative paths and absolute paths *inside* workspace."""
    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        candidate = WORKSPACE / candidate
    candidate = candidate.resolve()

    try:
        candidate.relative_to(WORKSPACE)
    except ValueError as exc:
        raise ValueError("file path must remain inside workspace/") from exc

    if not candidate.is_file():
        raise FileNotFoundError(f"not a file: {path}")
    if candidate.stat().st_size > MAX_FILE_SIZE:
        raise ValueError(f"file is larger than {MAX_FILE_SIZE // (1024 * 1024)} MiB")
    return candidate


def _run(argv: list[str]) -> str:
    """Run a fixed, read-only command. Never invoke a shell."""
    try:
        p = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=COMMAND_TIMEOUT,
            check=False,
        )
    except FileNotFoundError:
        return f"Error: '{argv[0]}' is not installed (try sudo apt install file binutils)"
    except subprocess.TimeoutExpired:
        return f"Error: command timed out after {COMMAND_TIMEOUT}s"

    output = (p.stdout + ("\n" + p.stderr if p.stderr else "")).strip()
    if p.returncode != 0:
        return f"Error: {argv[0]} returned exit code {p.returncode}: {output[:MAX_OUTPUT]}"
    return output[:MAX_OUTPUT] + ("\n[output truncated]" if len(output) > MAX_OUTPUT else "")


_FLAG_FILE_RE = re.compile(r"(?i)^flag")


def _is_flag_file(path: Path) -> bool:
    """Local verification flags (flag, flag.txt, flag_name_is_...) stay hidden from the model."""
    return bool(_FLAG_FILE_RE.match(path.name))


def _challenge_file(path: str) -> Path:
    """_safe_file for analysis tools: refuse to reveal local flag files directly."""
    candidate = _safe_file(path)
    if _is_flag_file(candidate):
        raise PermissionError("flag files are hidden; obtain the flag by running an exploit")
    return candidate


def list_files() -> str:
    """Show file names in the workspace, not arbitrary machine directories."""
    if not WORKSPACE.is_dir():
        return "Error: workspace/ does not exist; create it and copy CTF files there"

    names = []
    for path in sorted(WORKSPACE.rglob("*")):
        if not path.is_file():
            continue
        # Avoid listing symlinks that resolve outside workspace.
        try:
            path.resolve().relative_to(WORKSPACE)
        except ValueError:
            continue
        if _is_flag_file(path):
            continue
        names.append(str(path.relative_to(WORKSPACE)))
        if len(names) >= 80:
            return "\n".join(names) + "\n[file list limited to 80 entries]"
    return "\n".join(names) if names else "workspace/ is empty"


def file_info(path: str) -> str:
    """Report the file type, size and basic binary metadata."""
    p = _challenge_file(path)
    detected = _run(["file", "-b", "--", str(p)])
    return f"File: {p.name}\nSize: {p.stat().st_size} bytes\nType: {detected}"


def read_file(path: str) -> str:
    """Read a *text* source/config file. For binaries use the other tools."""
    p = _challenge_file(path)
    raw = p.read_bytes()
    if b"\x00" in raw[:1024]:
        return "Error: binary file; use file_info, elf_headers or extract_strings instead"
    try:
        content = raw.decode("utf-8")
    except UnicodeDecodeError:
        return "Error: not valid UTF-8 text; use extract_strings or file_info"
    return content[:MAX_OUTPUT] + ("\n[output truncated]" if len(content) > MAX_OUTPUT else "")


def elf_headers(path: str) -> str:
    """Inspect ELF architecture, type, entry point and program headers."""
    p = _challenge_file(path)
    return _run(["readelf", "-W", "-h", "-l", "--", str(p)])


def elf_symbols(path: str, keyword: str = "") -> str:
    """List ELF symbols; optionally filter by a case-insensitive substring."""
    p = _challenge_file(path)
    raw = _run(["readelf", "-W", "-s", "--", str(p)])
    if raw.startswith("Error:"):
        return raw
    lines = [line for line in raw.splitlines() if not keyword or keyword.lower() in line.lower()]
    if not lines:
        return "No matching symbols (the binary may be stripped)"
    excerpt = "\n".join(lines[:80])
    return excerpt[:MAX_OUTPUT] + ("\n[output truncated]" if len(lines) > 80 or len(excerpt) > MAX_OUTPUT else "")


def extract_strings(path: str, keyword: str = "") -> str:
    """Extract printable strings from a file; optionally filter by substring."""
    p = _challenge_file(path)
    if len(keyword) > 100:
        return "Error: keyword is too long (max 100 characters)"
    raw = _run(["strings", "-a", "-n", "4", "--", str(p)])
    if raw.startswith("Error:"):
        return raw
    matches = [line for line in raw.splitlines() if not keyword or keyword.lower() in line.lower()]
    if not matches:
        return "No matching strings in the returned excerpt"
    return "\n".join(matches[:60])[:MAX_OUTPUT] + ("\n[list limited to 60 strings]" if len(matches) > 60 else "")


def disassemble(path: str, symbol: str = "main") -> str:
    """Show x86 Intel-style disassembly for a symbol (default main).

    Use symbol='' to view the first part of the entire disassembly.
    """
    p = _challenge_file(path)
    if symbol and not re.fullmatch(r"[A-Za-z0-9_.$@]+", symbol):
        return "Error: invalid symbol name"
    argv = ["objdump", "-d", "-M", "intel"]
    if symbol:
        argv.append(f"--disassemble={symbol}")
    argv.extend(["--", str(p)])
    output = _run(argv)
    if symbol and not output.startswith("Error:") and "<" + symbol + ">:" not in output:
        return f"Symbol '{symbol}' was not found in disassembly (may be stripped). Try symbol='' or elf_symbols.\n{output[:1200]}"
    return output


_BINOPS = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
    ast.Div: operator.truediv, ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod, ast.Pow: operator.pow,
    ast.BitAnd: operator.and_, ast.BitOr: operator.or_,
    ast.BitXor: operator.xor, ast.LShift: operator.lshift,
    ast.RShift: operator.rshift,
}
_UNARYOPS = {ast.UAdd: operator.pos, ast.USub: operator.neg, ast.Invert: operator.invert}


def calculate(expression: str) -> str:
    """Evaluate basic arithmetic and integer/hex bit operations without eval()."""
    if len(expression) > 120:
        return "Error: expression too long"
    try:
        tree = ast.parse(expression, mode="eval")
        if sum(1 for _ in ast.walk(tree)) > 32:
            return "Error: expression too complex"

        def compute(node):
            if isinstance(node, ast.Constant) and type(node.value) in (int, float):
                result = node.value
            elif isinstance(node, ast.UnaryOp) and type(node.op) in _UNARYOPS:
                result = _UNARYOPS[type(node.op)](compute(node.operand))
            elif isinstance(node, ast.BinOp) and type(node.op) in _BINOPS:
                left, right = compute(node.left), compute(node.right)
                if isinstance(node.op, (ast.Pow, ast.LShift, ast.RShift)) and (right < 0 or right > 256):
                    raise ValueError("exponent/shift outside 0..256")
                result = _BINOPS[type(node.op)](left, right)
            else:
                raise ValueError("unsupported expression")
            if not isinstance(result, (int, float)) or abs(result) > 2**256:
                raise ValueError("result exceeds allowed range")
            return result

        return str(compute(tree.body))
    except (SyntaxError, ArithmeticError, TypeError, ValueError, OverflowError) as exc:
        return f"Error: {exc}"


def _exploit_path(path: str) -> Path:
    """Resolve an exploit.py destination without creating directories."""
    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        candidate = WORKSPACE / candidate
    if candidate.name != "exploit.py" or candidate.is_symlink():
        raise ValueError("destination must be a regular file named exploit.py")
    candidate = candidate.resolve()
    try:
        candidate.relative_to(WORKSPACE)
    except ValueError as exc:
        raise ValueError("exploit path must remain inside workspace/") from exc
    if not candidate.parent.is_dir():
        raise ValueError("destination directory must already exist inside workspace/")
    if candidate.exists() and not candidate.is_file():
        raise ValueError("destination is not a regular file")
    return candidate


_PWNTOOLS_NAMES = {
    "p8", "p16", "p32", "p64", "u8", "u16", "u32", "u64", "pack", "unpack", "flat",
    "ELF", "ROP", "process", "remote", "context", "log", "asm", "disasm", "shellcraft",
    "cyclic", "cyclic_find", "fmtstr_payload", "FmtStr", "sleep", "pause", "gdb",
    "args", "enhex", "unhex", "xor", "SigreturnFrame", "constants", "tube",
}


def _undefined_pwntools_names(tree: ast.AST) -> list[str]:
    """Common pwntools names that are used but never imported/defined (NameError at run)."""
    defined: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if any(alias.name == "*" for alias in node.names):
                if node.module == "pwn" or (node.module or "").startswith("pwnlib"):
                    return []
            defined.update(alias.asname or alias.name for alias in node.names)
        elif isinstance(node, ast.Import):
            defined.update((alias.asname or alias.name).split(".")[0] for alias in node.names)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            defined.add(node.name)
        elif isinstance(node, ast.arg):
            defined.add(node.arg)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            defined.add(node.id)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            defined.add(node.name)
    used = {node.id for node in ast.walk(tree)
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)}
    return sorted((used & _PWNTOOLS_NAMES) - defined)


# 0x-prefixed (%p) or bare (%lx / %016lx) little-endian words
_HEX_WORD_RE = re.compile(r"(?<![0-9A-Za-z])(?:0x)?([0-9a-fA-F]{8,16})(?![0-9A-Za-z])")


def _encoded_flag_hint(text: str) -> str | None:
    """Detect a flag leaked as little-endian hex words (e.g. %p output) and say so."""
    words = _HEX_WORD_RE.findall(text)
    if not words:
        return None
    decoded = b"".join(int(word, 16).to_bytes(8, "little").rstrip(b"\x00") for word in words)
    printable = decoded.decode("latin-1")
    match = re.search(r"[A-Za-z0-9_]{2,32}\{[^}\s]{0,64}\}?", printable)
    if not match:
        return None
    return ("The output contains a flag leaked as little-endian hex words (decoded fragment: "
            f"{match.group(0)[:48]!r}). Decode the leaked words inside the exploit "
            "(p64(int(word, 16))) and print the plaintext flag; hex output is not accepted.")


def _inspect_exploit(code: str, filename: str) -> dict:
    """Compile and inspect source without importing or executing it."""
    report = {"syntax_valid": False, "format_valid": False,
              "execution_tested": False, "errors": [], "warnings": []}
    if not code.strip():
        report["errors"].append("Code is empty.")
        return report
    if len(code.encode("utf-8")) > MAX_EXPLOIT_SIZE:
        report["errors"].append(f"Code exceeds {MAX_EXPLOIT_SIZE} UTF-8 bytes.")
        return report
    try:
        tree = ast.parse(code, filename=filename)
        compile(tree, filename, "exec")
    except (SyntaxError, ValueError) as exc:
        report["errors"].append(f"{type(exc).__name__}: {exc}")
        return report
    report["syntax_valid"] = True
    functions = {node.name for node in tree.body if isinstance(node, ast.FunctionDef)}
    missing = sorted({"start", "build_payload", "exploit", "main"} - functions)
    if missing:
        report["errors"].append("Missing top-level functions: " + ", ".join(missing))
    has_pwn = any(
        (isinstance(node, ast.ImportFrom) and node.module == "pwn") or
        (isinstance(node, ast.Import) and any(alias.name == "pwn" for alias in node.names))
        for node in tree.body
    )
    if not has_pwn:
        report["errors"].append("Import pwntools with 'from pwn import ...' or 'import pwn'.")
    has_entry = False
    for node in tree.body:
        if not isinstance(node, ast.If):
            continue
        test = node.test
        if not (isinstance(test, ast.Compare) and len(test.ops) == 1 and
                isinstance(test.ops[0], ast.Eq) and isinstance(test.left, ast.Name) and
                test.left.id == "__name__" and len(test.comparators) == 1 and
                isinstance(test.comparators[0], ast.Constant) and
                test.comparators[0].value == "__main__"):
            continue
        has_entry = any(isinstance(child, ast.Call) and isinstance(child.func, ast.Name)
                        and child.func.id == "main"
                        for statement in node.body for child in ast.walk(statement))
        if has_entry:
            break
    if not has_entry:
        report["errors"].append("Add if __name__ == '__main__': main().")
    missing_names = _undefined_pwntools_names(tree)
    if missing_names:
        report["errors"].append(
            "pwntools names used but never imported: " + ", ".join(missing_names)
            + ". Use 'from pwn import *' or import them explicitly.")
    report["format_valid"] = not report["errors"]
    placeholders = any(
        isinstance(node, ast.Pass) or
        (isinstance(node, ast.Constant) and node.value is Ellipsis) or
        (isinstance(node, ast.Name) and node.id == "NotImplementedError")
        for node in ast.walk(tree)
    )
    if placeholders or re.search(r"\b(?:TODO|FIXME)\b", code):
        report["warnings"].append("Draft contains placeholders; complete them using challenge evidence.")
    report["warnings"].append(
        "Static checks only: imports, addresses, offsets, I/O and exploit success are not verified."
    )
    return report


def get_exploit_template(binary_path: str, path: str = "exploit.py") -> str:
    """Return a pwntools scaffold for the intended destination; do not save it."""
    binary = _safe_file(binary_path)
    with binary.open("rb") as stream:
        if stream.read(4) != b"\x7fELF":
            return "Error: this template requires an ELF challenge binary"
    destination = _exploit_path(path)
    if destination == binary:
        return "Error: exploit destination must differ from the challenge binary"
    relative_binary = Path(os.path.relpath(binary, destination.parent)).as_posix()
    return '''#!/usr/bin/env python3
"""CTF exploit draft. Fill in payload and I/O from observed challenge evidence.

Requires pwntools. Run locally on Linux/WSL, or supply --host HOST --port PORT.
Static validation does not establish exploit success.
"""
import argparse
import math
from pathlib import Path

from pwn import *  # ELF, ROP, p64/u64, flat, asm, shellcraft, process, remote, ...

BINARY = (Path(__file__).resolve().parent / __BINARY_LITERAL__).resolve()


def start(options):
    if options.host is not None:
        return remote(options.host, options.port, timeout=options.timeout)
    return process([str(BINARY)], cwd=str(BINARY.parent))


def build_payload(elf):
    # TODO: Document observed offsets and use elf.symbols/elf.got/elf.plt as needed.
    # For multi-stage exploits, build later payloads in exploit() after reading leaks.
    # x86-64: system()/printf() need a 16-byte aligned stack. When returning into a
    # function, insert one bare 'ret' gadget first, e.g.
    #   ret = ROP(elf).find_gadget(["ret"]).address
    #   payload = b"A" * OFFSET + p64(ret) + p64(elf.symbols["win"])
    # (find_gadget returns a Gadget object: use .address, not the object itself).
    raise NotImplementedError("Payload requires verified challenge evidence")


def exploit(io, elf, payload):
    # TODO: Implement the observed protocol with bytes and bounded receive calls.
    # Do not call io.interactive(): run_exploit closes stdin. If you get a shell,
    # send a command such as b"cat flag*" and print what the target returns, e.g.
    # print(io.recvall(timeout=2).decode(errors="replace")). Only printed output
    # from the target can be verified as success. If the flag leaks as numbers
    # (e.g. %p format-string output), decode it in the script and print the text:
    #   print(b"".join(p64(int(x, 16)) for x in leaked_words))
    raise NotImplementedError("Implement challenge-specific I/O and result checks")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", help="Authorized challenge host; omit for local mode")
    parser.add_argument("--port", type=int)
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--log-level", choices=("debug", "info", "warning", "error"), default="info")
    options = parser.parse_args()
    if (options.host is None) != (options.port is None):
        parser.error("--host and --port must be provided together")
    if options.host is not None and (not options.host.strip() or not 1 <= options.port <= 65535):
        parser.error("Provide a nonempty host and a port in 1..65535")
    if not math.isfinite(options.timeout) or options.timeout <= 0:
        parser.error("--timeout must be a finite positive number")
    context.log_level = options.log_level
    context.timeout = options.timeout
    elf = context.binary = ELF(str(BINARY), checksec=False)
    payload = build_payload(elf)
    io = start(options)
    try:
        exploit(io, elf, payload)
    finally:
        io.close()


if __name__ == "__main__":
    main()
'''.replace("__BINARY_LITERAL__", repr(relative_binary))


def write_exploit(code: str, path: str = "exploit.py", expected_sha256: str = "") -> str:
    """Validate and save a script; revisions must match the existing file's hash."""
    destination = _exploit_path(path)
    report = _inspect_exploit(code, str(destination))
    if report["errors"]:
        return json.dumps({"status": "rejected", "validation": report}, ensure_ascii=False)
    data = code.encode("utf-8")
    digest = hashlib.sha256(data).hexdigest()
    current = _safe_file(str(destination)).read_bytes() if destination.exists() else None
    if current == data:
        status = "unchanged"
    else:
        if current is not None:
            current_hash = hashlib.sha256(current).hexdigest()
            if expected_sha256 != current_hash:
                return json.dumps({"status": "conflict", "current_sha256": current_hash,
                                   "error": "Read the existing script before revising it; pass its SHA-256 as expected_sha256."})
        elif expected_sha256:
            return json.dumps({"status": "conflict", "error": "Expected an existing script, but it is missing."})
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(mode="wb", dir=destination.parent,
                                             prefix=".exploit-", suffix=".tmp", delete=False) as stream:
                temporary = Path(stream.name)
                stream.write(data)
            # Recheck before replacement; creation uses an exclusive hard link.
            if current is None:
                os.link(temporary, destination)
            else:
                if destination.is_symlink() or not destination.is_file() or destination.read_bytes() != current:
                    return json.dumps({"status": "conflict", "error": "Script changed while preparing the update; read it again."})
                os.replace(temporary, destination)
            status = "saved"
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
    return json.dumps({"status": status, "path": destination.relative_to(WORKSPACE).as_posix(),
                       "bytes": len(data), "sha256": digest, "validation": report}, ensure_ascii=False)


def validate_exploit(path: str = "exploit.py") -> str:
    """Recheck a saved script without importing or running it."""
    destination = _safe_file(str(_exploit_path(path)))
    if destination.stat().st_size > MAX_EXPLOIT_SIZE:
        return "Error: exploit script exceeds the source size limit"
    data = destination.read_bytes()
    try:
        code = data.decode("utf-8")
    except UnicodeDecodeError:
        return "Error: exploit script must be UTF-8 text"
    report = _inspect_exploit(code, str(destination))
    return json.dumps({"status": "invalid" if report["errors"] else "validated",
                       "path": destination.relative_to(WORKSPACE).as_posix(),
                       "sha256": hashlib.sha256(data).hexdigest(), "validation": report}, ensure_ascii=False)


# ---------------------------------------------------------------------------
# Exploit execution and result verification
# ---------------------------------------------------------------------------

MAX_RUN_TIMEOUT = 120
DEFAULT_RUN_TIMEOUT = 60  # pwntools import alone can take ~10s on WSL /mnt/c
ATTEMPT_ROOT = (Path(__file__).resolve().parent / "logs" / "exploit_attempts").resolve()
_FLAG_RE = re.compile(r"(?<![A-Za-z0-9_])[A-Za-z0-9_]{2,32}\{[^{}\s\\'\"]{1,256}\}")
_ESCAPE_RE = re.compile(r"\\(?:x[0-9a-fA-F]{2}|[nrt0\\'\"])")
_RUN_CONFIG = {"enabled": True, "flag_format": None, "host": None, "port": None,
               "attempt_dir": None}
_ATTEMPTS: list[dict] = []


def configure_exploit_runs(*, enabled: bool = True, flag_format: str | None = None,
                           host: str | None = None, port: int | None = None,
                           attempt_dir: Path | None = None) -> None:
    """Set per-run options from the CLI and reset the attempt history."""
    pattern = re.compile(flag_format) if flag_format else None
    if (host is None) != (port is None):
        raise ValueError("host and port must be set together")
    _RUN_CONFIG.update(enabled=enabled, flag_format=pattern, host=host, port=port,
                       attempt_dir=Path(attempt_dir) if attempt_dir else None)
    _ATTEMPTS.clear()


def _flag_candidates(output: str, source: str) -> tuple[list[str], list[str]]:
    """Return (verified, rejected) flag-shaped strings from real process output.

    bytes reprs such as b'\\nDH{..}' are unescaped first so the escape letter is
    not glued to the flag. Strings that already appear in the exploit source or
    in a Python traceback line are rejected: they are not evidence of success.
    """
    traceback_lines = set()
    in_traceback = False
    for line in output.splitlines():
        if line.startswith("Traceback (most recent call last)"):
            in_traceback = True
        if in_traceback:
            traceback_lines.add(line)
            if line and not line.startswith(" ") and not line.startswith("Traceback"):
                in_traceback = False
    clean_lines = [line for line in output.splitlines() if line not in traceback_lines]
    text = _ESCAPE_RE.sub(" ", "\n".join(clean_lines))
    verified, rejected = [], []
    for match in dict.fromkeys(_FLAG_RE.findall(text)):
        pattern = _RUN_CONFIG["flag_format"]
        if match in source:
            rejected.append(match)
        elif pattern is not None and not pattern.fullmatch(match):
            rejected.append(match)
        else:
            verified.append(match)
    for line in traceback_lines:
        rejected.extend(m for m in _FLAG_RE.findall(_ESCAPE_RE.sub(" ", line)) if m not in rejected)
    return verified, rejected


def _record_attempt(source: str, record: dict, stdout: str, stderr: str) -> None:
    directory = _RUN_CONFIG["attempt_dir"]
    if directory is None:
        return
    try:
        target = Path(directory) / f"attempt_{record['attempt']:02d}"
        target.mkdir(parents=True, exist_ok=True)
        (target / "exploit.py").write_text(source, encoding="utf-8")
        (target / "stdout.txt").write_text(stdout, encoding="utf-8")
        (target / "stderr.txt").write_text(stderr, encoding="utf-8")
        (target / "result.json").write_text(json.dumps(record, indent=2, ensure_ascii=False),
                                            encoding="utf-8")
    except OSError:
        pass  # history is best-effort; never hide the run result from the agent


# Runs exploit.py as __main__, replacing tube.interactive() (which blocks until
# the target exits) with a bounded read that tries common flag commands.
_RUNNER = r"""
import runpy, sys
try:
    from pwnlib.tubes.tube import tube
except Exception:
    tube = None
if tube is not None:
    def _bounded_interactive(self, prompt=None):
        sys.stderr.write("[run_exploit] io.interactive() replaced: sending flag commands\n")
        try:
            self.sendline(b"cat flag* ./flag* /flag* /home/*/flag* 2>/dev/null; exit")
        except Exception:
            pass
        try:
            data = self.recvall(timeout=3)
        except Exception:
            data = b""
        sys.stdout.write(data.decode("utf-8", "replace"))
        sys.stdout.flush()
    tube.interactive = _bounded_interactive
script = sys.argv[1]
sys.argv = sys.argv[1:]
runpy.run_path(script, run_name="__main__")
"""


def run_exploit(path: str = "exploit.py", timeout: int = DEFAULT_RUN_TIMEOUT) -> str:
    """Run a validated exploit.py against the provided challenge and classify the result."""
    if not _RUN_CONFIG["enabled"]:
        return json.dumps({"status": "disabled",
                           "error": "Exploit execution is disabled for this run (--no-exec)."})
    if type(timeout) is not int or not 1 <= timeout <= MAX_RUN_TIMEOUT:
        return f"Error: timeout must be an integer between 1 and {MAX_RUN_TIMEOUT} seconds"
    script = _safe_file(str(_exploit_path(path)))
    data = script.read_bytes()
    try:
        source = data.decode("utf-8")
    except UnicodeDecodeError:
        return "Error: exploit script must be UTF-8 text"
    report = _inspect_exploit(source, str(script))
    if report["errors"]:
        return json.dumps({"status": "invalid", "validation": report}, ensure_ascii=False)

    argv = [sys.executable, "-c", _RUNNER, str(script)]
    if _RUN_CONFIG["host"] is not None:
        argv += ["--host", _RUN_CONFIG["host"], "--port", str(_RUN_CONFIG["port"])]
    env = dict(os.environ, PWNLIB_NOTERM="1", PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8")
    started = time.monotonic()
    timed_out = False
    try:
        proc = subprocess.Popen(argv, cwd=script.parent, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, encoding="utf-8", errors="replace", env=env,
                                start_new_session=(os.name == "posix"))
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            if os.name == "posix":
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            else:
                proc.kill()
            stdout, stderr = proc.communicate()
    except OSError as exc:
        return f"Error: could not start exploit with {sys.executable}: {exc}"
    elapsed = round(time.monotonic() - started, 2)

    verified, rejected = _flag_candidates(stdout + "\n" + stderr, source)
    code = proc.returncode
    if verified:
        status = "flag_captured"
    elif timed_out:
        status = "timeout"
    elif code is not None and code < 0:
        status = "crashed"
    elif code:
        status = "error"
    else:
        status = "completed_no_flag"

    hints = []
    combined = stdout + stderr
    if "not marked as executable" in combined or "Permission denied" in combined:
        hints.append("The challenge binary lacks execute permission; ask the user to chmod +x it.")
    if "ModuleNotFoundError: No module named 'pwn'" in combined:
        hints.append("pwntools is not installed in the agent's Python environment.")
    if "io.interactive() replaced" in stderr:
        hints.append("io.interactive() was replaced by a bounded 'cat flag*' read. Prefer sending "
                     "explicit commands and printing the received data yourself.")
    if timed_out:
        hints.append("The exploit hit the time limit. Check for unbounded recv/recvuntil calls; "
                     "if the output is empty, startup (pwntools import, asm) may be slow on this "
                     f"machine, so retry with a larger timeout (max {MAX_RUN_TIMEOUT}s).")
    if "SIGSYS" in combined:
        hints.append("The target died with SIGSYS: a seccomp filter blocked a syscall (often "
                     "execve). Use an open/read/write (ORW) payload instead of spawning a shell.")
    elif "SIGSEGV" in combined:
        hints.append("The target crashed with SIGSEGV: re-check the offset, addresses and stack "
                     "alignment (an extra 'ret' gadget on x86-64).")
    if not verified and (encoded := _encoded_flag_hint(combined)):
        hints.append(encoded)
    elif status == "completed_no_flag":
        hints.append("No flag in output. Print the data received from the target so it can be checked.")
    if rejected and not verified:
        hints.append("Flag-shaped strings were ignored because they come from the exploit "
                     "source, a traceback, or do not match the expected flag format.")

    previous = [{"attempt": a["attempt"], "status": a["status"], "sha256": a["sha256"][:12]}
                for a in _ATTEMPTS[-5:]]
    sha = hashlib.sha256(data).hexdigest()
    repeated = any(a["sha256"] == sha for a in _ATTEMPTS)
    if repeated:
        hints.append("This exact script was already run; change the approach before retrying.")
    record = {
        "attempt": len(_ATTEMPTS) + 1,
        "status": status,
        "path": script.relative_to(WORKSPACE).as_posix(),
        "sha256": sha,
        "exit_code": code,
        "timed_out": timed_out,
        "elapsed_seconds": elapsed,
        "target": (f"{_RUN_CONFIG['host']}:{_RUN_CONFIG['port']}"
                   if _RUN_CONFIG["host"] is not None else "local"),
        "flags": verified,
        "ignored_flag_like": rejected,
    }
    _ATTEMPTS.append(record)
    _record_attempt(source, record, stdout, stderr)
    half = MAX_OUTPUT // 2
    return json.dumps({**record, "stdout_tail": stdout[-half:], "stderr_tail": stderr[-half:],
                       "hints": hints, "previous_attempts": previous}, ensure_ascii=False)


def verified_flag(tool_name: str, result: str) -> str | None:
    """Return a flag only when run_exploit observed it in real process output."""
    if tool_name != "run_exploit":
        return None
    try:
        data = json.loads(result)
    except (TypeError, ValueError):
        return None
    if isinstance(data, dict) and data.get("status") == "flag_captured" and data.get("flags"):
        return str(data["flags"][0])
    return None


TOOL_FUNCTIONS = {
    "list_files": list_files,
    "file_info": file_info,
    "read_file": read_file,
    "elf_headers": elf_headers,
    "elf_symbols": elf_symbols,
    "extract_strings": extract_strings,
    "disassemble": disassemble,
    "calculate": calculate,
    "get_exploit_template": get_exploit_template,
    "write_exploit": write_exploit,
    "validate_exploit": validate_exploit,
    "run_exploit": run_exploit,
}


def _schema(name: str, description: str, properties: dict, required: list[str]) -> dict:
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": {
                "type": "object",
                "properties": properties,
                "required": required,
            },
        },
    }


_PATH = {
    "type": "string",
    "description": "Path to a challenge file, relative to workspace/ or absolute within workspace/. Do not use project paths outside workspace/.",
}

TOOL_SCHEMAS: list[dict] = [
    _schema("list_files", "List available challenge files inside workspace/.", {}, []),
    _schema("file_info", "Identify a challenge file's type, size, architecture hints.", {"path": _PATH}, ["path"]),
    _schema("read_file", "Read a UTF-8 challenge source or text file (not a binary).", {"path": _PATH}, ["path"]),
    _schema("elf_headers", "Read ELF header and program headers using readelf. Use for architecture, PIE type and GNU_STACK/RELRO clues; do not infer full checksec from this alone.", {"path": _PATH}, ["path"]),
    _schema("elf_symbols", "List functions and symbols from an ELF file, optionally filtered.", {
        "path": _PATH,
        "keyword": {"type": "string", "description": "Optional case-insensitive name substring"},
    }, ["path"]),
    _schema("extract_strings", "Show printable strings in a challenge file, optionally filtered. This is not the complete file content.", {
        "path": _PATH,
        "keyword": {"type": "string", "description": "Optional case-insensitive substring"},
    }, ["path"]),
    _schema("disassemble", "Disassemble an ELF symbol with objdump in Intel syntax; default 'main'. Use empty symbol for the first part of full disassembly.", {
        "path": _PATH,
        "symbol": {"type": "string", "description": "ELF symbol name (default main), or empty string for full excerpt"},
    }, ["path"]),
    _schema("calculate", "Basic arithmetic and integer bitwise operations, including hex addresses. No Python function calls.", {
        "expression": {"type": "string", "description": "Expression, e.g. '2 ** 10' or '0x401000 + 0x30'"},
    }, ["expression"]),
    _schema("get_exploit_template", "Get a pwntools exploit scaffold after inspecting the challenge. Does not save or execute code. Supply the intended output path so the binary path remains correct. Implement start, build_payload, exploit and main using observed evidence; do not invent offsets or addresses.", {
        "binary_path": _PATH,
        "path": {"type": "string", "description": "Intended workspace-relative output, e.g. shell_basic/exploit.py; default exploit.py. Parent directory must exist."},
    }, ["binary_path"]),
    _schema("write_exploit", "Save full UTF-8 Python source to workspace/**/exploit.py after syntax and format checks. Include pwntools imports, start/build_payload/exploit/main functions and a main guard. No Markdown fences. Draft placeholders are reported. Does not execute code or prove success. Revisions require the existing file's SHA-256; identical retries are harmless. Then call validate_exploit.", {
        "code": {"type": "string", "description": "Complete Python source, at most 64 KiB encoded as UTF-8."},
        "path": {"type": "string", "description": "Workspace-relative exploit.py path matching the template path; default exploit.py."},
        "expected_sha256": {"type": "string", "description": "For revisions, the SHA-256 of the existing script returned by validate_exploit or write_exploit. Omit for a new file."},
    }, ["code"]),
    _schema("validate_exploit", "Check a saved exploit.py's Python syntax and standard structure without importing or executing it. Returns errors, placeholder warnings and SHA-256. Fix errors via write_exploit using this hash. Static validation does not verify dependencies, offsets, protocol behavior or exploit success.", {
        "path": {"type": "string", "description": "Workspace-relative exploit.py path; default exploit.py."},
    }, []),    _schema("run_exploit", "Execute a saved, validated exploit.py against the provided authorized challenge (local process, or the remote target configured by the user). stdin is closed; io.interactive() is replaced by a bounded 'cat flag*' read, so prefer sending explicit commands and printing received data. Returns status (flag_captured, completed_no_flag, error, crashed, timeout), exit code, output tails, hints and previous attempts. Only flags seen in real process output count; strings from the exploit source or tracebacks are ignored.", {
        "path": {"type": "string", "description": "Workspace-relative exploit.py path; default exploit.py."},
        "timeout": {"type": "integer", "description": "Seconds before the exploit is killed, 1-120; default 60 (pwntools startup can be slow)."},
    }, []),
]


def call_tool(name: str, arguments: dict) -> str:
    """Stable interface expected by core.py; return errors as text to the LLM."""
    fn = TOOL_FUNCTIONS.get(name)
    if fn is None:
        return f"Unknown tool: '{name}'"
    if not isinstance(arguments, dict):
        return "Error: tool arguments must be a JSON object"
    try:
        return str(fn(**arguments))
    except Exception as exc:
        return f"Tool '{name}' raised an error: {exc}"
