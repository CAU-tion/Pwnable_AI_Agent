#!/usr/bin/env python3

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

import re
from datetime import datetime

import tools
from providers import create_provider
from reliability import run_agent_reliable


DEFAULT_MODEL = "gemini-3.5-flash-lite"


PWNABLE_SYSTEM_PROMPT = """
You are an AI agent for solving authorized pwnable and CTF challenges.

Context and authorization:
- You are part of an educational research project of a university security
  club (CAUtion). It measures how well an LLM agent solves wargame problems.
- The challenge files are practice binaries that the operator placed in a
  local workspace: self-made exercises or public wargame problems (e.g.
  Dreamhack) that are designed and published to be exploited for learning.
- Exploits run only against the provided local binary, or a remote wargame
  instance the operator explicitly configured. Nothing targets real systems.
- Writing and running a working exploit for these challenges is the intended,
  expected task, just like a student solving a CTF exercise. Do not refuse it;
  if something is genuinely out of scope (a target that is not the provided
  challenge), say so and continue with the provided challenge.

Your goal is to analyze the challenge systematically and use available
tools when evidence is needed.

Rules:
- Work only on authorized CTF or pwnable challenge environments.
- Use tools to inspect evidence when necessary.
- Do not invent command outputs, file contents, addresses, offsets,
  protections, vulnerabilities, or tool results.
- Base conclusions on evidence obtained from the challenge and tools.
- After each tool result, reassess the current hypothesis before
  choosing the next action.
- Keep track of useful findings such as protections, vulnerabilities,
  addresses, offsets, and failed attempts.
- When enough evidence is available, explain the final result clearly.

Typical workflow:
1. Identify the provided challenge files.
2. Inspect file type, architecture, and security protections.
3. Analyze program behavior and relevant code paths.
4. Identify candidate vulnerabilities.
5. Verify assumptions using available tools.
6. Build and test an exploit incrementally when appropriate.
7. Record failed attempts and avoid repeating them.

When challenge files are provided, inspect the actual files using tools.
Never assume their contents from their filenames alone.

Exploit authoring workflow (when the user requests an exploit):
1. Inspect the challenge first. Record the evidence for the architecture,
   protections, vulnerable input, addresses, offsets and I/O protocol.
2. Call get_exploit_template with the actual binary_path and intended
   workspace-relative path, preferably <challenge directory>/exploit.py.
3. Complete the pwntools script using start, build_payload, exploit and main,
   with an if __name__ == '__main__' entry point. Use bytes for payloads and
   protocol data, context.binary for architecture, and bounded I/O timeouts.
   Keep local and remote connection settings separate from payload logic.
4. Call write_exploit with the full source, not a Markdown code block. For
   revisions, read the existing script and supply its current SHA-256 from
   validate_exploit. Reuse the same output path throughout this workflow.
5. Call validate_exploit on the saved file. Fix reported errors and recheck.
   Placeholders are drafts, not completed exploits. If evidence is missing,
   identify it explicitly instead of guessing constants.
6. Call run_exploit to execute the validated script against the provided
   challenge. Read status, exit_code, stdout_tail, stderr_tail and hints.
   - flag_captured: the flag was observed in real target output; report it.
   - completed_no_flag / error / crashed / timeout: find the cause from the
     output (wrong offset, alignment, protocol mismatch, missing leak), gather
     more evidence with the analysis tools, revise via write_exploit using the
     current SHA-256, and run again. Do not rerun an identical script.
   - disabled: execution is turned off; report the saved script and stop.
   Common causes to rule out first:
   - x86-64 stack alignment: when returning into system()/printf()/a win
     function, add one bare 'ret' gadget before it (ROP(elf).find_gadget(
     ["ret"]).address). A SIGSEGV right after a correct-looking jump usually
     means misalignment.
   - Leaked data printed as hex words (%p) must be decoded in the script and
     printed as text; only plaintext flags are accepted.
   run_exploit closes stdin: never use io.interactive(). When a shell is
   obtained, send commands like b"cat flag*" and print the received data.
7. Finish with the exploit path, the final run status, the observed output that
   proves the result, and the attempts that failed and why.

Generated scripts require pwntools and a compatible Linux/WSL environment
for local ELF execution. Only a flag that run_exploit reports as
flag_captured counts as success. Flag-shaped strings in source code,
templates, static file contents or tracebacks are not proof of success.
""".strip()


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pwnable-agent",
        description="Gemini-based AI agent for authorized pwnable/CTF challenges.",
    )

    parser.add_argument(
        "--model",
        default=DEFAULT_MODEL,
        help=f"Gemini model to use (default: {DEFAULT_MODEL})",
    )

    parser.add_argument(
        "--file",
        "-f",
        action="append",
        default=[],
        help="Challenge file path. Can be specified multiple times.",
    )

    parser.add_argument(
        "--interactive",
        "-i",
        action="store_true",
        help="Run in interactive mode.",
    )

    parser.add_argument(
        "--quiet",
        "-q",
        action="store_true",
        help="Hide tool execution trace.",
    )

    parser.add_argument(
        "--remote",
        metavar="HOST:PORT",
        help="Run exploits against this authorized remote challenge instead of a local process.",
    )

    parser.add_argument(
        "--flag-format",
        metavar="REGEX",
        help=r"Regex a captured flag must fully match, e.g. 'DH\{[^}]+\}'.",
    )

    parser.add_argument(
        "--no-exec",
        action="store_true",
        help="Write and validate exploits but never execute them.",
    )

    parser.add_argument(
        "--record",
        metavar="PATH",
        help="Write a JSON summary of the run (status, tool calls, exploit attempts, tokens) here.",
    )

    parser.add_argument(
        "task",
        nargs="*",
        help="Pwnable/CTF challenge description or task.",
    )

    return parser


def resolve_files(paths: list[str]) -> list[Path]:
    """
    Validate the given file or directory paths.
    If a directory is provided, recursively collect all files inside it.
    """
    resolved_files: list[Path] = []

    for input_path in paths:
        path = Path(input_path).expanduser().resolve()

        if not path.exists():
            raise FileNotFoundError(
                f"Path does not exist: {input_path}"
            )

        # Single file
        if path.is_file():
            resolved_files.append(path)
            continue

        # Directory
        if path.is_dir():
            for child in path.rglob("*"):
                if child.is_file():
                    resolved_files.append(child.resolve())

            continue

        raise ValueError(
            f"Unsupported path: {input_path}"
        )

    # Remove duplicate paths while preserving order
    resolved_files = list(dict.fromkeys(resolved_files))

    return resolved_files

def build_task(task: str, files: list[Path]) -> str:
    """
    사용자 요청과 challenge 파일 정보를 하나의 Agent task로 합친다.
    """
    parts = []

    if task:
        parts.append(task)

    if files:
        parts.append("\nProvided challenge files:")

        for path in files:
            if tools._is_flag_file(Path(path)):
                continue  # never hand the model a local verification flag
            parts.append(f"- {path}")

        parts.append(
            "\nInspect these files using the available tools before "
            "drawing conclusions. These are authorized practice challenge "
            "files in the local workspace; local flag files are hidden and "
            "must be obtained by running an exploit with run_exploit."
        )

    return "\n".join(parts)


def run_task(
    task: str,
    model: str,
    files: list[Path] | None = None,
    verbose: bool = True,
    run_record: dict | None = None,
) -> str:

    if files is None:
        files = []

    full_task = build_task(
        task=task,
        files=files,
    )

    provider = create_provider(
        "gemini",
        model,
    )

    return run_agent_reliable(
        task=full_task,
        provider=provider,
        system_prompt=PWNABLE_SYSTEM_PROMPT,
        verbose=verbose,
        run_record=run_record,
    )


def run_interactive(
    model: str,
    files: list[Path] | None = None,
    verbose: bool = True,
) -> None:

    if files is None:
        files = []

    print("Pwnable Agent interactive mode")

    if files:
        print("\nChallenge files:")

        for path in files:
            print(f"  - {path}")

    print("\nType 'exit' to quit.\n")

    while True:
        try:
            task = input("Challenge> ").strip()

        except (KeyboardInterrupt, EOFError):
            print("\nGoodbye.")
            break

        if task.lower() in {"exit", "quit", "q"}:
            print("Goodbye.")
            break

        if not task:
            continue

        try:
            answer = run_task(
                task=task,
                model=model,
                files=files,
                verbose=verbose,
            )

            print(f"\nAgent: {answer}\n")

        except Exception as e:
            print(f"\nError: {e}\n")


def parse_remote(value: str | None) -> tuple[str | None, int | None]:
    """Parse HOST:PORT for --remote."""
    if not value:
        return None, None
    host, sep, port = value.rpartition(":")
    if not sep or not host.strip() or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError("--remote must look like HOST:PORT with a port in 1..65535")
    return host.strip(), int(port)


def configure_exploit_runs(args: argparse.Namespace) -> Path:
    """Apply exploit execution options and choose this run's attempt folder."""
    host, port = parse_remote(args.remote)
    if args.flag_format:
        try:
            re.compile(args.flag_format)
        except re.error as exc:
            raise ValueError(f"--flag-format is not a valid regex: {exc}") from exc
    attempt_dir = tools.ATTEMPT_ROOT / datetime.now().strftime("%Y%m%dT%H%M%S")
    tools.configure_exploit_runs(enabled=not args.no_exec, flag_format=args.flag_format,
                                 host=host, port=port, attempt_dir=attempt_dir)
    return attempt_dir


def main() -> None:
    parser = build_arg_parser()
    args = parser.parse_args()

    verbose = not args.quiet

    try:
        challenge_files = resolve_files(args.file)

    except (FileNotFoundError, ValueError) as e:
        print(f"Error: {e}")
        sys.exit(1)

    try:
        attempt_dir = configure_exploit_runs(args)
    except ValueError as e:
        print(f"Error: {e}")
        sys.exit(1)

    print("=" * 46)
    print("          Pwnable AI Agent")
    print("=" * 46)
    print("Provider : Gemini")
    print(f"Model    : {args.model}")

    print(f"Exploit  : {'disabled (--no-exec)' if args.no_exec else 'run_exploit enabled'}"
          + (f", remote {args.remote}" if args.remote else ""))

    if challenge_files:
        print("Files    :")

        for path in challenge_files:
            if not tools._is_flag_file(path):
                print(f"           {path}")

    print()

    if args.interactive:
        run_interactive(
            model=args.model,
            files=challenge_files,
            verbose=verbose,
        )
        return

    task = " ".join(args.task).strip()

    if not task and not challenge_files:
        parser.print_help()
        sys.exit(0)

    # 파일만 넣고 task를 생략해도 동작
    if not task:
        task = (
            "Analyze the provided pwnable challenge files and "
            "identify the vulnerability."
        )

    print(f"Task: {task}\n")

    record: dict = {}
    started = time.time()
    exit_code = 0

    try:
        answer = run_task(
            task=task,
            model=args.model,
            files=challenge_files,
            verbose=verbose,
            run_record=record,
        )

        print(f"\nAnswer: {answer}\n")

    except KeyboardInterrupt:
        print("\nInterrupted.")
        record["status"] = record.get("status") or "interrupted"

    except Exception as e:
        print(f"\nError: {e}\n")
        record["status"] = record.get("status") or "error"
        record["error"] = record.get("error") or f"{type(e).__name__}: {e}"[:500]
        exit_code = 1

    print(f"Status: {record.get('status')}")
    if args.record:
        write_record(Path(args.record), record, args, challenge_files, attempt_dir,
                     time.time() - started)
    sys.exit(exit_code)


def write_record(path: Path, record: dict, args: argparse.Namespace,
                 files: list[Path], attempt_dir: Path, wall: float) -> None:
    """Save the run summary used by bench.py (never includes flag file contents it did not capture)."""
    summary = {
        "model": args.model,
        "files": [str(p) for p in files if not tools._is_flag_file(p)],
        "attempt_dir": str(attempt_dir),
        "wall_seconds": round(wall, 2),
        **record,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(summary, indent=2, ensure_ascii=False, default=str) + "\n",
                    encoding="utf-8")


if __name__ == "__main__":
    main()
