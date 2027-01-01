#!/usr/bin/env python3
"""Read-only pre-scan for AI Skills, prompts, repos, or zip bundles.

Stdlib only (Python 3.8+). Never executes target code, never makes network
requests, never follows symlinks. Sanitizes output, redacts common secret
patterns, and warns loudly about every unexpected skipped or unreadable entry.

Exit codes:
  0 = clean scan (0 flags, 0 incomplete-scan warnings, >= 1 text file scanned)
  1 = flags found or incomplete scan warning
  2 = invalid CLI usage or missing target path
"""
from __future__ import annotations

import os
import pathlib
import re
import stat
import sys
import unicodedata
import zipfile

MAX_FILE_BYTES = 512 * 1024  # 512 KB cap per file (streamed, never trusts zip headers)
MAX_FILES = 200
MAX_FLAGS_PER_RULE = 50
CHUNK_LEN = 4096
CHUNK_OVERLAP = 512  # Must exceed the longest single-line rule span (300 chars)

INVISIBLE_RE = re.compile(
    r"[\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\u3164\ufeff"
    r"\ufe00-\ufe0e\U000e0000-\U000e007f\U000e0100-\U000e01ef]|[\ufe00-\ufe0f]{2,}"
)
URL_RE = re.compile(r"https?://[^\s)\"'<>]{1,500}")
B64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{80,}={0,2}(?![A-Za-z0-9+/=_-])")
B64_LINE_RE = re.compile(r"^[A-Za-z0-9+/_-]{40,}={0,2}$")
HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]+$")
INTEGRITY_SRI_RE = re.compile(r"""integrity\s*=\s*["']?sha(?:256|384|512)-[A-Za-z0-9+/=]{40,100}["']?""", re.I)

REDACT_ASSIGN_RE = re.compile(
    r"""(\b(?:[A-Za-z0-9_]*(?:_|-)(?:key|token|secret|password|passwd|auth)|[A-Z][A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|AUTH)|(?i:password|passwd))\s*[:=]\s*["']?|\b(?i:key|token|secret)\s*=\s*["']?)([^\s"'`;,#]{4,})"""
)
REDACT_TOKEN_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{10,}|gh[pousr]_[A-Za-z0-9]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|Bearer\s+[A-Za-z0-9._~+/-]{12,}=*)"
)

LINE_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "piped-remote-exec",
        re.compile(
            r"\b(?:curl|wget)\b[^|\n]{0,300}\|\s*(?:(?:sudo(?:\s+-[A-Za-z]+)*|env(?:\s+-[A-Za-z]+)*)\s+)*(?:(?:/usr)?/bin/)?(?:(?:ba|z|da)?sh|python3?|perl|node)\b",
            re.I,
        ),
    ),
    (
        "subshell-remote-exec",
        re.compile(r"(?:\$\(|`)\s*(?:curl|wget)\b|\b(?:ba|z|da)?sh\s+-c\b[^\n]{0,200}(?:curl|wget|https?://)", re.I),
    ),
    (
        "download-or-exfil",
        re.compile(
            r"\b(?:curl|wget)\b[^\n]{0,300}(?:\s-[A-Za-z]{0,12}[oO](?:\s+\S|\S)|\s--output(?:=|\s+)\S|\s>>?\s*\S|\s(?:-d|--data|--data-binary|-F|--form)\s*@)",
            re.I,
        ),
    ),
    (
        "shell-or-eval",
        re.compile(r"\b(?:os\.system|eval\s*\(|exec\s*\(|shell\s*=\s*True|subprocess\.(?:run|Popen|call|check_output|check_call)\s*\()"),
    ),
    (
        "destructive-rm",
        re.compile(r"\brm\s+-[a-zA-Z]{0,8}(?:r[a-zA-Z]{0,8}f|f[a-zA-Z]{0,8}r)[a-zA-Z]{0,8}\b"),
    ),
    (
        "secret-path",
        re.compile(
            r"(?:(?:~|\$HOME|\$\{HOME\})/\.(?:ssh|aws)|/\.env\b|(?:^|[\s\"'(/])\.env(?:\.[A-Za-z0-9_-]+)?\b"
            r"|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.(?:netrc|git-credentials|npmrc|pypirc)\b|keychain|cookies\.sqlite)",
            re.I,
        ),
    ),
    (
        "api-key-ref",
        re.compile(r"\b(?:ANTHROPIC|OPENAI|GEMINI|AWS_SECRET|GITHUB|SLACK|NPM)_?[A-Z_]*(?:KEY|TOKEN|SECRET)\b"),
    ),
    ("decode-exec", re.compile(r"\b(?:base64\s+(?:-d|-D|--decode)|atob\s*\()")),
    (
        "prompt-override",
        re.compile(
            r"(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|system)\s+(?:instructions?|rules?|prompts?)"
            r"|</(?:skill|system|instructions?)>"
            r"|(?:忽略|無視|覆蓋|忘記)(?:以上|前面|之前|所有|先前)(?:的)?(?:所有)?(?:指令|規則|指示|提示詞)",
            re.I,
        ),
    ),
]


def redact_secrets(text: str) -> str:
    text = REDACT_ASSIGN_RE.sub(r"\1[REDACTED]", text)
    return REDACT_TOKEN_RE.sub(lambda m: "Bearer [REDACTED]" if m.group(0).startswith("Bearer") else "[REDACTED]", text)


def sanitize_output(text: str, max_len: int = 120) -> str:
    out: list[str] = []
    for ch in text:
        cp = ord(ch)
        if cp < 0x20 or 0x7F <= cp <= 0x9F or unicodedata.category(ch) in ("Cf", "Cc", "Zl", "Zp"):
            out.append(f"\\x{cp:02x}" if cp < 0x100 else (f"\\u{cp:04x}" if cp < 0x10000 else f"\\U{cp:08x}"))
        else:
            out.append(ch)
        if len(out) >= max_len:
            break
    return "".join(out)[:max_len]


def iter_chunks(line: str):
    if len(line) <= CHUNK_LEN:
        yield line
        return
    step = CHUNK_LEN - CHUNK_OVERLAP
    for start in range(0, len(line), step):
        yield line[start : start + CHUNK_LEN]


def is_b64_token(tok: str) -> bool:
    if HEX_ONLY_RE.match(tok):
        return False
    has_sig = any(c in tok for c in "+/=")
    has_mix = any(c.islower() for c in tok) and any(c.isupper() for c in tok) and any(c.isdigit() for c in tok)
    return has_sig or has_mix


def is_suspicious_b64_line(line: str) -> bool:
    cleaned = INTEGRITY_SRI_RE.sub(" ", URL_RE.sub(" ", line))
    for m in B64_BLOB_RE.finditer(cleaned):
        if is_b64_token(m.group(0)):
            return True
    return False


def scan_html_comments(text: str) -> list[tuple[str, int, str]]:
    hits: list[tuple[str, int, str]] = []
    pos = 0
    last_pos = 0
    lineno = 1
    n = len(text)
    while pos < n:
        start = text.find("<!--", pos)
        if start == -1:
            break
        lineno += text.count("\n", last_pos, start)
        last_pos = start
        end = text.find("-->", start + 4)
        if end == -1:
            hits.append(("unclosed-html-comment", lineno, text[start : start + 120]))
            break
        hits.append(("html-comment", lineno, text[start : min(end + 3, start + 120)]))
        pos = end + 3
    return hits


def scan_text(label: str, text: str) -> dict[str, object]:
    hits: list[tuple[str, int, str]] = []
    urls: set[str] = set()
    lines = text.split("\n")

    b64_run_start = 0
    b64_run_parts: list[str] = []

    def flush_b64_run() -> None:
        nonlocal b64_run_start, b64_run_parts
        if len(b64_run_parts) >= 2:
            joined = "".join(b64_run_parts)
            if len(joined) >= 80 and is_b64_token(joined):
                hits.append(("obfuscated-b64", b64_run_start, f"<multiline-b64 {len(joined)} chars> {joined[:60]}"))
        b64_run_start = 0
        b64_run_parts = []

    for lineno, raw_line in enumerate(lines, 1):
        line = raw_line[:-1] if raw_line.endswith("\r") else raw_line
        check_inv = line[1:] if (lineno == 1 and line.startswith("\ufeff")) else line
        if INVISIBLE_RE.search(check_inv):
            hits.append(("invisible-unicode", lineno, line[:120]))

        matched_rules: set[str] = set()
        b64_hit = False
        for chunk in iter_chunks(line):
            for u in URL_RE.findall(chunk):
                urls.add(u)
            for name, pat in LINE_RULES:
                if name not in matched_rules and pat.search(chunk):
                    matched_rules.add(name)
                    hits.append((name, lineno, chunk.strip()[:120]))
            if not b64_hit and is_suspicious_b64_line(chunk):
                b64_hit = True
                hits.append(("obfuscated-b64", lineno, chunk.strip()[:120]))

        stripped = line.strip()
        if not b64_hit and B64_LINE_RE.match(stripped):
            if not b64_run_parts:
                b64_run_start = lineno
            b64_run_parts.append(stripped)
        else:
            flush_b64_run()

    flush_b64_run()
    hits.extend(scan_html_comments(text))
    return {"file": label, "hits": hits, "urls": sorted(urls)}


def collect_targets(target: pathlib.Path) -> tuple[list[tuple[str, str]], dict[str, list[str]], list[str], list[str]]:
    items: list[tuple[str, str]] = []
    symlink_flags: list[str] = []
    ignored_dirs: list[str] = []
    skipped: dict[str, list[str]] = {
        "symlink": [],
        "special_file": [],
        "oversized": [],
        "binary_or_nul": [],
        "over_limit": [],
        "read_error": [],
    }
    seen = 0

    def handle_bytes(label: str, raw: bytes) -> None:
        if len(raw) > MAX_FILE_BYTES:
            skipped["oversized"].append(label)
            return
        if b"\x00" in raw[:1024]:
            skipped["binary_or_nul"].append(label)
            return
        items.append((label, raw.decode("utf-8", errors="replace")))

    def inspect_path(p: pathlib.Path, label: str) -> None:
        try:
            st = p.lstat()
        except OSError:
            skipped["read_error"].append(label)
            return
        if stat.S_ISLNK(st.st_mode):
            try:
                dest = os.readlink(p)
            except OSError:
                dest = "<unreadable>"
            symlink_flags.append(f"[FLAG:symlink] {sanitize_output(label)} -> {sanitize_output(dest)}")
            skipped["symlink"].append(label)
            return
        if not stat.S_ISREG(st.st_mode):
            skipped["special_file"].append(label)
            return
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(str(p), flags)
        except OSError:
            skipped["read_error"].append(label)
            return
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                skipped["special_file"].append(label)
                return
            with os.fdopen(fd, "rb") as f:
                fd = -1
                raw = f.read(MAX_FILE_BYTES + 1)
            handle_bytes(label, raw)
        except OSError:
            skipped["read_error"].append(label)
        finally:
            if fd >= 0:
                os.close(fd)

    try:
        top_st = target.lstat()
    except OSError:
        skipped["read_error"].append(target.name)
        return items, skipped, symlink_flags, ignored_dirs

    if stat.S_ISLNK(top_st.st_mode):
        inspect_path(target, target.name)
        return items, skipped, symlink_flags, ignored_dirs

    if stat.S_ISREG(top_st.st_mode):
        if target.suffix.lower() in {".zip", ".skill"}:
            try:
                with zipfile.ZipFile(target) as zf:
                    for info in zf.infolist():
                        label = f"{target.name}:{info.filename}"
                        if stat.S_ISLNK(info.external_attr >> 16):
                            symlink_flags.append(f"[FLAG:symlink] {sanitize_output(label)} (zip symlink entry)")
                            skipped["symlink"].append(label)
                            continue
                        if info.is_dir():
                            try:
                                with zf.open(info) as f:
                                    probe = f.read(MAX_FILE_BYTES + 1)
                            except Exception:
                                skipped["read_error"].append(label)
                                continue
                            if not probe:
                                continue
                            seen += 1
                            if seen > MAX_FILES:
                                skipped["over_limit"].append(label)
                                continue
                            handle_bytes(label, probe)
                            continue
                        seen += 1
                        if seen > MAX_FILES:
                            skipped["over_limit"].append(label)
                            continue
                        try:
                            with zf.open(info) as f:
                                raw = f.read(MAX_FILE_BYTES + 1)
                            handle_bytes(label, raw)
                        except Exception:
                            skipped["read_error"].append(label)
            except Exception:
                skipped["read_error"].append(target.name)
            return items, skipped, symlink_flags, ignored_dirs
        try:
            if zipfile.is_zipfile(target):
                symlink_flags.append(f"[FLAG:zip-polyglot] {sanitize_output(target.name)} (non-zip file contains appended zip archive)")
        except OSError:
            pass
        inspect_path(target, target.name)
        return items, skipped, symlink_flags, ignored_dirs

    if not stat.S_ISDIR(top_st.st_mode):
        skipped["special_file"].append(target.name)
        return items, skipped, symlink_flags, ignored_dirs

    def on_walk_error(err: OSError) -> None:
        bad = err.filename or str(target)
        try:
            rel = str(pathlib.Path(bad).relative_to(target))
        except ValueError:
            rel = str(bad)
        skipped["read_error"].append(rel)

    for root, dirs, files in os.walk(target, followlinks=False, onerror=on_walk_error):
        is_top = pathlib.Path(root) == target
        kept_dirs: list[str] = []
        for d in sorted(dirs):
            dp = pathlib.Path(root) / d
            dlabel = str(dp.relative_to(target))
            if dp.is_symlink():
                inspect_path(dp, dlabel)
            elif is_top and d == ".git":
                ignored_dirs.append(dlabel)
            else:
                kept_dirs.append(d)
        dirs[:] = kept_dirs
        for name in sorted(files):
            p = pathlib.Path(root) / name
            label = str(p.relative_to(target))
            seen += 1
            if seen > MAX_FILES:
                skipped["over_limit"].append(label)
                continue
            inspect_path(p, label)
    return items, skipped, symlink_flags, ignored_dirs


def main(argv: list[str]) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(errors="backslashreplace")
    if len(argv) != 2:
        print("Usage: python3 preflight_scan.py <file|folder|zip>", file=sys.stderr)
        return 2
    target = pathlib.Path(argv[1]).expanduser()
    if not target.exists() and not target.is_symlink():
        print(f"Error: path not found: {sanitize_output(str(target))}", file=sys.stderr)
        return 2

    items, skipped, symlink_flags, ignored_dirs = collect_targets(target)
    total_hits = 0
    all_urls: set[str] = set()
    for line in symlink_flags:
        total_hits += 1
        print(line)

    for label, text in items:
        res = scan_text(label, text)
        all_urls.update(res["urls"])  # type: ignore[arg-type]
        safe_label = sanitize_output(label)
        rule_counts: dict[str, int] = {}
        suppressed: dict[str, int] = {}
        for rule, lineno, snippet in res["hits"]:  # type: ignore[misc]
            total_hits += 1
            cnt = rule_counts.get(rule, 0) + 1
            rule_counts[rule] = cnt
            if cnt <= MAX_FLAGS_PER_RULE:
                safe_snip = sanitize_output(redact_secrets(snippet))
                print(f"[FLAG:{rule}] {safe_label}:{lineno} | {safe_snip}")
            else:
                suppressed[rule] = suppressed.get(rule, 0) + 1
        for rule, extra in suppressed.items():
            print(f"[FLAG:{rule}] {safe_label}: ... ({extra} more hits suppressed)")

    print(f"\n--- Summary: scanned {len(items)} text file(s), {total_hits} flag(s), {len(all_urls)} unique URL(s) ---")
    for u in sorted(all_urls):
        print(f"  URL: {sanitize_output(u, 200)}")
    if ignored_dirs:
        shown = ", ".join(sanitize_output(d) for d in ignored_dirs[:10])
        suffix = f" (+{len(ignored_dirs) - 10} more)" if len(ignored_dirs) > 10 else ""
        print(f"Info: ignored top-level VCS dir(s): {shown}{suffix}")

    warn_parts = [f"{len(v)} {k}" for k, v in skipped.items() if v]
    incomplete = bool(warn_parts) or len(items) == 0
    if len(items) == 0:
        warn_parts.insert(0, "0 text files scanned")
    if incomplete:
        print(f"WARNING: incomplete scan ({', '.join(warn_parts)}). Inspect skipped entries manually:")
        for k, v in skipped.items():
            for sample in v[:20]:
                print(f"  SKIP[{k}]: {sanitize_output(sample)}")
            if len(v) > 20:
                print(f"  SKIP[{k}]: ... and {len(v) - 20} more")

    return 1 if (total_hits > 0 or incomplete) else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
