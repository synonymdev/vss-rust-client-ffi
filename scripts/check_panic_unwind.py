#!/usr/bin/env python3
"""Fails if a mobile build of the bindings would abort on panic.

UniFFI turns a Rust panic into a Kotlin or Swift error only when the library unwinds.
Needs Python 3.11+ for `tomllib`.
"""

import re
import shlex
import sys
import tomllib
from pathlib import Path

MOBILE_BUILD_SCRIPTS = [
    "build_android.sh",
    "build_ios.sh",
]
# Other places a panic strategy can be set: the wrapper script, Cargo config, `RUSTFLAGS` and `CARGO_PROFILE_*`.
OTHER_SOURCES = ["build.sh", ".cargo/config.toml", ".cargo/config"]
OTHER_SOURCES += [str(path) for path in Path(".github/workflows").glob("*.y*ml")]
ABORT = re.compile(r"panic[\\\"']*\s*=\s*[\\\"']*(immediate-)?abort|CARGO_PROFILE_\w+_PANIC|panic_immediate_abort")


# What Cargo's built-in profiles inherit from.
BUILT_IN = {"dev": None, "release": None, "test": "dev", "bench": "release"}
def panic_strategy(profiles, name):
    seen = set()
    while name:
        if name in seen:
            return "an `inherits` cycle"
        seen.add(name)
        if name not in profiles and name not in BUILT_IN:
            return "a profile missing from `Cargo.toml`"
        profile = profiles.get(name, {})
        if "panic" in profile:
            return profile["panic"]
        name = profile.get("inherits", BUILT_IN.get(name))
    return "unwind"


def commands(line):
    """The commands on a line, split at `;`, `|` and `&` (`&&` and `||` too) and cut at a comment, outside quotes."""
    parts, part, quote, word_start, i = [], "", None, True, 0
    while i < len(line):
        char = line[i]
        if char == "\\" and quote != "'":
            part += line[i : i + 2]
            word_start, i = False, i + 2
            continue
        if quote:
            quote = None if char == quote else quote
        elif char in "\"'":
            quote = char
        elif char == "#" and word_start:
            break
        elif char in ";|&" and not redirect(line, i):
            parts.append(part)
            part, word_start, i = "", True, i + (2 if line.startswith(("&&", "||"), i) else 1)
            continue
        part += char
        word_start = not quote and (char.isspace() or char in "|&()")
        i += 1
    return parts + [part]


def redirect(line, i):
    """Whether the `&` or `|` at `i` is part of a redirection (`2>&1`, `&>`, `>|`), not a separator."""
    before = line[i - 1] if i else None
    after = line[i + 1] if i + 1 < len(line) else None
    return line[i] in "|&" and (before in ("<", ">") or (line[i] == "&" and after == ">"))


def profile(command):
    """The profile `command` builds with, from its shell words, or None when it names none."""
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
        lexer.commenters = ""
        words = list(lexer)
    except ValueError:
        return None
    named, release = None, False
    for word, following in zip(words, words[1:] + [None]):
        if word == "--profile":
            named = following
        elif word.startswith("--profile="):
            named = word.split("=", 1)[1]
        elif word in ("--release", "-r"):
            release = True
    return named or ("release" if release else None)


def built_profiles(script):
    """The profile of each command in `script` that builds for a mobile target."""
    # A backslash at the end of a comment does not continue the line.
    text = re.sub(r"(?m)^([ \t]*#.*|.*\s#[^\"'\n]*)\\$", r"\1", Path(script).read_text())
    text = text.replace("\\\n", " ")
    profiles = set()
    # Each command on a line, so a second build joined by `&&`, `||`, `;` or a pipe is read too.
    lines = (part for line in text.splitlines() for part in commands(line))
    for line in lines:
        if line.lstrip().startswith("#") or not re.search(r"\bcargo\b(.*\sbuild\b|.*\s(b|rustc)(?![^\s;&|)<>]))", line):
            continue
        if not re.search(r"\s[\"']?--target[\"']?[ =]|\bcargo(\s+\+\S+)?\s+ndk\s", line):
            continue  # a host build, only used to generate bindings
        profiles.add(profile(line))
    return profiles


profiles = tomllib.loads(Path("Cargo.toml").read_text()).get("profile", {})
errors = []
for script in MOBILE_BUILD_SCRIPTS:
    names = built_profiles(script)
    if not names:
        errors.append(f"{script}: no mobile build found, update this check")
    for name in sorted(names, key=str):
        if name is None:
            errors.append(f"{script}: a mobile build without `--release` or `--profile`, update this check")
            continue
        if not re.fullmatch(r"[\w-]+", name):
            errors.append(f"{script}: cannot resolve `--profile {name}`, update this check")
            continue
        strategy = panic_strategy(profiles, name)
        print(f"{script}: profile {name}: panic = {strategy}")
        if strategy != "unwind":
            errors.append(f"Cargo.toml: profile {name} must unwind, not {strategy}")
for source in MOBILE_BUILD_SCRIPTS + OTHER_SOURCES:
    path = Path(source)
    if path.is_file():
        if ".cargo/config" in source and "include" in tomllib.loads(path.read_text()):
            errors.append(f"{source}: included config files are not checked")
        for number, line in enumerate(path.read_text().splitlines(), 1):
            if not line.lstrip().startswith("#") and ABORT.search(line):
                errors.append(f"{source}:{number}: overrides the panic strategy: {line.strip()}")
sys.exit("\n".join(dict.fromkeys(errors)) or None)
