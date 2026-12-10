#!/usr/bin/env python3
"""Fails if a mobile build of the bindings would abort on panic.

UniFFI turns a Rust panic into a Kotlin or Swift error only when the library unwinds.
Needs Python 3.11+ for `tomllib`.
"""

import functools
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


CARGO_BUILD = r"\bcargo\b(.*\sbuild\b|.*\s(b|rustc)(?![^\s;&|)<>]))"


def substitution_end(line, i):
    """The index just past the `$(...)` or backtick command substitution that starts at `i`."""
    if line[i] == "`":
        j = i + 1
        while j < len(line) and line[j] != "`":
            j += 2 if line[j] == "\\" else 1
        return min(j, len(line)) + 1
    j, depth, quote = i + 2, 1, None
    while j < len(line):
        char = line[j]
        if char == "\\" and quote != "'":
            j += 2
            continue
        if quote == "'":
            quote = None if char == "'" else quote
        elif line.startswith("$(", j) or char == "`":
            j = substitution_end(line, j)
            continue
        elif quote:
            quote = None if char == quote else quote
        elif char in "\"'":
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return j + 1
        j += 1
    return len(line) + 1  # unclosed: the substitution runs to the end of the line


def lift_substitutions(line):
    """`line` with each command substitution replaced by a numbered placeholder word, and each substitution's
    original text and contents."""
    out, lifted, quote, word_start, i = "", [], None, True, 0
    while i < len(line):
        char = line[i]
        if char == "\\" and quote != "'":
            out, word_start, i = out + line[i : i + 2], False, i + 2
            continue
        if char == "#" and word_start and not quote:
            break  # a comment: its text is never run
        if quote != "'" and (line.startswith("$(", i) or char == "`"):
            end = substitution_end(line, i)
            lifted.append((line[i:end], line[i + (1 if char == "`" else 2) : end - 1]))
            # The placeholder stands in for the output: no flag, and no profile name it could pass as.
            out, word_start, i = out + f"$__lifted{len(lifted) - 1}__", False, end
            continue
        if quote:
            quote = None if char == quote else quote
        elif char in "\"'":
            quote = char
        out, i = out + char, i + 1
        word_start = not quote and (char.isspace() or char in ";|&()")
    return out, lifted


def mobile_build(command):
    """Whether `command` reads as a cargo build for a mobile target."""
    if command.lstrip().startswith("#") or not re.search(CARGO_BUILD, command):
        return False
    # `--target` as a word, quoted or in a substitution's output; `ndk` as a shell word after cargo, quoted or not,
    # unless it is an option's value. Reading a host build as a mobile one fails loudly, while missing a mobile build
    # would let it abort unchecked. Not read: an `ndk` that a quoted substitution prints or Bash's `$'...'` quoting
    # spells, a quoted word that looks like a redirection (`'>'`), and an option's value missing from `VALUE_OPTIONS`.
    if re.search(r"(^|[\s\"'(])--target(?![\w-])", command):
        return True
    words = shell_words(command)
    if words is None:  # unbalanced quotes: any `ndk` after cargo counts
        return bool(re.search(r"\bcargo\b.*[\s)\"'`][\"']?ndk[\"']?(\s|$)", command))
    cargo = next((i for i, word in enumerate(words) if re.search(r"\bcargo\b", word)), None)
    return cargo is not None and any(
        word == "ndk" and not redirect_word(words[i - 1]) and not option_value(words[:i])
        for i, word in enumerate(words)
        if i > cargo
    )


# Options whose value could be spelled `ndk` without naming the cargo-ndk subcommand.
VALUE_OPTIONS = {"--features", "-F", "--target-dir", "--package", "-p", "--bin", "--example", "--exclude", "--test",
                 "--bench", "--profile"}


def shell_words(command, whitespace_split=True):
    """`command`'s shell words with quotes removed and operators split off, or None when its quotes don't close. By
    default words split only at spaces and operators, so `foo,ndk` stays one word."""
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
        lexer.commenters = ""
        lexer.whitespace_split = whitespace_split
        return list(lexer)
    except ValueError:
        return None


def option_value(before):
    """Whether the word after the words `before` is an option's value (`--features ndk`, `--target-dir="ndk"`), and
    not a redirection's target."""
    if not before:
        return False
    option = before[-1].removesuffix("=")
    return option in VALUE_OPTIONS and (len(before) < 2 or not redirect_word(before[-2]))


def redirect_word(word):
    """Whether `word` is a redirection operator (`>`, `2>&`, `&>>`), whose next word is a file, not an argument."""
    return bool(re.fullmatch(r"[<>&|]*[<>][<>&|]*", word))


@functools.cache  # each substitution is classified once, however deep it nests
def runs_mobile_build(text):
    """Whether one of the commands in `text`, a nested substitution's included, is a mobile build."""
    return any(mobile_build(full) for _, full in all_commands(text))


def all_commands(line):
    """Every command on a line, a command substitution's own commands included, as pairs: the command with its
    substitutions lifted out, and the same command with their text put back."""
    outer, lifted = lift_substitutions(line)
    # A substitution that runs a mobile build is checked as its own command, so it stays lifted here; one that only
    # names cargo or a target, such as `rustup which cargo`, is put back. Known limit: a substitution that prints
    # a build-looking line (an `echo` of a cargo build with a target) counts as a build, so a real target it also
    # supplies to the outer command stays hidden.
    back = [f"$__lifted{n}__" if runs_mobile_build(inner) else text for n, (text, inner) in enumerate(lifted)]
    for part in commands(outer):
        # Text that only looks like a placeholder, with no substitution of that number, stays as written.
        yield part, re.sub(r"\$__lifted(\d{1,9})__", lambda m: back[int(m[1])] if int(m[1]) < len(back) else m[0], part)
    for _, inner in lifted:
        yield from all_commands(inner)


def redirect(line, i):
    """Whether the `&` or `|` at `i` is part of a redirection (`2>&1`, `&>`, `>|`), not a separator."""
    before = line[i - 1] if i else None
    after = line[i + 1] if i + 1 < len(line) else None
    return line[i] in "|&" and (before in ("<", ">") or (line[i] == "&" and after == ">"))


def profile(command):
    """The profile `command` builds with, from its shell words, or None when it names none."""
    words = shell_words(command, whitespace_split=False)
    if words is None:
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
    # Each command on a line, so a second build joined by `&&`, `||`, `;` or a pipe, or run in `$(...)`, is read too.
    # A `cargo` or `--target` spelled inside a substitution still marks a mobile build, so both are looked for in
    # the command with its substitutions put back; the profile comes from the command without them.
    for lifted, full in (pair for line in text.splitlines() for pair in all_commands(line)):
        if not mobile_build(full):
            continue  # not a build, or a host build only used to generate bindings
        profiles.add(profile(lifted))
    return profiles


def main():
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


if __name__ == "__main__":
    main()
