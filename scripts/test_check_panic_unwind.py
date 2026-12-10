#!/usr/bin/env python3
"""Fixtures for check_panic_unwind.py: the profile it reads from each build line, or no build at all."""

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from check_panic_unwind import built_profiles  # noqa: E402

# Each line as a build script holds it, and the profiles the check reads from it.
CASES = [
    ("cargo build --release --target aarch64-apple-ios", {"release"}),
    ("cargo build --profile abort --target=aarch64-apple-ios", {"abort"}),
    ("cargo ndk -t arm64-v8a build --release", {"release"}),
    ("cargo +nightly ndk -t arm64-v8a build --profile abort", {"abort"}),
    ("cargo build --release", set()),  # a host build, used to generate bindings
    ("cargo build --release --target-dir out", set()),
    ("cargo build --features ndk --lib --release", set()),
    ('cargo build --features "ndk" --lib --release', set()),
    ("cargo build -F 'ndk' --lib --release", set()),
    ("cargo build --features  ndk --lib --release", set()),
    ("cargo build --target-dir ndk --lib --release", set()),
    ('cargo build --target-dir="ndk" --lib --release', set()),
    ("cargo build -p ndk --lib --release", set()),
    ('cargo build --features "foo ndk" --lib --release', set()),
    ("cargo build --bin ndk --release", set()),
    ("cargo 2> -p ndk -t arm64-v8a build --profile abort", {"abort"}),
    ("cargo &>> -p ndk -t arm64-v8a build --profile abort", {"abort"}),
    ("cargo build --release > ndk", set()),
    ("cargo build --features foo,ndk --release", set()),
    ("cargo build --test ndk --release", set()),
    ('"$(cargo build --target-dir ndk --release >&2 && command -v cargo)" ndk -t arm64-v8a build --profile abort', {"abort"}),
    ('"$(cargo build --target-dir "build-F ndk" --release >&2 && command -v cargo)" ndk -t arm64-v8a build --profile abort', {"abort"}),
    ("cargo +review-F ndk -t arm64-v8a build --profile abort", {"abort"}),
    ('cargo build --features "ndk" && cargo ndk -t arm64-v8a build --profile abort', {"abort"}),
    # Separators: a second build after `&&`, `||`, `;` or a pipe is read too.
    ("true && cargo build --profile abort --target x", {"abort"}),
    ("false || cargo build --profile abort --target x", {"abort"}),
    ("echo; cargo build --profile abort --target x", {"abort"}),
    ("cargo build --release --target x 2>&1 | tee log", {"release"}),
    ("cargo build --release --target x # cargo build --profile abort --target y", {"release"}),
    # Wrapped and nested builds.
    ("env CARGO_TERM_COLOR=never cargo build --profile abort --target x", {"abort"}),
    ('out="$(cargo build --profile abort --target x)"', {"abort"}),
    ('out="$(echo "$(cargo build --profile abort --target x)")"', {"abort"}),
    # A cargo or `--target` spelled inside a substitution.
    ('"$(rustup which cargo)" build --profile abort --target x', {"abort"}),
    ('"$(rustup which cargo --toolchain stable)" ndk -t arm64-v8a build --profile abort', {"abort"}),
    ("cargo build --profile abort \"$(printf -- '--target=%s' x)\"", {"abort"}),
    ('cargo build --profile abort $(printf -- "--target\\n%s\\n" aarch64-apple-ios)', {"abort"}),
    ('"$(echo "$(rustup which cargo)")" ndk -t arm64-v8a build --profile abort', {"abort"}),
    ('"$(rustup which \'cargo\')" ndk -t arm64-v8a build --profile abort', {"abort"}),
    ('"$(printf \'%s\' "$(command -v cargo)")" ndk -t arm64-v8a build --profile abort', {"abort"}),
    ('"$(rustup which "$(printf %s cargo)" --toolchain stable)" ndk -t arm64-v8a build --profile abort', {"abort"}),
    ('"$(command -v cargo)" "ndk" -t arm64-v8a build --profile abort', {"abort"}),
    # The profile comes from the command without its substitutions.
    ("cargo build --target x $(echo --release)", {None}),
    # A substitution in the profile name stays unresolved, so the check asks for an update.
    ("cargo build --profile $(echo abort)1 --target x", {"$"}),
    # Literal text that looks like a placeholder.
    ("echo '$__lifted0__'", set()),
    ("echo '$__lifted" + "9" * 5000 + "__'", set()),
]


def main():
    failures = []
    with tempfile.TemporaryDirectory() as folder:
        for line, expected in CASES:
            script = Path(folder) / "build.sh"
            script.write_text(line + "\n")
            got = built_profiles(script)
            if got != expected:
                failures.append(f"{line!r}: read {got!r}, expected {expected!r}")
    print(f"{len(CASES) - len(failures)} of {len(CASES)} fixtures read as expected")
    sys.exit("\n".join(failures) or None)


if __name__ == "__main__":
    main()
