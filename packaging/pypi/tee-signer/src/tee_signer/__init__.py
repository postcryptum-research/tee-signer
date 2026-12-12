"""Not a Python package. tee-signer, a policy-enforcing SGX signer for BTCPay Server, is written in Rust.

This package holds the name so that nothing else can use it. It installs nothing:
importing anything from it raises ImportError, and its command prints where the
real tool comes from.
"""

MESSAGE = (
    "tee-signer is not distributed through PyPI.\n"
    "It is a policy-enforcing SGX signer for BTCPay Server hot wallets, written in Rust.\n"
    "Build it from https://github.com/postcryptum-research/tee-signer; its core library is on crates.io as tee-signer.\n"
    "Official sources are that repository, its release tags and the crates it names."
)


def main() -> int:
    import sys

    print(MESSAGE, file=sys.stderr)
    return 1


def __getattr__(name):
    raise ImportError(MESSAGE)
