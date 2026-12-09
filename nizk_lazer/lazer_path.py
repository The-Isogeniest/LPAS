"""Locate the LaZer checkout (with its Python CFFI module built)."""
import glob
import os

HERE = os.path.dirname(os.path.abspath(__file__))


def locate_lazer() -> str:
    cands = [os.environ.get("LAZER_DIR", ""), os.path.join(HERE, "lazer"),
             os.path.expanduser("~/lazer")]
    for c in cands:
        if c and glob.glob(os.path.join(c, "python", "_lazer_cffi*")):
            return os.path.abspath(c)
    raise ImportError("LaZer not found: build it with nizk_lazer/build_lazer.sh "
                      "and/or set LAZER_DIR to the LaZer checkout")
