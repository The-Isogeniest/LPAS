"""
Compile the LaZer proof-parameter headers in params/ into small CFFI
extension modules (nizk_lazer/build/_<name>_cffi.*), exactly as LaZer's
python/params_cffi_build.py does, but writing into this folder.

    LAZER_DIR=/path/to/lazer python3 build_params.py [name ...]

Default: req/advt for S and PN, and req for TR (TRaccoon's R_advt proof does
not fit in memory; its header is kept for LaZer's size estimate).
"""
from __future__ import annotations

import os
import re
import shutil
import sys
import tempfile

import cffi

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)


def lazer_dir() -> str:
    from lazer_path import locate_lazer
    return locate_lazer()


def build(name: str, lazerdir: str):
    header = os.path.join(HERE, "params", f"{name}.h")
    with open(header) as f:
        data = f.read()
    pointers = re.findall(r"\sstatic const lin_params_t (\S+)\s=", data)
    csource = f'#include <wchar.h>\n#include "lazer.h"\n#include "{header}"\n'
    csource += "const void *get_params (const wchar_t *name) {\n"
    for ptr in pointers:
        csource += f'    if (wcscmp(name, L"{ptr}") == 0) return {ptr};\n'
    csource += "    return NULL;\n}\n"
    ffi = cffi.FFI()
    ffi.cdef("const void *get_params (const wchar_t *name);\n")
    ffi.set_source(f"_{name}_cffi", csource, include_dirs=[lazerdir],
                   library_dirs=[lazerdir], runtime_library_dirs=[lazerdir])
    out = os.path.join(HERE, "build")
    os.makedirs(out, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:          # keep intermediate files out of the repo
        lib = ffi.compile(tmpdir=tmp, verbose=False)
        shutil.copy(lib, out)
    print("built", os.path.join(out, os.path.basename(lib)))


if __name__ == "__main__":
    names = sys.argv[1:] or ["req_S_params", "advt_S_params", "req_PN_params", "advt_PN_params",
                             "req_TR_params"]
    d = lazer_dir()
    for nm in names:
        build(nm, os.path.abspath(d))
