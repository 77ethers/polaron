"""Setuptools build script for polaron-pqc native C99 + per-TU SIMD extension."""

from __future__ import annotations

import os
import platform
import shutil
from pathlib import Path

from setuptools import Extension, find_packages, setup
from setuptools.command.build_ext import build_ext

HERE = Path(__file__).resolve().parent
_VENDOR_C = HERE / "vendor" / "c"
C_ROOT = _VENDOR_C.resolve() if (_VENDOR_C / "include" / "polaron.h").exists() else (HERE / ".." / ".." / "c").resolve()

PORTABLE_SRCS = [
    "cpu_features.c",
    "keccak.c",
    "keccak_x4.c",
    "polaron_arith.c",
    "aes128.c",
    "gf2_136.c",
    "sha512.c",
    "ed25519.c",
    "polaron128f.c",
    "polaron128s.c",
    "polaron_hybrid.c",
]

AVX2_SRCS = ["keccak_x4_avx2.c", "polaron_arith_avx2.c", "polaron128s_avx2.c"]
AESNI_SRCS = ["aes128_aesni.c"]
PCLMUL_SRCS = ["gf2_136_pclmul.c"]


def _use_x86_simd() -> bool:
    if os.environ.get("POLARON_NO_SIMD") == "1":
        return False
    return platform.machine().lower() in ("x86_64", "amd64")


class PolaronBuildExt(build_ext):
    """Stages ../../c into build_temp and compiles SIMD TUs with per-file ISA flags."""

    def build_extension(self, ext: Extension) -> None:
        stage_root = Path(self.build_temp) / "_polaron_c"
        stage_inc = stage_root / "include"
        stage_src = stage_root / "src"
        stage_inc.mkdir(parents=True, exist_ok=True)
        stage_src.mkdir(parents=True, exist_ok=True)

        shutil.copy2(C_ROOT / "include" / "polaron.h", stage_inc / "polaron.h")
        for p in (C_ROOT / "src").iterdir():
            if p.suffix in (".c", ".h"):
                shutil.copy2(p, stage_src / p.name)

        use_simd = _use_x86_simd()
        c_files = list(PORTABLE_SRCS)
        if use_simd:
            c_files += AVX2_SRCS + AESNI_SRCS + PCLMUL_SRCS

        ext.sources = ["src/_polaron.c"] + [str(stage_src / f) for f in c_files]
        ext.include_dirs = [str(stage_inc), str(stage_src)]

        base_flags = ["-std=c99", "-O3", "-fPIC", "-Wall", "-Wextra"]
        if not use_simd:
            base_flags.append("-DPOLARON_NO_SIMD")
        ext.extra_compile_args = base_flags

        orig_compile = self.compiler._compile

        def _per_tu_compile(obj, src, ext_s, cc_args, extra_postargs, pp_opts):
            name = os.path.basename(src)
            post = list(extra_postargs or [])
            if use_simd:
                if name in AVX2_SRCS:
                    post.append("-mavx2")
                elif name in AESNI_SRCS:
                    post.append("-maes")
                elif name in PCLMUL_SRCS:
                    post.append("-mpclmul")
            return orig_compile(obj, src, ext_s, cc_args, post, pp_opts)

        self.compiler._compile = _per_tu_compile
        try:
            super().build_extension(ext)
        finally:
            self.compiler._compile = orig_compile


ext_modules = [
    Extension(
        name="polaron_pqc._polaron",
        sources=["src/_polaron.c"],
    )
]

setup(
    name="polaron-pqc",
    version="0.3.0",
    package_dir={"": "src"},
    packages=find_packages(where="src", include=["polaron_pqc", "polaron_pqc.*"]),
    package_data={"polaron_pqc": ["py.typed"]},
    ext_modules=ext_modules,
    cmdclass={"build_ext": PolaronBuildExt},
)
