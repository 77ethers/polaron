use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const PORTABLE_SRCS: &[&str] = &[
    "src/cpu_features.c",
    "src/keccak.c",
    "src/keccak_x4.c",
    "src/polaron_arith.c",
    "src/aes128.c",
    "src/gf2_136.c",
    "src/sha512.c",
    "src/ed25519.c",
    "src/polaron128f.c",
    "src/polaron128s.c",
    "src/polaron_hybrid.c",
];

const AVX2_SRCS: &[&str] = &[
    "src/keccak_x4_avx2.c",
    "src/polaron_arith_avx2.c",
    "src/polaron128s_avx2.c",
];

const AESNI_SRCS: &[&str] = &["src/aes128_aesni.c"];
const PCLMUL_SRCS: &[&str] = &["src/gf2_136_pclmul.c"];

fn compile_unit(
    cc: &str,
    c_root: &Path,
    rel_src: &str,
    obj_path: &Path,
    extra_flags: &[&str],
    portable_only: bool,
) {
    let src_path = c_root.join(rel_src);
    println!("cargo:rerun-if-changed={}", src_path.display());

    let mut cmd = Command::new(cc);
    cmd.args([
        "-std=c99",
        "-O3",
        "-fPIC",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wpedantic",
    ])
    .arg(format!("-I{}", c_root.join("include").display()))
    .arg(format!("-I{}", c_root.join("src").display()));

    if portable_only {
        cmd.arg("-DPOLARON_NO_SIMD");
    }
    for flag in extra_flags {
        cmd.arg(flag);
    }
    cmd.arg("-c").arg(&src_path).arg("-o").arg(obj_path);

    let status = cmd
        .status()
        .unwrap_or_else(|e| panic!("failed to spawn C compiler `{cc}`: {e}"));
    assert!(
        status.success(),
        "C compiler `{cc}` failed compiling {}",
        src_path.display()
    );
}

fn main() {
    println!("cargo:rerun-if-env-changed=CC");
    println!("cargo:rerun-if-env-changed=AR");
    println!("cargo:rerun-if-env-changed=POLARON_NO_SIMD");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let vendored = manifest_dir.join("vendor/c");
    let c_root = if vendored.join("include/polaron.h").exists() {
        vendored
            .canonicalize()
            .expect("failed to canonicalize vendored C core")
    } else {
        manifest_dir
            .join("../../../c")
            .canonicalize()
            .expect("failed to locate Polaron C core at vendor/c or ../../../c")
    };

    println!(
        "cargo:rerun-if-changed={}",
        c_root.join("include/polaron.h").display()
    );
    for entry in fs::read_dir(c_root.join("src")).expect("failed to read c/src") {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) == Some("h") {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let obj_dir = out_dir.join("polaron_obj");
    fs::create_dir_all(&obj_dir).expect("failed to create object directory");

    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let force_portable = env::var("POLARON_NO_SIMD").is_ok();
    let use_x86_simd =
        !force_portable && target_arch == "x86_64" && target_os != "none" && target_os != "uefi";

    let cc = env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let ar = env::var("AR").unwrap_or_else(|_| "ar".to_string());

    let mut objs: Vec<PathBuf> = Vec::new();
    let mut compile = |rel: &str, extra: &[&str]| {
        let stem = Path::new(rel).file_stem().unwrap().to_str().unwrap();
        let obj = obj_dir.join(format!("{stem}.o"));
        compile_unit(&cc, &c_root, rel, &obj, extra, !use_x86_simd);
        objs.push(obj);
    };

    for src in PORTABLE_SRCS {
        compile(src, &[]);
    }
    if use_x86_simd {
        for src in AVX2_SRCS {
            compile(src, &["-mavx2"]);
        }
        for src in AESNI_SRCS {
            compile(src, &["-maes"]);
        }
        for src in PCLMUL_SRCS {
            compile(src, &["-mpclmul"]);
        }
    }

    let lib_path = out_dir.join("libpolaron.a");
    if lib_path.exists() {
        let _ = fs::remove_file(&lib_path);
    }

    let mut ar_cmd = Command::new(&ar);
    ar_cmd.arg("rcs").arg(&lib_path);
    for obj in &objs {
        ar_cmd.arg(obj);
    }
    let status = ar_cmd
        .status()
        .unwrap_or_else(|e| panic!("failed to spawn archiver `{ar}`: {e}"));
    assert!(status.success(), "archiver `{ar}` failed building libpolaron.a");

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=polaron");
}
