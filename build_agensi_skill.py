"""Build, security-scan, and smoke-test the MerchantGuard Agensi.io skill ZIP."""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
SRC_PKG = REPO_ROOT / "merchant_guard"
SKILL_DIR = REPO_ROOT / "agensi_skill"
SKILL_PKG = SKILL_DIR / "scripts" / "merchant_guard"
DIST_ZIP = REPO_ROOT / "dist" / "merchant-guard-agensi-skill.zip"

FORBIDDEN_PATTERNS = [
    (r"\beval\s*\(", "forbidden eval()"),
    (r"\bexec\s*\(", "forbidden exec()"),
    (r"\bos\.system\s*\(", "forbidden os.system()"),
    (r"shell\s*=\s*True", "forbidden shell=True"),
    (r"hoalimodeus@gmail\.com", "personal email leaked"),
    (r"sk-[A-Za-z0-9]{20,}", "possible API key"),
    (r"ghp_[A-Za-z0-9]{20,}", "possible GitHub token"),
]


def sync_package() -> None:
    if SKILL_PKG.exists():
        shutil.rmtree(SKILL_PKG)
    SKILL_PKG.mkdir(parents=True, exist_ok=True)
    for py_file in sorted(SRC_PKG.glob("*.py")):
        text = py_file.read_text(encoding="utf-8")
        if py_file.name == "scanner.py":
            # Make curl fallback cross-platform (Linux/macOS/Windows) for skill buyers
            text = text.replace(
                "import re\nimport subprocess",
                "import re\nimport shutil\nimport subprocess",
                1,
            )
            text = text.replace(
                '        proc = subprocess.run(\n            [\n                "curl.exe",',
                '        curl_bin = shutil.which("curl") or shutil.which("curl.exe")\n'
                '        if not curl_bin:\n'
                '            return 0, url, ""\n'
                '        proc = subprocess.run(\n            [\n                curl_bin,',
                1,
            )
        (SKILL_PKG / py_file.name).write_text(text, encoding="utf-8")


def validate_skill_md() -> None:
    md = (SKILL_DIR / "SKILL.md").read_text(encoding="utf-8")
    m = re.match(r"^---\r?\n(.*?)\r?\n---\r?\n", md, re.DOTALL)
    if not m:
        raise ValueError("SKILL.md missing valid YAML frontmatter block")
    fm = m.group(1)
    for field in ("name:", "description:"):
        if field not in fm:
            raise ValueError(f"SKILL.md frontmatter missing '{field}'")


def security_scan() -> None:
    findings = []
    for p in sorted(SKILL_DIR.rglob("*")):
        if p.is_dir():
            if p.name == "__pycache__":
                findings.append(f"Unexpected __pycache__ dir: {p}")
            continue
        if p.suffix in (".pyc", ".pyo"):
            findings.append(f"Unexpected bytecode file: {p}")
            continue
        text = p.read_text(encoding="utf-8")
        for pat, label in FORBIDDEN_PATTERNS:
            if re.search(pat, text):
                findings.append(f"{label} in {p.relative_to(SKILL_DIR)}")
    if findings:
        raise RuntimeError("Security scan failed:\n" + "\n".join(findings))


def build_zip() -> None:
    DIST_ZIP.parent.mkdir(parents=True, exist_ok=True)
    if DIST_ZIP.exists():
        DIST_ZIP.unlink()
    with zipfile.ZipFile(DIST_ZIP, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(SKILL_DIR.rglob("*")):
            if p.is_file() and "__pycache__" not in p.parts and p.suffix not in (".pyc", ".pyo"):
                arcname = p.relative_to(SKILL_DIR).as_posix()
                zf.write(p, arcname=arcname)
    # Confirm SKILL.md is at archive root
    with zipfile.ZipFile(DIST_ZIP, "r") as zf:
        names = zf.namelist()
        if "SKILL.md" not in names:
            raise RuntimeError("SKILL.md not found at root of ZIP archive")
        print(f"ZIP_OK: {DIST_ZIP} ({DIST_ZIP.stat().st_size} bytes, {len(names)} files)")
        for n in names:
            print(f"  - {n}")


def smoke_test() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        with zipfile.ZipFile(DIST_ZIP, "r") as zf:
            zf.extractall(tmp_path)
        wrapper = tmp_path / "scripts" / "run_merchant_guard.py"

        r_help = subprocess.run(
            [sys.executable, str(wrapper), "--help"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if r_help.returncode != 0:
            raise RuntimeError(f"--help failed: {r_help.stderr}")
        print("SMOKE_HELP_OK")

        out_pack = tmp_path / "out_pack"
        r_scan = subprocess.run(
            [sys.executable, str(wrapper), "scan", "allbirds.com", "--out-pack", str(out_pack)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        print(f"SMOKE_SCAN_RC={r_scan.returncode}")
        if r_scan.returncode not in (0, 1):
            raise RuntimeError(f"scan crashed: {r_scan.stderr}")
        if '"domain": "allbirds.com"' not in r_scan.stdout:
            raise RuntimeError(f"Unexpected scan stdout: {r_scan.stdout[:400]}")
        zips = list(out_pack.rglob("*.zip"))
        if r_scan.returncode == 0 and not zips:
            raise RuntimeError("Expected remediation ZIP pack on HTTP 200 scan")
        print(f"SMOKE_SCAN_OK (packs={len(zips)}, stdout_bytes={len(r_scan.stdout)})")


def main() -> int:
    sync_package()
    validate_skill_md()
    security_scan()
    build_zip()
    smoke_test()
    print("AGENSI_SKILL_BUILD_AND_VERIFY_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
