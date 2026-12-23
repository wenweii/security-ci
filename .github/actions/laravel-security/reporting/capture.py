"""Capture private tool output and preserve the tool exit status."""
import argparse
import os
import re
from pathlib import Path
import subprocess
import time

from model import CONFIG, EXCLUDES, dump, now, token

ROOT = CONFIG.parent
SOURCES = ("composer", "gitleaks", "semgrep-error", "semgrep-warning", "semgrep-info")


def command(source):
    if source == "composer":
        return ["composer", "audit", "--locked", "--abandoned=report", "--no-interaction", "--no-plugins",
                "--no-scripts", "--format=json"]
    if source == "gitleaks":
        return ["bash", str(ROOT / "scripts/scan-gitleaks.sh")]
    args = ["semgrep", "scan", "--config", str(CONFIG / "laravel-security.yml"),
            "--severity", source.split("-")[1].upper(), "--strict", "--metrics=off", "--json", "--verbose"]
    if source == "semgrep-error":
        args.append("--error")
    for item in EXCLUDES:
        args.extend(("--exclude", item))
    return args + ["."]


def version(tool, env):
    try:
        output = subprocess.check_output([tool, "--version"], stderr=subprocess.DEVNULL, timeout=8, env=env)
    except (OSError, subprocess.SubprocessError):
        return None
    result = re.search(rb"\b[0-9]+\.[0-9]+(?:\.[0-9]+)?\b", output)
    return token(result.group().decode(), r"[0-9.]+") if result else None


def capture(source, raw):
    start = now()
    clock = time.monotonic()
    tool = source.split("-")[0]
    excluded = ("GITHUB_ENV", "GITHUB_PATH", "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY", "GITHUB_STATE",
                "ACTIONS_RUNTIME_TOKEN", "GITHUB_TOKEN", "SEMGREP_APP_TOKEN")
    env = {key: value for key, value in os.environ.items() if key not in excluded}
    env.update(SECURITY_RAW_DIR=str(raw), GITLEAKS_CONFIG=str(CONFIG / "gitleaks.toml"))
    state = {"source": source, "version": version(tool, env), "started_at": start}
    if source == "composer":
        state["php_version"] = version("php", env)
    with (raw / (source + ".json")).open("wb") as stdout, (raw / (source + ".stderr")).open("wb") as stderr:
        missing = [name for name in ("composer.json", "composer.lock") if not Path(name).is_file()]
        if source == "composer" and missing:
            state["missing_inputs"] = missing
            code = 1
        else:
            try:
                code = subprocess.run(command(source), stdout=stdout, stderr=stderr, env=env, check=False,
                                      timeout=60 if source == "semgrep-info" else None).returncode
            except subprocess.TimeoutExpired:
                state["timeout"] = True
                code = 124
            except OSError:
                state["launch_failed"] = True
                code = 127
    state.update(exit_code=code, finished_at=now(), duration_seconds=round(time.monotonic() - clock, 3),
                 stderr_bytes=(raw / (source + ".stderr")).stat().st_size)
    try:
        dump(raw / (source + ".run.json"), state)
    except OSError:
        print("::warning::Scanner metadata could not be saved.")
    print(f"{source} exit code {code}. Scanner output is collected privately for reporting.")
    return code if code >= 0 else 128 - code


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("source", choices=SOURCES)
    cli.add_argument("raw", type=Path)
    args = cli.parse_args()
    raise SystemExit(capture(args.source, args.raw.resolve()))
