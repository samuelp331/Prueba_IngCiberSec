"""Credential-free validation. Publishes only allowlisted summaries; never a state/plan.

Run from the repository root using the isolated Checkov Python environment.
All tool exit codes are recorded and any nonzero exit makes this command fail.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from infra.checks.controls import evaluate, identity_policies  # noqa: E402
from infra.checks.metric_filters import filter_failures  # noqa: E402
from infra.probe_checkov import probe  # noqa: E402


def sanitize_checkov(report):
    return {
        "summary": report["summary"],
        "failed": [{"check": c["check_id"], "resource": c["resource"]} for c in report["results"].get("failed_checks", [])],
        "skipped": [{"check": c["check_id"], "resource": c["resource"], "reason": c.get("check_result", {}).get("suppress_comment", "")} for c in report["results"].get("skipped_checks", [])],
        "parsing_errors": len(report["results"].get("parsing_errors", [])),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--terraform", default="terraform")
    parser.add_argument("--checkov-script", help="Python Checkov entry point, useful on Windows")
    parser.add_argument("--evidence", default="reports/iac")
    args = parser.parse_args()
    os.chdir(ROOT)
    tf = shutil.which(args.terraform) or str(Path(args.terraform).resolve())
    checkov = [sys.executable, args.checkov_script] if args.checkov_script else [shutil.which("checkov") or "checkov"]
    evidence = ROOT / args.evidence
    evidence.mkdir(parents=True, exist_ok=True)
    for name in ["commands", "versions", "validate", "plan", "checkov-code", "checkov-plan", "checkov-probe", "controls", "tests", "rotation-build", "source", "result"]:
        (evidence / (name + ".json")).write_text('{"status": "NOT_RUN"}\n', encoding="utf-8")
    work = ROOT / "infra/.work" / uuid.uuid4().hex
    work.mkdir(parents=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("AWS_", "TF_VAR_", "TF_LOG"))}
    env.update(AWS_EC2_METADATA_DISABLED="true", AWS_CONFIG_FILE=str(work / "no-config"),
               AWS_SHARED_CREDENTIALS_FILE=str(work / "no-credentials"),
               PYTHONUTF8="1", LOG_LEVEL="ERROR", CHECKOV_ALLOW_FILE_OPERATIONS="false")
    steps = {}

    def save(name, value):
        (evidence / (name + ".json")).write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    def run(name, command, timeout=1200):
        start = time.monotonic()
        try:
            result = subprocess.run(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    timeout=timeout, encoding="utf-8", errors="replace")
            (work / (name + ".stdout")).write_text(result.stdout, encoding="utf-8")
            (work / (name + ".stderr")).write_text(result.stderr, encoding="utf-8")
            steps[name] = {"exit_code": result.returncode, "seconds": round(time.monotonic() - start, 2)}
        except (OSError, subprocess.TimeoutExpired) as exc:
            steps[name] = {"exit_code": 124 if isinstance(exc, subprocess.TimeoutExpired) else 127, "error_type": type(exc).__name__}
            result = subprocess.CompletedProcess(command, steps[name]["exit_code"], "", "")
        save("commands", steps)
        print(f"{name}: exit {steps[name]['exit_code']}", flush=True)
        return result

    try:
        version = run("terraform-version", [tf, "version", "-json"])
        cv = run("checkov-version", [*checkov, "--version"])
        save("versions", {"terraform": json.loads(version.stdout) if version.returncode == 0 else None,
                          "checkov": cv.stdout.strip(), "python": sys.version.split()[0],
                          "evaluated_at_utc": datetime.now(timezone.utc).isoformat(),
                          "aws_credentials": "fictional provider literals only", "apply_executed": False})
        for folder in ["modules", "infra/examples"]:
            run("fmt-" + folder.split("/")[0], [tf, "fmt", "-check", "-recursive", folder])
        base = [tf, "-chdir=infra/examples/offline"]
        init = run("init", [*base, "init", "-input=false", "-reconfigure", "-lockfile=readonly", "-backend-config=path=" + str(work / "new.tfstate")])
        validate = run("validate", [*base, "validate", "-json"])
        if validate.stdout.strip():
            data = json.loads(validate.stdout)
            save("validate", {k: data[k] for k in ["valid", "error_count", "warning_count"]})
        binary = work / "offline.tfplan"
        plan_result = run("plan", [*base, "plan", "-input=false", "-refresh=false", "-lock=false", "-no-color", "-out=" + str(binary)])
        plan = None
        if plan_result.returncode == 0:
            show = run("show-json", [*base, "show", "-json", str(binary)])
            if show.returncode == 0:
                plan = json.loads(show.stdout)
                plan_file = work / "plan.json"
                plan_file.write_text(show.stdout, encoding="utf-8")
                changes = plan.get("resource_changes", [])
                save("plan", {"exit_code": plan_result.returncode, "managed_resources": sum(r["mode"] == "managed" for r in changes),
                              "creates": sum(r["change"]["actions"] == ["create"] for r in changes),
                              "deletes": sum("delete" in r["change"]["actions"] for r in changes),
                              "aws_calls": "No remote data sources; plan succeeded with deliberately invalid credentials.",
                              "scope": "configuration planning only; no AWS deployment"})
        scans = [("checkov-code", ["-d", "infra/examples/offline", "--framework", "terraform"])]
        if plan is not None:
            scans.append(("checkov-plan", ["-f", str(plan_file), "--framework", "terraform_plan", "--repo-root-for-plan-enrichment", "infra/examples/offline"]))
        else:
            steps["checkov-plan"] = {"exit_code": 125, "reason": "No successful plan"}
        for name, flags in scans:
            result = run(name, [*checkov, *flags, "--external-checks-dir", "infra/checks/checkov", "--skip-download", "-o", "json"])
            try:
                safe = sanitize_checkov(json.loads(result.stdout))
                safe["exit_code"] = result.returncode
                save(name, safe)
                if safe["parsing_errors"] or safe["summary"]["resource_count"] == 0:
                    steps[name + "-coverage"] = {"exit_code": 1}
            except (ValueError, KeyError, TypeError):
                steps[name + "-report"] = {"exit_code": 1, "reason": "Missing or invalid scan report"}
        save("checkov-probe", probe(checkov))
        steps['checkov-probe'] = {'exit_code': 0}
        if plan is not None:
            failures = evaluate(plan, identity_policies()) + filter_failures(plan)
            save("controls", {"failed": failures, "status": "FAIL" if failures else "PASS", "scope": "static plan and local event fixtures"})
            steps["controls"] = {"exit_code": int(bool(failures))}
            env["FLEETSEC_PLAN"] = str(plan_file)
            tests = run("unit-tests", [sys.executable, "-m", "unittest", "discover", "-s", "infra/tests", "-v"])
            # unittest names/statuses are safe; tracebacks and captured values stay private.
            lines = [line for line in tests.stderr.splitlines() if line.startswith(("test_", "Ran ", "OK", "FAILED ("))]
            save("tests", {"exit_code": tests.returncode, "results": lines})
        else:
            steps["controls"] = steps["unit-tests"] = {"exit_code": 125, "reason": "No successful plan"}
        artifact = ROOT / "infra/.build/rotation-build.json"
        if artifact.exists():
            save("rotation-build", json.loads(artifact.read_text()))
        lock = ROOT / "infra/examples/offline/.terraform.lock.hcl"
        save("source", {"provider_lock_sha256": hashlib.sha256(lock.read_bytes()).hexdigest(),
                        "files": [{"file": str(p.relative_to(ROOT)).replace("\\", "/"), "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
                                  for folder in ["modules/security-baseline", "infra/checks", "infra/tests"]
                                  for p in sorted((ROOT / folder).rglob("*")) if p.suffix in {".tf", ".py", ".json"} and "__pycache__" not in p.parts]})
    except Exception as exc:
        steps["evaluator"] = {"exit_code": 1, "error_type": type(exc).__name__}
        raise
    finally:
        save("commands", steps)
        save("result", {"status": "FAIL" if any(s["exit_code"] != 0 for s in steps.values()) else "PASS", "operational_aws_verification": "FAIL: no AWS account/evidence", "apply_executed": False, "push_executed": False})
    return 1 if any(s["exit_code"] != 0 for s in steps.values()) else 0


if __name__ == "__main__":
    raise SystemExit(main())
