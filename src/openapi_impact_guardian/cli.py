"""Command line interface.

Exit codes are part of the contract: ``0`` policy passed, ``1`` policy
failed (or samples failed verification), ``2`` the audit itself could not
run (bad input). CI should never have to parse prose to tell those apart.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from typing import Optional

from . import __version__
from .consumers import ConsumerError, attach_consumer_evidence, load_consumers
from .diff import diff_documents
from .gate import compare_policies
from .loader import SpecError, load_document
from .models import BREAKING, RISKY
from .policy import Policy, PolicyError, apply_policy, load_policy
from .report import build_report, write_outputs
from .rules import RULES, get_rule
from .usage import UsageError, aggregate, attach_impact, load_usage
from .validator import load_samples, verify_samples


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="openapi-impact-guardian",
        description="Consumer-impact-aware OpenAPI contract governance: "
                    "semantic diff, real-traffic blast radius, waivers, "
                    "migration guides and CI gates.")
    parser.add_argument("--version", action="version",
                        version=f"openapi-impact-guardian {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    for name, help_text in (
            ("audit", "full audit with usage, policy and report outputs"),
            ("diff", "semantic diff only, terminal summary")):
        cmd = sub.add_parser(name, help=help_text)
        cmd.add_argument("old", help="previous OpenAPI 3.0/3.1 document")
        cmd.add_argument("new", help="proposed OpenAPI 3.0/3.1 document")
        cmd.add_argument("--fail-on", default=None,
                         choices=("breaking", "risky", "safe", "info", "never"),
                         help="severity gate (default: breaking, or policy)")
        cmd.add_argument("--quiet", action="store_true",
                         help="print only the verdict line")
        if name == "audit":
            cmd.add_argument("--usage", help="JSONL/CSV/HAR/access-log traffic")
            cmd.add_argument("--base-path", default="",
                             help="prefix to strip from logged paths, e.g. /v1")
            cmd.add_argument("--policy", help="policy YAML/JSON with waivers")
            cmd.add_argument("--consumers", help="consumer manifest YAML/JSON with declared fields")
            cmd.add_argument("--html", help="write a self-contained HTML report")
            cmd.add_argument("--json", dest="json_path", help="write the JSON report")
            cmd.add_argument("--sarif", help="write SARIF for Code Scanning")
            cmd.add_argument("--migration", help="write a Markdown migration guide")

    rules = sub.add_parser("rules", help="print the rule catalog")
    rules.add_argument("--format", choices=("text", "json"), default="text")
    explain = sub.add_parser("explain", help="explain one rule")
    explain.add_argument("rule_id")
    gate = sub.add_parser(
        "gate", help="fail if a candidate policy weakens the baseline policy")
    gate.add_argument("--baseline", required=True, help="baseline policy YAML/JSON")
    gate.add_argument("--candidate", required=True, help="candidate policy YAML/JSON")
    gate.add_argument("--allow-weakening", action="store_true",
                      help="report weakening but exit 0 (explicit, reviewed)")
    gate.add_argument("--format", choices=("text", "json"), default="text")
    verify = sub.add_parser(
        "verify", help="replay recorded samples against a contract")
    verify.add_argument("spec")
    verify.add_argument("samples", help="JSONL: {method, path, status, body}")
    verify.add_argument("--json", dest="json_path", help="write results as JSON")
    return parser


def _audit(args) -> int:
    started = time.perf_counter()
    old, new = load_document(args.old), load_document(args.new)
    findings = diff_documents(old, new)
    usage_summary = None
    consumer_summary = None
    if getattr(args, "usage", None):
        records = load_usage(args.usage)
        templates = set(old.paths) | set(new.paths)
        usage, usage_summary = aggregate(records, templates, args.base_path)
        attach_impact(findings, usage)
        usage_summary["source"] = args.usage
        usage_summary["endpoints"] = [e.to_dict() for e in
                                      sorted(usage.values(),
                                             key=lambda e: -e.calls)]
    if getattr(args, "consumers", None):
        consumer_summary = attach_consumer_evidence(
            findings, load_consumers(args.consumers))
        consumer_summary["source"] = args.consumers
    policy = load_policy(args.policy) if getattr(args, "policy", None) else Policy()
    if args.fail_on:
        policy.fail_on = args.fail_on
    verdict = apply_policy(findings, policy)
    report = build_report(old, new, findings, verdict, usage_summary,
                          consumer_summary=consumer_summary,
                          runtime_seconds=round(time.perf_counter() - started, 3))
    written = write_outputs(
        report, html_path=getattr(args, "html", None),
        json_path=getattr(args, "json_path", None),
        sarif_path=getattr(args, "sarif", None),
        migration_path=getattr(args, "migration", None))
    _print_summary(report, findings, args.quiet, written)
    return 0 if verdict["passed"] else 1


def _print_summary(report, findings, quiet: bool, written: list[str]) -> None:
    counts, verdict = report["counts"], report["verdict"]
    if not quiet:
        print(f"{report['new']['title']}: "
              f"{report['old']['operations']:,} -> {report['new']['operations']:,} "
              f"operations, {report['old']['paths']:,} -> {report['new']['paths']:,} paths")
        print(f"  breaking {counts['breaking']:,} · risky {counts['risky']:,} · "
              f"safe {counts['safe']:,} · info {counts['info']:,} · "
              f"waived {verdict['waived']}")
        if report.get("usage"):
            usage = report["usage"]
            print(f"  usage: {usage['matched_calls']:,} of {usage['calls']:,} calls "
                  f"matched {usage['endpoints_seen']} endpoint(s)")
        if report.get("consumers"):
            consumers = report["consumers"]
            print(f"  consumers: {consumers['findings_with_declared_consumers']} "
                  "breaking/risky finding(s) name declared service(s): "
                  + (", ".join(consumers["affected_consumers"]) or "none"))
        ranked = [f for f in findings if f.severity in (BREAKING, RISKY)]
        ranked.sort(key=lambda f: -((f.impact or {}).get("score", 0)))
        for finding in ranked[:12]:
            impact = finding.impact or {}
            traffic = (f" [{impact['calls']:,} calls, {impact['clients']} clients, "
                       f"score {impact['score']}]" if impact.get("used") else "")
            print(f"  {finding.severity.upper():8} {finding.location}: "
                  f"{finding.message}{traffic}")
        if len(ranked) > 12:
            print(f"  … and {len(ranked) - 12:,} more breaking/risky finding(s) "
                  "in the reports")
        for waiver in verdict["expired_waivers"]:
            print(f"  EXPIRED WAIVER {waiver['rule']} on {waiver['path']} "
                  f"(owner {waiver['owner']}, expired {waiver['expires']})")
        for path in written:
            print(f"  wrote {path}")
    if verdict["passed"]:
        print("PASS — no unwaived finding crosses the policy gate")
    else:
        print("FAIL — " + "; ".join(verdict["reasons"]))


def main(argv: Optional[list[str]] = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "gate":
            result = compare_policies(load_policy(args.baseline),
                                      load_policy(args.candidate))
            result["allow_weakening"] = bool(args.allow_weakening)
            if args.format == "json":
                print(json.dumps(result, indent=2))
            else:
                for item in result["weakening"]:
                    print(f"WEAKENING  {item}")
                for item in result["strengthening"]:
                    print(f"STRENGTHENING  {item}")
                if result["passed"]:
                    print("PASS — candidate policy does not weaken the baseline")
                elif args.allow_weakening:
                    print("PASS (allowed) — weakening above was explicitly allowed")
                else:
                    print(f"FAIL — {len(result['weakening'])} policy weakening(s); "
                          "review them or pass --allow-weakening explicitly")
            return 0 if result["passed"] or args.allow_weakening else 1
        if args.command in ("audit", "diff"):
            return _audit(args)
        if args.command == "rules":
            if args.format == "json":
                print(json.dumps(
                    {r.id: {"severity": r.severity, "title": r.title,
                            "rationale": r.rationale, "action": r.action}
                     for r in RULES.values()}, indent=2))
            else:
                for rule in RULES.values():
                    print(f"{rule.severity:8} {rule.id:42} {rule.title}")
                print(f"\n{len(RULES)} rules. "
                      "Run `openapi-impact-guardian explain <id>` for the rationale.")
            return 0
        if args.command == "explain":
            rule = get_rule(args.rule_id)
            print(f"{rule.id}  [{rule.severity}]\n{rule.title}\n\n"
                  f"Why: {rule.rationale}\n\nConsumer action: {rule.action}")
            return 0
        if args.command == "verify":
            doc = load_document(args.spec)
            result = verify_samples(doc, load_samples(args.samples))
            for entry in result["results"]:
                mark = "ok  " if entry["ok"] else "FAIL"
                print(f"{mark} {entry['endpoint']}")
                for error in entry["errors"]:
                    print(f"       {error}")
            print(f"{result['passed']}/{result['samples']} samples validate "
                  "against the contract")
            if args.json_path:
                with open(args.json_path, "w", encoding="utf-8") as handle:
                    json.dump(result, handle, indent=2)
            return 0 if result["failed"] == 0 else 1
    except (SpecError, PolicyError, UsageError, ConsumerError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
