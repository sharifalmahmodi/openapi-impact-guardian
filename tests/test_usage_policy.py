import json
import sys
import unittest
from datetime import date, datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from openapi_impact_guardian.models import Finding  # noqa: E402
from openapi_impact_guardian.policy import PolicyError, apply_policy, policy_from_dict  # noqa: E402
from openapi_impact_guardian.usage import (  # noqa: E402
    TemplateMatcher, UsageError, aggregate, attach_impact, blast_radius,
    hash_client, parse_usage_text)

NOW = datetime(2026, 12, 15, tzinfo=timezone.utc)


def finding(rule="response-property-removed", severity="breaking",
            path="/books/{id}", method="get"):
    return Finding(rule=rule, severity=severity, location="x",
                   message="m", path=path, method=method)


class MatcherTests(unittest.TestCase):
    def test_static_segment_wins(self):
        matcher = TemplateMatcher(["/users/{id}", "/users/me"])
        self.assertEqual(matcher.match("/users/me"), "/users/me")
        self.assertEqual(matcher.match("/users/42"), "/users/{id}")

    def test_no_match(self):
        self.assertIsNone(TemplateMatcher(["/a"]).match("/b/c"))

    def test_root(self):
        self.assertEqual(TemplateMatcher(["/"]).match("/"), "/")


class ParsingTests(unittest.TestCase):
    def test_jsonl(self):
        text = json.dumps({"method": "GET", "path": "/books/1?token=SECRET",
                           "client_id": "acme", "status": 200,
                           "timestamp": "2026-12-14T10:00:00Z"})
        records = parse_usage_text(text, ".jsonl")
        self.assertEqual(records[0]["path"], "/books/1")
        self.assertNotIn("SECRET", json.dumps(records))

    def test_csv(self):
        records = parse_usage_text(
            "method,url,client,status\nPOST,https://api.example.com/orders?x=1,acme,201\n",
            ".csv")
        self.assertEqual(records[0]["path"], "/orders")
        self.assertEqual(records[0]["method"], "post")

    def test_har_never_reads_headers(self):
        har = {"log": {"entries": [{
            "startedDateTime": "2026-12-14T10:00:00Z",
            "request": {"method": "GET", "url": "https://x/books/9?key=SECRET",
                        "headers": [{"name": "Authorization", "value": "Bearer SECRET"}]},
            "response": {"status": 200}}]}}
        records = parse_usage_text(json.dumps(har), ".har")
        self.assertEqual(records[0]["path"], "/books/9")
        self.assertNotIn("SECRET", json.dumps(records))

    def test_nginx_log(self):
        line = ('203.0.113.7 - - [14/Dec/2026:10:00:00 +0000] '
                '"GET /books/3?token=SECRET HTTP/1.1" 200 512 "-" "curl/8"')
        records = parse_usage_text(line, ".log")
        self.assertEqual(records[0]["path"], "/books/3")
        self.assertNotIn("SECRET", json.dumps(records))

    def test_unknown_format_errors(self):
        with self.assertRaises(UsageError):
            parse_usage_text("hello world\nnothing here\n", ".txt")

    def test_aggregated_count_field(self):
        records = parse_usage_text(
            json.dumps({"method": "GET", "path": "/books/1", "count": 500,
                        "client_id": "acme"}), ".jsonl")
        usage, summary = aggregate(records, ["/books/{id}"])
        self.assertEqual(summary["calls"], 500)


class AggregationTests(unittest.TestCase):
    def setUp(self):
        rows = [
            {"method": "GET", "path": "/books/1", "client_id": "acme",
             "timestamp": "2026-12-10T10:00:00Z", "status": 200},
            {"method": "GET", "path": "/books/2", "client_id": "globex",
             "timestamp": "2026-12-14T10:00:00Z", "status": 404},
            {"method": "GET", "path": "/nope", "client_id": "acme"},
        ]
        self.records = parse_usage_text(
            "\n".join(json.dumps(r) for r in rows), ".jsonl")

    def test_clients_are_hashed(self):
        usage, _ = aggregate(self.records, ["/books/{id}"])
        entry = usage[("get", "/books/{id}")]
        self.assertEqual(entry.clients, {hash_client("acme"), hash_client("globex")})
        self.assertNotIn("acme", json.dumps(entry.to_dict()))

    def test_last_seen_and_unmatched(self):
        usage, summary = aggregate(self.records, ["/books/{id}"])
        self.assertTrue(usage[("get", "/books/{id}")].last_seen.startswith("2026-12-14"))
        self.assertEqual(summary["unmatched_calls"], 1)

    def test_base_path_stripped(self):
        records = parse_usage_text(
            json.dumps({"method": "GET", "path": "/v1/books/1"}), ".jsonl")
        usage, _ = aggregate(records, ["/books/{id}"], base_path="/v1")
        self.assertIn(("get", "/books/{id}"), usage)

    def test_impact_join_and_explicit_zero(self):
        usage, _ = aggregate(self.records, ["/books/{id}"])
        used, unused = finding(), finding(path="/legacy", method="get")
        attach_impact([used, unused], usage, now=NOW)
        self.assertEqual(used.impact["calls"], 2)
        self.assertTrue(used.impact["used"])
        self.assertEqual(unused.impact["calls"], 0)
        self.assertFalse(unused.impact["used"])

    def test_path_level_finding_aggregates_methods(self):
        usage, _ = aggregate(self.records, ["/books/{id}"])
        removed = finding(rule="path-removed", method=None)
        attach_impact([removed], usage, now=NOW)
        self.assertEqual(removed.impact["calls"], 2)


class BlastRadiusTests(unittest.TestCase):
    def test_more_traffic_ranks_higher_but_log_scaled(self):
        small = blast_radius("breaking", 10, 2, None, NOW)["score"]
        large = blast_radius("breaking", 100_000, 2, None, NOW)["score"]
        self.assertGreater(large, small)
        self.assertLess(large / small, 10)     # log, not linear

    def test_severity_dominates(self):
        self.assertGreater(blast_radius("breaking", 100, 5, None, NOW)["score"],
                           blast_radius("risky", 100, 5, None, NOW)["score"])

    def test_recency_decays_with_floor(self):
        fresh = blast_radius("breaking", 100, 5, "2026-12-14T00:00:00+00:00", NOW)
        stale = blast_radius("breaking", 100, 5, "2025-01-01T00:00:00+00:00", NOW)
        self.assertGreater(fresh["score"], stale["score"])
        self.assertEqual(stale["recency_factor"], 0.5)

    def test_components_are_exposed(self):
        result = blast_radius("breaking", 100, 5, None, NOW)
        self.assertTrue({"score", "severity_weight", "traffic_factor",
                         "client_spread_factor", "recency_factor"} <= set(result))


class PolicyTests(unittest.TestCase):
    def test_breaking_fails_by_default(self):
        verdict = apply_policy([finding()], policy_from_dict({}),
                               today=date(2026, 12, 15))
        self.assertFalse(verdict["passed"])

    def test_risky_passes_default_but_not_risky_gate(self):
        risky = finding(rule="response-enum-value-added", severity="risky")
        self.assertTrue(apply_policy([risky], policy_from_dict({}))["passed"])
        self.assertFalse(apply_policy(
            [finding(rule="response-enum-value-added", severity="risky")],
            policy_from_dict({"fail_on": "risky"}))["passed"])

    def test_active_waiver_suppresses(self):
        policy = policy_from_dict({"waivers": [{
            "rule": "response-property-removed", "path": "/books/*",
            "owner": "api", "reason": "announced", "expires": "2027-06-30"}]})
        item = finding()
        verdict = apply_policy([item], policy, today=date(2026, 12, 15))
        self.assertTrue(verdict["passed"])
        self.assertTrue(item.waived)

    def test_expired_waiver_does_not_suppress(self):
        policy = policy_from_dict({"waivers": [{
            "rule": "response-property-removed", "path": "/books/*",
            "owner": "api", "reason": "old", "expires": "2026-01-31"}]})
        item = finding()
        verdict = apply_policy([item], policy, today=date(2026, 12, 15))
        self.assertFalse(verdict["passed"])
        self.assertFalse(item.waived)
        self.assertEqual(len(verdict["expired_waivers"]), 1)

    def test_waiver_requires_owner_reason_expiry(self):
        with self.assertRaises(PolicyError):
            policy_from_dict({"waivers": [{"rule": "path-removed"}]})

    def test_waiver_scope_does_not_leak(self):
        policy = policy_from_dict({"waivers": [{
            "rule": "response-property-removed", "path": "/other/*",
            "owner": "api", "reason": "x", "expires": "2027-06-30"}]})
        self.assertFalse(apply_policy([finding()], policy,
                                      today=date(2026, 12, 15))["passed"])

    def test_used_breaking_gate(self):
        item = finding()
        item.impact = {"used": True, "calls": 10, "clients": 2, "score": 1}
        policy = policy_from_dict({"fail_on": "never",
                                   "fail_on_used_breaking": True})
        self.assertFalse(apply_policy([item], policy)["passed"])

    def test_max_breaking_budget(self):
        policy = policy_from_dict({"fail_on": "never", "max_breaking": 1})
        self.assertFalse(apply_policy([finding(), finding()], policy)["passed"])


if __name__ == "__main__":
    unittest.main()
