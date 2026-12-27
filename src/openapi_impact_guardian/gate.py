"""Baseline-vs-candidate release-policy weakening gate.

A breaking change must not ship by quietly weakening the policy that would
have caught it in the same pull request. Strengthening is always allowed;
every weakening dimension is named.
"""
from __future__ import annotations
from typing import Any
from .models import SEVERITY_RANK
from .policy import Policy

def _rank(fail_on: str) -> int:
    # Strength: a lower severity threshold catches more, so fail_on=info is
    # strongest and never is weakest.
    return -99 if fail_on == "never" else -SEVERITY_RANK[fail_on]

def compare_policies(baseline: Policy, candidate: Policy) -> dict[str, Any]:
    weakening: list[str] = []
    strengthening: list[str] = []
    if _rank(candidate.fail_on) < _rank(baseline.fail_on):
        weakening.append(f"fail_on weakened {baseline.fail_on} -> {candidate.fail_on}")
    elif _rank(candidate.fail_on) > _rank(baseline.fail_on):
        strengthening.append(f"fail_on strengthened {baseline.fail_on} -> {candidate.fail_on}")
    for key in ("max_breaking", "max_risky"):
        old, new = getattr(baseline, key), getattr(candidate, key)
        if old is not None and new is None:
            weakening.append(f"{key} budget removed (was {old})")
        elif old is not None and new is not None and new > old:
            weakening.append(f"{key} budget raised {old} -> {new}")
        elif old is None and new is not None:
            strengthening.append(f"{key} budget added ({new})")
        elif old is not None and new is not None and new < old:
            strengthening.append(f"{key} budget lowered {old} -> {new}")
    if baseline.fail_on_used_breaking and not candidate.fail_on_used_breaking:
        weakening.append("fail_on_used_breaking dropped true -> false")
    elif candidate.fail_on_used_breaking and not baseline.fail_on_used_breaking:
        strengthening.append("fail_on_used_breaking added false -> true")
    def key(w): return (w.rule, w.path, w.method)
    old_w = {key(w): w for w in baseline.waivers}
    new_w = {key(w): w for w in candidate.waivers}
    for k in sorted(new_w.keys() - old_w.keys(), key=str):
        w = new_w[k]
        weakening.append(f"waiver added: rule={w.rule} path={w.path} "
                         f"method={w.method or '*'} expires={w.expires} owner={w.owner}")
    for k in sorted(old_w.keys() - new_w.keys(), key=str):
        w = old_w[k]
        strengthening.append(f"waiver removed: rule={w.rule} path={w.path} "
                             f"method={w.method or '*'}")
    for k in sorted(old_w.keys() & new_w.keys(), key=str):
        old, new = old_w[k], new_w[k]
        if new.expires > old.expires:
            weakening.append(f"waiver expiry extended: rule={new.rule} path={new.path} "
                             f"{old.expires} -> {new.expires}")
        elif new.expires < old.expires:
            strengthening.append(f"waiver expiry shortened: rule={new.rule} "
                                 f"path={new.path} {old.expires} -> {new.expires}")
    return {"passed": not weakening, "weakening": weakening,
            "strengthening": strengthening}
