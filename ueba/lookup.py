"""Read-only UEBA v1 lookup and ECS event scoring interface for STRAXIOM (D-037)."""

from __future__ import annotations

from typing import Any, Mapping

from ueba.model import (
    DEFAULT_ANOMALY_THRESHOLD,
    UEBABaseline,
    _basename,
    _clean_str,
    combine_feature_scores,
    compute_relative_rarity,
    extract_ecs_features,
)


def _select_profile(
    host_table: Mapping[str, Mapping[str, int]],
    host_user_table: Mapping[str, Mapping[str, Mapping[str, int]]],
    host: str,
    user: str | None,
) -> tuple[Mapping[str, int] | None, str]:
    """Select ``(host, user)`` profile if non-empty, otherwise fall back to ``host``."""
    if user is not None:
        user_counts = host_user_table.get(host, {}).get(user)
        if user_counts and sum(user_counts.values()) > 0:
            return user_counts, f"host '{host}', user '{user}'"
    host_counts = host_table.get(host)
    if host_counts and sum(host_counts.values()) > 0:
        return host_counts, f"host '{host}'"
    return None, f"host '{host}'"


def ueba_lookup(
    baseline: UEBABaseline,
    *,
    host_name: str | None,
    user_name: str | None = None,
    process_name: str | None = None,
    process_parent_name: str | None = None,
    source_ip: str | None = None,
    login_hour_utc: int | None = None,
    threshold: float = DEFAULT_ANOMALY_THRESHOLD,
) -> dict[str, Any]:
    """Score entity attributes against a frozen UEBA baseline (read-only).

    Returns a strict JSON-serializable dictionary with ``rarity_score``,
    ``is_anomalous``, ``cold_start``, per-feature scores, and count-backed
    plain-English ``reasons``.
    """
    thresh = float(threshold)
    if not (0.0 <= thresh <= 1.0):
        raise ValueError(f"threshold must be within [0.0, 1.0], got {threshold}")

    if login_hour_utc is not None:
        if isinstance(login_hour_utc, bool) or not isinstance(login_hour_utc, int):
            raise ValueError(
                f"login_hour_utc must be an integer in 0..23, got {login_hour_utc!r}"
            )
        if not (0 <= login_hour_utc <= 23):
            raise ValueError(
                f"login_hour_utc must be in 0..23, got {login_hour_utc}"
            )

    host = _clean_str(host_name)
    user = _clean_str(user_name)
    proc = _basename(process_name)
    parent = _basename(process_parent_name)
    src_ip = _clean_str(source_ip)

    if host is None:
        return {
            "host_name": None,
            "rarity_score": None,
            "is_anomalous": False,
            "cold_start": True,
            "threshold": thresh,
            "baseline_events": 0,
            "feature_scores": {},
            "reasons": ["cold start: missing host_name"],
        }

    feature_scores: dict[str, float | str] = {}
    reasons: list[str] = []

    # 1. Login hour rarity
    if login_hour_utc is not None:
        counts, scope = _select_profile(
            baseline.host_login_hours,
            baseline.host_user_login_hours,
            host,
            user,
        )
        if counts is None:
            feature_scores["login_hour"] = "no_baseline"
            reasons.append(
                f"login_hour {login_hour_utc:02d}:00 UTC has no_baseline "
                f"(0 baseline auth events for {scope})"
            )
        else:
            total = sum(counts.values())
            num_unique = len(counts)
            count = counts.get(str(login_hour_utc), 0)
            score, typical = compute_relative_rarity(count, total, num_unique)
            feature_scores["login_hour"] = score
            if count == 0:
                reasons.append(
                    f"login_hour {login_hour_utc:02d}:00 UTC unseen "
                    f"(0/{total} baseline auth events for {scope})"
                )
            elif score > 0.0:
                reasons.append(
                    f"login_hour {login_hour_utc:02d}:00 UTC is rare "
                    f"({count}/{total} baseline auth events for {scope}, typical={typical})"
                )

    # 2. Source IP rarity
    if src_ip is not None:
        counts, scope = _select_profile(
            baseline.host_source_ips,
            baseline.host_user_source_ips,
            host,
            user,
        )
        if counts is None:
            feature_scores["source_ip"] = "no_baseline"
            reasons.append(
                f"source_ip '{src_ip}' has no_baseline "
                f"(0 baseline network/auth events for {scope})"
            )
        else:
            total = sum(counts.values())
            num_unique = len(counts)
            count = counts.get(src_ip, 0)
            score, typical = compute_relative_rarity(count, total, num_unique)
            feature_scores["source_ip"] = score
            if count == 0:
                reasons.append(
                    f"source_ip '{src_ip}' unseen "
                    f"(0/{total} baseline events for {scope})"
                )
            elif score > 0.0:
                reasons.append(
                    f"source_ip '{src_ip}' is rare "
                    f"({count}/{total} baseline events for {scope}, typical={typical})"
                )

    # 3. Process rarity
    if proc is not None:
        counts, scope = _select_profile(
            baseline.host_processes,
            baseline.host_user_processes,
            host,
            user,
        )
        if counts is None:
            feature_scores["process_name"] = "no_baseline"
            reasons.append(
                f"process_name '{proc}' has no_baseline "
                f"(0 baseline process events for {scope})"
            )
        else:
            total = sum(counts.values())
            num_unique = len(counts)
            count = counts.get(proc, 0)
            score, typical = compute_relative_rarity(count, total, num_unique)
            feature_scores["process_name"] = score
            if count == 0:
                reasons.append(
                    f"process_name '{proc}' unseen "
                    f"(0/{total} baseline events for {scope})"
                )
            elif score > 0.0:
                reasons.append(
                    f"process_name '{proc}' is rare "
                    f"({count}/{total} baseline events for {scope}, typical={typical})"
                )

    # 4. Parent-child process pair rarity
    if parent is not None and proc is not None:
        host_pc = baseline.host_parent_child.get(host)
        total = (
            sum(c for children in host_pc.values() for c in children.values())
            if host_pc
            else 0
        )
        if total == 0 or host_pc is None:
            feature_scores["parent_child"] = "no_baseline"
            reasons.append(
                f"parent_child '{parent} -> {proc}' has no_baseline "
                f"(0 baseline process pairs for host '{host}')"
            )
        else:
            num_unique = sum(len(children) for children in host_pc.values())
            count = host_pc.get(parent, {}).get(proc, 0)
            score, typical = compute_relative_rarity(count, total, num_unique)
            feature_scores["parent_child"] = score
            if count == 0:
                reasons.append(
                    f"parent_child '{parent} -> {proc}' unseen "
                    f"(0/{total} baseline process pairs for host '{host}')"
                )
            elif score > 0.0:
                reasons.append(
                    f"parent_child '{parent} -> {proc}' is rare "
                    f"({count}/{total} baseline process pairs for host '{host}', typical={typical})"
                )

    numeric_scores = [v for v in feature_scores.values() if isinstance(v, float)]
    baseline_events = baseline.host_event_count(host)

    if not numeric_scores:
        if not reasons:
            reasons.append(
                f"cold start: no applicable features or baseline data for host '{host}'"
            )
        return {
            "host_name": host,
            "rarity_score": None,
            "is_anomalous": False,
            "cold_start": True,
            "threshold": thresh,
            "baseline_events": baseline_events,
            "feature_scores": feature_scores,
            "reasons": reasons,
        }

    rarity_score = combine_feature_scores(numeric_scores)
    return {
        "host_name": host,
        "rarity_score": rarity_score,
        "is_anomalous": rarity_score >= thresh,
        "cold_start": False,
        "threshold": thresh,
        "baseline_events": baseline_events,
        "feature_scores": feature_scores,
        "reasons": reasons,
    }


def score_ecs_event(
    baseline: UEBABaseline,
    event: Mapping[str, Any],
    threshold: float = DEFAULT_ANOMALY_THRESHOLD,
) -> dict[str, Any]:
    """Extract ECS fields from a flat or nested event dict and score via ``ueba_lookup``."""
    if not isinstance(event, Mapping):
        return {
            "host_name": None,
            "rarity_score": None,
            "is_anomalous": False,
            "cold_start": True,
            "threshold": float(threshold),
            "baseline_events": 0,
            "feature_scores": {},
            "reasons": ["cold start: event is not a mapping"],
        }

    feat = extract_ecs_features(event)
    category = feat["event_category"]
    return ueba_lookup(
        baseline,
        host_name=feat["host_name"],
        user_name=feat["user_name"],
        process_name=feat["process_name"],
        process_parent_name=(
            feat["process_parent_name"] if category in ("process", None) else None
        ),
        source_ip=(
            feat["source_ip"]
            if category in ("authentication", "network", None)
            else None
        ),
        login_hour_utc=feat["login_hour_utc"],
        threshold=threshold,
    )
