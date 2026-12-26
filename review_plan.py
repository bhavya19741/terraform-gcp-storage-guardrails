"""Review bucket changes in Terraform plan JSON without printing the plan."""

import json
import re
import sys


def policy_members(raw):
    if not isinstance(raw, str):
        raise ValueError("Missing policy")
    policy = json.loads(raw, object_pairs_hook=unique_fields, parse_constant=reject_constant)
    if not isinstance(policy, dict) or not isinstance(policy.get("bindings"), list):
        raise ValueError("Invalid bindings")
    for binding in policy["bindings"]:
        if not isinstance(binding, dict) or not isinstance(binding.get("members"), list):
            raise ValueError("Invalid members")
        for member in binding["members"]:
            if not isinstance(member, str) or not member.strip() or member != member.strip():
                raise ValueError("Invalid principal")
            yield member


def retention_seconds(bucket):
    blocks = bucket.get("retention_policy")
    if blocks is None or blocks == []:
        return 0
    if not isinstance(blocks, list) or len(blocks) != 1 or not isinstance(blocks[0], dict):
        raise ValueError("Invalid retention policy")
    seconds = blocks[0].get("retention_period")
    if type(seconds) is not int or seconds <= 0:
        raise ValueError("Invalid retention period")
    return seconds


def recovery_seconds(bucket):
    policy = bucket.get("soft_delete_policy")
    if policy is None or policy == []:
        return None
    if not isinstance(policy, list) or len(policy) != 1 or not isinstance(policy[0], dict):
        raise ValueError("Invalid soft delete policy")
    duration = policy[0].get("retention_duration_seconds")
    if type(duration) is not int or duration < 0:
        raise ValueError("Invalid recovery duration")
    return duration


def unresolved(marker):
    if isinstance(marker, dict):
        return any(unresolved(value) for value in marker.values())
    if isinstance(marker, list):
        return any(unresolved(value) for value in marker)
    return marker is not False


def review(plan):
    if not isinstance(plan, dict) or not isinstance(plan.get("format_version"), str) or not re.fullmatch(r"1\.[0-9]+", str(plan.get("format_version", ""))):
        raise ValueError("Unsupported plan")
    if plan.get("deferred_changes", []) != []:
        raise ValueError("Deferred changes prevent complete review")
    changes = plan.get("resource_changes")
    if not isinstance(changes, list) or plan.get("errored", False) is not False or plan.get("complete", True) is not True:
        raise ValueError("Incomplete plan")

    buckets = 0
    issues = []
    checks = plan.get("checks", [])
    if not isinstance(checks, list):
        raise ValueError("Invalid checks")
    for index, check in enumerate(checks, 1):
        if not isinstance(check, dict) or check.get("status") not in ("pass", "fail", "error", "unknown"):
            raise ValueError("Invalid check status")
        if check["status"] != "pass":
            issues.append(f"Plan check {index}: {check['status']}")
    drift = plan.get("resource_drift", [])
    if not isinstance(drift, list):
        raise ValueError("Invalid drift list")
    watched = {"google_storage_bucket", "google_storage_bucket_iam_binding",
               "google_storage_bucket_iam_member", "google_storage_bucket_iam_policy"}
    for item in drift:
        if not isinstance(item, dict) or not isinstance(item.get("type"), str):
            raise ValueError("Invalid drift entry")
        if item["type"] in watched and item.get("mode") != "data":
            issues.append("Review out-of-band bucket or IAM change")
    controls = {
        "public_access_prevention": "enforced",
        "uniform_bucket_level_access": True,
        "force_destroy": False,
    }
    for entry in changes:
        if not isinstance(entry, dict) or not isinstance(entry.get("type"), str):
            raise ValueError("Invalid resource change")
        grants = {"google_storage_bucket_iam_policy": "policy_data",
                  "google_storage_bucket_iam_member": "member",
                  "google_storage_bucket_iam_binding": "members"}
        if entry["type"] in grants and entry.get("mode") not in ("managed", "data"):
            raise ValueError("Missing IAM mode")
        if entry["type"] in grants and entry.get("mode") == "managed":
            field = grants[entry["type"]]
            change = entry["change"]
            if change["actions"] == ["delete"]:
                continue
            if change["actions"] not in (["create"], ["update"], ["no-op"],
                                         ["delete", "create"], ["create", "delete"]):
                raise ValueError("Unsupported IAM action")
            after = change["after"]
            unknown = change.get("after_unknown", {})
            if not isinstance(after, dict) or not isinstance(unknown, dict):
                raise ValueError("Invalid IAM grant")
            value = after.get(field)
            if field == "policy_data":
                if unknown.get(field, False) is not False:
                    issues.append("Review unresolved bucket IAM policy")
                elif {"allUsers", "allAuthenticatedUsers"}.intersection(policy_members(value)):
                    issues.append("Review broad bucket IAM grant")
                continue
            members = [value] if field == "member" else value
            marker = unknown.get(field, False)
            known_list = (field == "members" and isinstance(marker, list)
                          and isinstance(members, list) and len(marker) == len(members)
                          and all(flag is False for flag in marker))
            if marker is not False and not known_list:
                issues.append("Review unresolved bucket IAM membership")
            elif not isinstance(members, list) or not members or not all(
                isinstance(item, str) and item.strip() and item == item.strip() for item in members
            ):
                issues.append("Review unresolved bucket IAM membership")
            elif {"allUsers", "allAuthenticatedUsers"}.intersection(members):
                issues.append("Review broad bucket IAM grant")
            continue
        if entry["type"] == "google_storage_bucket" and entry.get("mode") not in ("managed", "data"):
            raise ValueError("Missing bucket mode")
        if entry["type"] != "google_storage_bucket" or entry.get("mode") != "managed":
            continue
        buckets += 1
        change = entry["change"]
        actions = change["actions"]
        if actions in (["delete"], ["delete", "create"], ["create", "delete"], ["forget"]):
            issues.append(f"Bucket {buckets}: destructive change or removal from management")
            continue
        if actions not in (["no-op"], ["create"], ["update"]):
            raise ValueError("Unknown change")
        after = change["after"]
        unknown = change.get("after_unknown", {})
        if not isinstance(after, dict) or not isinstance(unknown, dict):
            raise ValueError("Invalid attributes")
        before = change.get("before")
        if before is not None and not isinstance(before, dict):
            raise ValueError("Invalid prior bucket")
        cors = after.get("cors")
        if unresolved(unknown.get("cors", False)):
            issues.append(f"Bucket {buckets}: unresolved CORS settings")
        elif cors is not None:
            if not isinstance(cors, list):
                raise ValueError("Invalid CORS settings")
            for rule in cors:
                origins = rule.get("origin") if isinstance(rule, dict) else None
                if not isinstance(origins, list) or not origins or not all(
                    isinstance(origin, str) and origin.strip() for origin in origins
                ):
                    raise ValueError("Invalid CORS origins")
                if any(origin.strip() == "*" for origin in origins):
                    issues.append(f"Bucket {buckets}: wildcard CORS origin")
                    break
        if unresolved(unknown.get("retention_policy", False)) or retention_seconds(after) < retention_seconds(before or {}):
            issues.append(f"Bucket {buckets}: review reduced or unresolved retention")
        if unresolved(unknown.get("soft_delete_policy", False)):
            issues.append(f"Bucket {buckets}: unresolved soft delete policy")
        else:
            previous = recovery_seconds(before or {})
            current = recovery_seconds(after)
            if current == 0 or (previous and (current is None or current < previous)):
                issues.append(f"Bucket {buckets}: verify soft delete recovery window")
        rules = after.get("lifecycle_rule", [])
        pending_rules = unknown.get("lifecycle_rule", False)
        if rules is None:
            rules = []
        if unresolved(pending_rules):
            issues.append(f"Bucket {buckets}: verify unresolved lifecycle rules")
        elif not isinstance(rules, list):
            raise ValueError("Invalid lifecycle rules")
        else:
            for rule in rules:
                action = rule.get("action") if isinstance(rule, dict) else None
                if not isinstance(action, list) or len(action) != 1 or not isinstance(action[0], dict):
                    raise ValueError("Invalid lifecycle action")
                if action[0].get("type") not in ("SetStorageClass", "AbortIncompleteMultipartUpload"):
                    issues.append(f"Bucket {buckets}: review object deletion or unknown lifecycle action")
                    break
        versions = after.get("versioning")
        pending = unknown.get("versioning", False)
        known = pending is False or pending == [{}] or (isinstance(pending, list) and len(pending) == 1
                and isinstance(pending[0], dict) and set(pending[0]) == {"enabled"}
                and pending[0]["enabled"] is False)
        if not (known and isinstance(versions, list) and len(versions) == 1
                and isinstance(versions[0], dict) and versions[0].get("enabled") is True):
            issues.append(f"Bucket {buckets}: review versioning")
        for key, expected in controls.items():
            value = after.get(key)
            if unknown.get(key, False) is not False or type(value) is not type(expected) or value != expected:
                issues.append(f"Bucket {buckets}: review {key}")
    if not buckets:
        raise ValueError("No managed buckets")
    return buckets, issues


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Ambiguous plan")
    return result


def reject_constant(value):
    raise ValueError("Nonstandard number")


def main():
    try:
        count, findings = review(json.load(sys.stdin, object_pairs_hook=unique_fields, parse_constant=reject_constant))
    except (ValueError, TypeError, KeyError, OSError, RecursionError):
        print("Cannot verify plan. Supply complete Terraform 1.x JSON with managed buckets.", file=sys.stderr)
        return 2
    print(f"Buckets checked: {count}. Issues: {len(findings)}.")
    for finding in findings:
        print(finding)
    return int(bool(findings))


if __name__ == "__main__":
    sys.exit(main())
