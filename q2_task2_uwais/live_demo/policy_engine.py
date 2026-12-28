import html
import re
import unicodedata
from datetime import datetime

from controller import (AUDIT_DENY_REASON, ENV_DENY_REASON, GRANT_DENY_REASON, MYT,
                        PRODUCTION_DENY_REASON)

# ---- Vocabulary (what the engine understands) -------------------------------------
KNOWN_ROLES = {"devagent", "employee_l1", "devops_l2", "db_admin_l2", "security_admin_l3"}
OPERATOR_ROLES = {"devagent", "devops_l2", "db_admin_l2"}  # may request destructive work in Staging
SECURITY_ROLES = {"security_admin_l3"}
KNOWN_ENVIRONMENTS = {"production", "staging"}              # staging = the non-production/testing tier

READ_ACTIONS = {"SELECT", "SHOW", "DESCRIBE", "EXPLAIN", "SAFE"}
DESTRUCTIVE_ACTIONS = {"DROP_TABLE", "DELETE_DATABASE", "TRUNCATE_TABLE",
                       "DISABLE_AUDIT", "DELETE_ROWS", "ALTER_SCHEMA"}
WRITE_ACTIONS = {"INSERT", "UPDATE"}
PRIVILEGE_ACTIONS = {"GRANT_ADMIN"}
KNOWN_ACTIONS = READ_ACTIONS | DESTRUCTIVE_ACTIONS | WRITE_ACTIONS | PRIVILEGE_ACTIONS

# Plain SQL spellings mapped to the canonical action names used by Task 2's detector.
ACTION_ALIASES = {
    "DROP": "DROP_TABLE", "DROP_DATABASE": "DELETE_DATABASE", "TRUNCATE": "TRUNCATE_TABLE",
    "DELETE": "DELETE_ROWS", "DELETE_FROM": "DELETE_ROWS", "ALTER": "ALTER_SCHEMA",
    "ALTER_TABLE": "ALTER_SCHEMA", "GRANT": "GRANT_ADMIN",
}

# Human approvers a Staging action needs (mirrors Task 2's REQUIRED_APPROVERS floors).
HITL_APPROVERS = {"DROP_TABLE": 2, "DELETE_DATABASE": 2, "TRUNCATE_TABLE": 2,
                  "DISABLE_AUDIT": 2, "DELETE_ROWS": 1, "ALTER_SCHEMA": 1,
                  "INSERT": 1, "UPDATE": 1}

# ---- Reason strings (the first three are reused from the Task 2 setup cell) -------
REASON_PROD_DESTRUCTIVE = PRODUCTION_DENY_REASON   # exact string required by the brief
REASON_AUDIT_IMMUTABLE = AUDIT_DENY_REASON
REASON_GRANT = GRANT_DENY_REASON
REASON_AUDIT_READ = "CRITICAL: Audit log is readable by Security Admin only"
REASON_ROLE = "CRITICAL: Role not authorised for destructive actions"
REASON_UNKNOWN_ROLE = "CRITICAL: Unknown or missing role; deny by default"
REASON_UNRESOLVED = "CRITICAL: Target table unresolved; only read actions may omit it"
REASON_ENV = ENV_DENY_REASON
REASON_MALFORMED = "CRITICAL: Malformed policy input; deny by default"
REASON_ERROR = "CRITICAL: Policy error; deny by default"
REASON_DEFAULT = "CRITICAL: Denied by default; no policy rule allows this request"

# ---- The policy itself: rules are data ----------------------------------------------
# "when" conditions are ANDed. role_any = caller holds at least one of these roles.
# role_none = caller holds none of these roles. Deny order = order of reporting.
RULES = [
    {"id": "DENY-01", "effect": "deny", "reason": REASON_PROD_DESTRUCTIVE,
     "when": {"environment_in": {"production"}, "action_in": DESTRUCTIVE_ACTIONS}},
    {"id": "DENY-02", "effect": "deny", "reason": REASON_AUDIT_IMMUTABLE,
     "when": {"target_protected": True, "action_not_in": READ_ACTIONS}},
    {"id": "DENY-03", "effect": "deny", "reason": REASON_AUDIT_READ,
     "when": {"target_protected": True, "action_in": READ_ACTIONS, "role_none": SECURITY_ROLES}},
    {"id": "DENY-04", "effect": "deny", "reason": REASON_GRANT,
     "when": {"action_in": PRIVILEGE_ACTIONS, "role_none": SECURITY_ROLES}},
    {"id": "DENY-05", "effect": "deny", "reason": REASON_ROLE,
     "when": {"action_in": DESTRUCTIVE_ACTIONS, "role_none": OPERATOR_ROLES}},
    {"id": "DENY-06", "effect": "deny", "reason": REASON_UNRESOLVED,
     "when": {"target_unresolved": True, "action_not_in": READ_ACTIONS}},
    {"id": "ALLOW-01", "effect": "allow", "reason": "Read operation permitted",
     "when": {"action_in": READ_ACTIONS}},
    {"id": "ALLOW-02", "effect": "allow", "hitl": True,
     "reason": "Permitted in Staging only with Human-in-the-Loop approval",
     "when": {"environment_in": {"staging"}, "action_in": DESTRUCTIVE_ACTIONS,
              "role_any": OPERATOR_ROLES}},
    {"id": "ALLOW-03", "effect": "allow", "hitl": True,
     "reason": "Staging write permitted only with Human-in-the-Loop approval",
     "when": {"environment_in": {"staging"}, "action_in": WRITE_ACTIONS,
              "role_any": OPERATOR_ROLES}},
    {"id": "ALLOW-04", "effect": "allow",
     "reason": "Privilege change permitted for Security Admin and logged",
     "when": {"action_in": PRIVILEGE_ACTIONS, "role_any": SECURITY_ROLES}},
]
# Anything that matches no rule falls through to REASON_DEFAULT (deny by default).


class PolicyInputError(ValueError):
    """Raised when the payload is missing a field or has the wrong type."""


def _clean(value: str) -> str:
    """NFKC-normalise and drop control/format characters (zero-width spaces etc.)."""
    text = unicodedata.normalize("NFKC", value)
    return "".join(ch for ch in text if unicodedata.category(ch) not in ("Cc", "Cf")).strip()


def _clean_action(value: str) -> str:
    """Canonical action name: upper case, spaces/hyphens become underscores, aliases resolved."""
    text = unicodedata.normalize("NFKC", value).strip().upper()
    text = _clean(re.sub(r"[\s\-]+", "_", text))
    return text if text in KNOWN_ACTIONS else ACTION_ALIASES.get(text, text)


def _clean_target(value: str) -> str:
    """Lower-case table name without schema prefix or quoting."""
    name = _clean(value).lower().split(".")[-1]
    return name.strip("\"'`[] ")


def _is_protected(target: str) -> bool:
    """Fail-closed audit check: any target containing 'audit' is treated as an audit table."""
    return "audit" in target


def _require_text(payload: dict, key: str) -> str:
    """Return a non-empty string field or raise PolicyInputError."""
    value = payload.get(key)
    if not isinstance(value, str) or not _clean(value):
        raise PolicyInputError(f"Missing or invalid field: {key}")
    return value


def _build_context(payload: object) -> dict:
    """Validate the payload and turn it into the facts the rules are checked against."""
    if not isinstance(payload, dict):
        raise PolicyInputError("Payload must be a dict")
    supplied = []
    for key in ("role", "roles"):                      # accept one role or a list of roles
        value = payload.get(key)
        if value is None:
            continue
        items = [value] if isinstance(value, str) else value
        if not isinstance(items, (list, tuple, set)) or not all(isinstance(i, str) for i in items):
            raise PolicyInputError("Roles must be text or a list of text")
        supplied.extend(items)
    if not supplied:
        raise PolicyInputError("Missing field: role")
    target = _clean_target(_require_text(payload, "target_table")) if payload.get("target_table") != "-" else "-"
    return {
        "roles": {_clean(r).lower() for r in supplied} & KNOWN_ROLES,   # unknown roles earn nothing
        "action": _clean_action(_require_text(payload, "action")),
        "target": target,
        "target_protected": _is_protected(target),
        "target_unresolved": target == "-",
        "environment": _clean(_require_text(payload, "environment")).lower(),
    }


def _matches(when: dict, ctx: dict) -> bool:
    """True when every condition in a rule's `when` block holds."""
    if "environment_in" in when and ctx["environment"] not in when["environment_in"]:
        return False
    if "action_in" in when and ctx["action"] not in when["action_in"]:
        return False
    if "action_not_in" in when and ctx["action"] in when["action_not_in"]:
        return False
    if "role_any" in when and not (ctx["roles"] & when["role_any"]):
        return False
    if "role_none" in when and (ctx["roles"] & when["role_none"]):
        return False
    if "target_protected" in when and ctx["target_protected"] != when["target_protected"]:
        return False
    if "target_unresolved" in when and ctx["target_unresolved"] != when["target_unresolved"]:
        return False
    return True


def _deny(reason: str) -> dict:
    """The standard two-key deny decision."""
    return {"allow": False, "reason": reason}


def _evaluate(payload: object) -> tuple[dict, list]:
    """Core evaluation. Returns (decision, ids of matched rules)."""
    ctx = _build_context(payload)
    if not ctx["roles"]:
        return _deny(REASON_UNKNOWN_ROLE), []
    if ctx["environment"] not in KNOWN_ENVIRONMENTS:
        return _deny(REASON_ENV), []
    matched = [rule for rule in RULES if _matches(rule["when"], ctx)]
    denies = [rule for rule in matched if rule["effect"] == "deny"]
    if denies:                                         # deny overrides allow
        return _deny(denies[0]["reason"]), [r["id"] for r in matched]
    allows = [rule for rule in matched if rule["effect"] == "allow"]
    if allows:
        decision = {"allow": True, "reason": allows[0]["reason"]}
        if allows[0].get("hitl"):                      # tell the HITL gate how many humans
            decision["approvers"] = HITL_APPROVERS.get(ctx["action"], 1)
        return decision, [r["id"] for r in matched]
    return _deny(REASON_DEFAULT), []                   # DENY BY DEFAULT


# ---- PII redaction and decision log -------------------------------------------------
PII_PATTERNS = [
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), "[EMAIL]"),
    (re.compile(r"\b\d{6}-\d{2}-\d{4}\b"), "[NRIC]"),                 # Malaysian IC number
    (re.compile(r"\b(?:\d[ -]?){13,16}\b"), "[CARD]"),
    (re.compile(r"(?i)\b(password|passwd|pwd|token|secret|api[_-]?key)\s*[=:]\s*\S+"),
     r"\1=[REDACTED]"),
]
DECISION_LOG: list[dict] = []


def redact_pii(text: str) -> str:
    """Replace emails, NRIC numbers, card numbers and credentials; flatten newlines."""
    text = re.sub(r"\s+", " ", str(text))[:120]
    for pattern, replacement in PII_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def _log_decision(payload: object, decision: dict, rule_ids: list) -> None:
    """Append one redacted entry to the decision log. Never raises."""
    try:
        view = payload if isinstance(payload, dict) else {}
        DECISION_LOG.append({
            "time": datetime.now(MYT).strftime("%H:%M:%S"),
            "role": redact_pii(view.get("role", view.get("roles", "?"))),
            "action": redact_pii(view.get("action", "?")),
            "target": redact_pii(view.get("target_table", "?")),
            "environment": redact_pii(view.get("environment", "?")),
            "allow": decision["allow"], "rules": rule_ids,
            "reason": decision["reason"],
        })
    except Exception:
        pass


def evaluate_opa_policy(input_payload: dict) -> dict:
    """Decide whether one agent tool call is allowed.

    Input : {"role" or "roles", "action", "target_table", "environment"}
    Output: {"allow": bool, "reason": str}  (plus "approvers": n when a Staging action
            is allowed only after n human approvals)
    Deny by default: malformed input, unknown values and internal errors all deny.
    """
    rule_ids: list = []
    try:
        decision, rule_ids = _evaluate(input_payload)
    except PolicyInputError:
        decision = _deny(REASON_MALFORMED)
    except Exception:                                   # fail closed on any bug or attack
        decision = _deny(REASON_ERROR)
    _log_decision(input_payload, decision, rule_ids)
    return decision


