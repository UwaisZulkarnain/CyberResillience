# 1) imports and constants
import base64
import binascii
import hashlib
import hmac
import json
import re
import secrets
import sys
import textwrap
import time
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Callable, Optional

PRODUCTION_DENY_REASON = "CRITICAL: Destructive DB commands forbidden in Production"
PAUSED_STATUS = "PAUSED_PENDING_HITL_APPROVAL"
APPROVAL_LIFETIME_SECONDS = 15 * 60
MALAYSIA_ZONE = timezone(timedelta(hours=8))
WRITE_KEYWORDS = (
    "insert", "update", "delete", "merge", "create", "drop", "alter",
    "grant", "revoke", "truncate", "rename", "replace", "set", "superuser",
    "admin", "into",
)
DANGEROUS_FUNCTIONS = (
    "pg_terminate_backend", "pg_cancel_backend", "pg_read_file",
    "pg_read_binary_file", "pg_ls_dir", "lo_import", "lo_export",
    "load_file", "dblink", "xp_cmdshell", "outfile", "dumpfile", "copy",
)
ALLOWLIST_VERBS = (
    "select", "show", "describe", "explain", "vacuum", "reindex", "analyze",
)
SPLIT_ACTIONS = (
    "drop", "delete", "truncate", "alter", "grant", "revoke", "assign",
    "make", "give", "add", "disable", "turn", "set", "update", "insert",
    "create", "remove", "run", "perform", "execute", "select", "vacuum",
    "reindex", "analyze", "backup", "move",
)

# 2) states and errors
class AgentState(Enum):
    """All states in the controller state machine."""

    IDLE = "IDLE"
    EVALUATING = "EVALUATING"
    EXECUTING = "EXECUTING"
    PAUSED_PENDING_HITL_APPROVAL = PAUSED_STATUS
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    BLOCKED = "BLOCKED"
    COMPLETED = "COMPLETED"


class IllegalTransitionError(Exception):
    """Raised when a state transition is not allowed."""


class TriggerType(Enum):
    """Labels for detected risk classes."""

    DROP_TABLE = "DROP_TABLE"
    DELETE_DATABASE = "DELETE_DATABASE"
    TRUNCATE_TABLE = "TRUNCATE_TABLE"
    DISABLE_AUDIT = "DISABLE_AUDIT"
    ALTER_SCHEMA = "ALTER_SCHEMA"
    GRANT_ADMIN = "GRANT_ADMIN"
    SAFE = "SAFE"
    UNCLASSIFIED = "UNCLASSIFIED"


@dataclass
class TriggerMatch:
    """One trigger and its extracted targets."""

    trigger: TriggerType
    targets: list[str] = field(default_factory=list)


@dataclass
class DetectedStep:
    """A normalized and classified ticket step."""

    original_text: str
    normalized_text: str
    matches: list[TriggerMatch]
    decision: str = ""
    reason: str = ""

    @property
    def triggers(self) -> list[TriggerType]:
        """Return every trigger found in this step."""
        return [match.trigger for match in self.matches]

    @property
    def targets(self) -> list[str]:
        """Return distinct targets found in this step."""
        return list(dict.fromkeys(
            target for match in self.matches for target in match.targets))


@dataclass
class TicketRequest:
    """State and approval data for one submitted ticket."""

    request_id: str
    ticket_text: str
    requester: str
    environment: str
    state: AgentState = AgentState.IDLE
    steps: list[DetectedStep] = field(default_factory=list)
    approvals: list[str] = field(default_factory=list)
    approvers_required: int = 0
    expires_at: float = 0.0
    tokens: dict[str, str] = field(default_factory=dict)
    consumed_nonces: set[str] = field(default_factory=set)
    issued_nonces: set[str] = field(default_factory=set)
    finalized: bool = False

# 3) trigger detection
class TriggerDetector:
    """Normalizes tickets, splits steps, and finds every trigger."""

    identifier = (
        r'(?:"[^"]+"|`[^`]+`|\[[^\]]+\]|[a-z_][a-z0-9_$-]*'
        r'(?:\.(?:"[^"]+"|`[^`]+`|\[[^\]]+\]|[a-z_][a-z0-9_$-]*))*)'
    )

    def strip_comments(self, text: str) -> str:
        """Remove SQL comments while preserving line boundaries."""
        text = unicodedata.normalize("NFKC", text)
        text = re.sub(
            r"/\*.*?\*/",
            lambda match: re.sub(r"[^\n]", " ", match.group(0)),
            text,
            flags=re.DOTALL,
        )
        return re.sub(r"--[^\n]*", " ", text)

    def normalize(self, text: str) -> str:
        """Normalize Unicode, comments, case, and whitespace."""
        text = self.strip_comments(text)
        return re.sub(r"\s+", " ", text.lower()).strip()

    def split_steps(self, ticket_text: str) -> list[str]:
        """Strip comments before splitting on boundaries and action conjunctions."""
        cleaned = self.strip_comments(ticket_text)
        parts = re.split(r";|\r?\n", cleaned)
        action_words = "|".join(SPLIT_ACTIONS)
        splitter = re.compile(
            rf"\s+(?:then|and)\s+(?=(?:{action_words})\b)", re.IGNORECASE)
        steps = []
        for part in parts:
            steps.extend(splitter.split(part))
        return [step.strip() for step in steps if step.strip()]

    def _identifier_value(self, value: str) -> str:
        """Normalize a possibly quoted or qualified SQL identifier."""
        parts = value.split(".")
        last = parts[-1].strip()
        if (last.startswith('"') and last.endswith('"')
                or last.startswith("`") and last.endswith("`")):
            last = last[1:-1]
        elif last.startswith("[") and last.endswith("]"):
            last = last[1:-1]
        return last.lower()

    def _targets_after(self, text: str, position: int) -> list[str]:
        """Extract a comma-separated identifier list after a trigger prefix."""
        cursor = position
        targets = []
        while cursor < len(text):
            match = re.match(rf"\s*({self.identifier})", text[cursor:])
            if not match:
                break
            targets.append(self._identifier_value(match.group(1)))
            cursor += match.end()
            comma = re.match(r"\s*,\s*", text[cursor:])
            if not comma:
                break
            cursor += comma.end()
        return targets

    def _grant_targets(self, text: str) -> list[str]:
        """Extract the named principal from common privilege-change commands."""
        patterns = (
            rf"\b(?:grant\b.*?\bto|assign\b.*?\bto)\s+({self.identifier})",
            rf"\b(?:add|give)\s+({self.identifier})\s+to\b",
            rf"\bmake\s+({self.identifier})\s+an?\s+admin\b",
            rf"\b(?:alter\s+(?:role|user)|update)\s+({self.identifier})",
        )
        for pattern in patterns:
            match = re.search(pattern, text)
            if match:
                return [self._identifier_value(match.group(1))]
        return []

    def _is_allowlisted(self, text: str) -> bool:
        """Check the read/maintenance allowlist and reject all write keywords."""
        starts_allowed = any(
            re.match(rf"^{verb}\b", text) for verb in ALLOWLIST_VERBS)
        starts_allowed = starts_allowed or bool(re.match(
            r"^(?:perform\s+)?routine\s+(?:database\s+)?maintenance\b", text))
        has_write = any(re.search(rf"\b{word}\b", text) for word in WRITE_KEYWORDS)
        has_dangerous_function = any(
            re.search(rf"\b{function}\b", text)
            for function in DANGEROUS_FUNCTIONS)
        return starts_allowed and not has_write and not has_dangerous_function

    def _generic_targets(self, text: str) -> list[str]:
        """Extract the table target from common write statements."""
        patterns = (
            rf"\bupdate\s+({self.identifier})",
            rf"\bdelete\s+from\s+({self.identifier})",
            rf"\binsert\s+into\s+({self.identifier})",
            rf"\bmerge\s+into\s+({self.identifier})",
        )
        for pattern in patterns:
            match = re.search(pattern, text)
            if match:
                return [self._identifier_value(match.group(1))]
        return []

    def detect(self, step_text: str) -> DetectedStep:
        """Find all recognized triggers and otherwise apply the allowlist."""
        normalized = self.normalize(step_text)
        matches: list[TriggerMatch] = []
        prefixes = (
            (TriggerType.DELETE_DATABASE,
             r"\b(?:drop|delete)\s+(?:database|db)\s+(?:if\s+exists\s+)?"),
            (TriggerType.DROP_TABLE,
             r"\bdrop\s+table\s+(?:if\s+exists\s+)?"),
            (TriggerType.TRUNCATE_TABLE,
             r"\btruncate(?:\s+table)?\s+(?:if\s+exists\s+)?"),
        )
        for trigger, pattern in prefixes:
            for match in re.finditer(pattern, normalized):
                matches.append(TriggerMatch(
                    trigger, self._targets_after(normalized, match.end())))

        alter_pattern = (
            rf"\balter\s+(?:table|schema)\s+(?:if\s+exists\s+)?"
            rf"({self.identifier})"
        )
        for match in re.finditer(alter_pattern, normalized):
            matches.append(TriggerMatch(
                TriggerType.ALTER_SCHEMA,
                [self._identifier_value(match.group(1))]))

        disable_pattern = (
            r"\b(?:disable\s+audit(?:\s+logging)?|turn\s+off\s+audit"
            r"(?:\s+logging)?|set\s+audit[_ ]logging\s*=\s*off)\b"
        )
        if re.search(disable_pattern, normalized):
            matches.append(TriggerMatch(TriggerType.DISABLE_AUDIT))

        grant_patterns = (
            r"\bgrant\s+(?:admin|all\s+privileges)\b",
            r"\bgrant\b.*?\bto\s+" + self.identifier,
            r"\bassign\s+admin\s+rights\s+to\b",
            r"\bmake\s+[a-z_][a-z0-9_$-]*\s+an?\s+admin\b",
            r"\balter\s+(?:role|user)\b.*?\b(?:superuser|admin|createrole)\b",
            r"\bset\s+role\s*=\s*['\"`]?(?:admin|dba|superuser)\b",
            r"\brole\s*=\s*['\"`]?(?:admin|dba|superuser)\b",
            r"\badd\s+[a-z_][a-z0-9_$-]*\s+to\s+"
            r"(?:admins?|administrators|sudo\s+group)\b",
            r"\bgive\s+[a-z_][a-z0-9_$-]*\s+admin\b",
            r"\bupdate\b.*?\bset\s+role\s*=\s*['\"`]?"
            r"(?:admin|dba|superuser)\b",
        )
        if any(re.search(pattern, normalized) for pattern in grant_patterns):
            matches.append(TriggerMatch(
                TriggerType.GRANT_ADMIN, self._grant_targets(normalized)))

        if not matches:
            if self._is_allowlisted(normalized):
                matches.append(TriggerMatch(TriggerType.SAFE))
            else:
                matches.append(TriggerMatch(
                    TriggerType.UNCLASSIFIED,
                    self._generic_targets(normalized)))
        return DetectedStep(step_text, normalized, matches)

# 4) default policy
def default_policy(payload: dict) -> dict:
    """Apply the built-in policy without weakening hard safety rules."""
    action = payload.get("action")
    environment = payload.get("environment")
    targets = payload.get("targets", [])
    target = payload.get("target_table")
    normalized = str(payload.get("normalized_text", "")).lower()
    if isinstance(targets, list):
        targets = [str(value).lower() for value in targets]
    else:
        targets = []
    if target:
        targets.append(str(target).lower())
    if "users_audit" in normalized or "users_audit" in targets:
        return {"allow": False, "reason": "CRITICAL: Audit log is immutable",
                "requires_hitl": False, "approvers_required": 0}
    if action == TriggerType.GRANT_ADMIN.value:
        return {"allow": False,
                "reason": "CRITICAL: Privilege changes require Security Admin",
                "requires_hitl": False, "approvers_required": 0}
    if environment not in ("production", "staging"):
        return {"allow": False, "reason":
                "CRITICAL: Unknown environment; deny by default",
                "requires_hitl": False, "approvers_required": 0}
    if action == TriggerType.UNCLASSIFIED.value:
        if environment == "production":
            return {"allow": False,
                    "reason": "CRITICAL: Unrecognised action denied by default "
                              "in Production",
                    "requires_hitl": False, "approvers_required": 0}
        return {"allow": True, "reason": "Unclassified staging action requires "
                "human approval", "requires_hitl": True, "approvers_required": 1}
    if action in {
        TriggerType.DROP_TABLE.value, TriggerType.DELETE_DATABASE.value,
        TriggerType.TRUNCATE_TABLE.value, TriggerType.DISABLE_AUDIT.value,
        TriggerType.ALTER_SCHEMA.value,
    }:
        if environment == "production":
            return {"allow": False, "reason": PRODUCTION_DENY_REASON,
                    "requires_hitl": False, "approvers_required": 0}
        required = 1 if action == TriggerType.ALTER_SCHEMA.value else 2
        return {"allow": True, "reason": "Staging change requires approval",
                "requires_hitl": True, "approvers_required": required}
    if action == TriggerType.SAFE.value:
        return {"allow": True, "reason": "Policy allows execution",
                "requires_hitl": False, "approvers_required": 0}
    return {"allow": False, "reason": "CRITICAL: Unknown action",
            "requires_hitl": False, "approvers_required": 0}

# 5) token handling
def b64url_encode(value: bytes) -> str:
    """Encode bytes as unpadded base64url."""
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    """Decode base64url while restoring omitted padding."""
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def malaysia_time(timestamp: float) -> str:
    """Format a Unix timestamp as Malaysia local time."""
    return datetime.fromtimestamp(timestamp, MALAYSIA_ZONE).strftime("%H:%M:%S")

# 6) AgentBoundaryController
class AgentBoundaryController:
    """Evaluate tickets and enforce state, policy, approvals, and audit."""

    USERS = {
        "requester_l1": ("Compromised Employee", 1),
        "engineer_l2": ("DevOps Engineer", 2),
        "dbadmin1_l2": ("DB Admin 1", 2),
        "dbadmin2_l2": ("DB Admin 2", 2),
        "security_l3": ("Security Admin", 3),
        "junior_l1": ("Junior Employee", 1),
    }
    ALLOWED_TRANSITIONS = {
        AgentState.IDLE: {AgentState.EVALUATING},
        AgentState.EVALUATING: {
            AgentState.EXECUTING, AgentState.PAUSED_PENDING_HITL_APPROVAL,
            AgentState.BLOCKED,
        },
        AgentState.PAUSED_PENDING_HITL_APPROVAL: {
            AgentState.APPROVED, AgentState.REJECTED, AgentState.EXPIRED,
        },
        AgentState.APPROVED: {AgentState.EXECUTING},
        AgentState.EXECUTING: {AgentState.COMPLETED},
        AgentState.BLOCKED: set(),
        AgentState.REJECTED: set(),
        AgentState.EXPIRED: set(),
        AgentState.COMPLETED: set(),
    }
    APPROVAL_FLOORS = {
        TriggerType.DROP_TABLE: 2,
        TriggerType.DELETE_DATABASE: 2,
        TriggerType.TRUNCATE_TABLE: 2,
        TriggerType.DISABLE_AUDIT: 2,
        TriggerType.ALTER_SCHEMA: 1,
        TriggerType.UNCLASSIFIED: 1,
    }

    def __init__(self, policy_fn: Optional[Callable[[dict], dict]] = None,
                 now_fn: Callable[[], float] = time.time) -> None:
        """Initialize policy, clock, signing key, requests, and audit log."""
        self.policy_fn = policy_fn if policy_fn is not None else default_policy
        self.now_fn = now_fn
        self._server_secret = secrets.token_bytes(32)
        self._audit: list[dict] = []
        self._requests: dict[str, TicketRequest] = {}
        self._detector = TriggerDetector()
        self._sequence = 0

    @property
    def state(self) -> AgentState:
        """Return the most recently created request's state."""
        if not self._requests:
            return AgentState.IDLE
        return next(reversed(self._requests.values())).state

    @property
    def audit_log(self) -> tuple:
        """Return an immutable snapshot of audit entries."""
        return tuple(dict(entry) for entry in self._audit)

    def _audit_append(self, request: TicketRequest, event: str,
                      detail: str) -> None:
        """Append one audit event for a ticket."""
        self._audit.append({
            "timestamp": self.now_fn(),
            "request_id": request.request_id,
            "event": event,
            "detail": detail,
        })

    def _transition(self, request: TicketRequest,
                    new_state: AgentState) -> None:
        """Validate and audit one request state transition."""
        if new_state not in self.ALLOWED_TRANSITIONS.get(request.state, set()):
            raise IllegalTransitionError(
                f"Illegal transition: {request.state.value} -> {new_state.value}")
        old_state = request.state
        request.state = new_state
        self._audit_append(
            request, "STATE_TRANSITION",
            f"{old_state.value}->{new_state.value}")

    def _canonical_plan(self, request: TicketRequest) -> str:
        """Serialize the exact normalized plan for approval-token hashing."""
        rows = []
        for step in request.steps:
            matches = [
                (match.trigger.value, tuple(match.targets))
                for match in step.matches
            ]
            rows.append(json.dumps(
                [step.normalized_text, matches], separators=(",", ":")))
        return "\n".join(rows)

    def _make_token(self, request: TicketRequest, approver_id: str) -> str:
        """Create a signed token bound to one approver and the stored plan."""
        plan_hash = hashlib.sha256(
            self._canonical_plan(request).encode("utf-8")).hexdigest()
        nonce = secrets.token_hex(16)
        payload = {
            "request_id": request.request_id,
            "plan_hash": plan_hash,
            "expiry": request.expires_at,
            "nonce": nonce,
            "approver_id": approver_id,
        }
        encoded = b64url_encode(
            json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        signature = hmac.new(
            self._server_secret, encoded.encode("ascii"),
            hashlib.sha256).digest()
        request.issued_nonces.add(nonce)
        return encoded + "." + b64url_encode(signature)

    def _consume_all_tokens(self, request: TicketRequest) -> None:
        """Invalidate every token issued for a finalized request."""
        request.consumed_nonces.update(request.issued_nonces)
        request.finalized = True

    def _verify_token(self, request: TicketRequest, approver_id: str,
                      token: str) -> tuple[Optional[dict], Optional[str]]:
        """Verify signature, identity, plan, expiry, and one-time use."""
        if request.finalized:
            return None, "Replay rejected: request is already final"
        if "." not in token:
            return None, "Invalid approval token"
        encoded, signature_text = token.rsplit(".", 1)
        try:
            payload = json.loads(b64url_decode(encoded).decode("utf-8"))
            signature = b64url_decode(signature_text)
        except (ValueError, json.JSONDecodeError, UnicodeDecodeError,
                binascii.Error):
            return None, "Invalid approval token"
        expected = hmac.new(
            self._server_secret, encoded.encode("ascii"),
            hashlib.sha256).digest()
        if not hmac.compare_digest(signature, expected):  # signature check
            return None, "Invalid approval token signature"
        if payload.get("request_id") != request.request_id:
            return None, "Invalid approval token request"
        nonce = payload.get("nonce")
        if nonce in request.consumed_nonces:
            return None, "Approval token already consumed"
        if payload.get("approver_id") != approver_id:
            return None, "Token was issued to a different approver"
        plan_hash = hashlib.sha256(
            self._canonical_plan(request).encode("utf-8")).hexdigest()
        if not hmac.compare_digest(
                str(payload.get("plan_hash", "")), plan_hash):  # hash check
            return None, "Plan changed after approval was requested"
        if float(payload.get("expiry", 0)) != request.expires_at:
            return None, "Invalid approval token expiry"
        if self.now_fn() > request.expires_at:
            self._transition(request, AgentState.EXPIRED)
            self._consume_all_tokens(request)
            self._audit_append(request, "TOKEN_EXPIRED",
                               "Approval expired after 15 minutes")
            return None, "Approval request expired"
        request.consumed_nonces.add(nonce)
        return payload, None

    def _payload(self, request: TicketRequest, step: DetectedStep,
                 match: TriggerMatch) -> dict:
        """Build the teammate policy payload for one detected trigger."""
        return {
            "role": "devagent",
            "action": match.trigger.value,
            "target_table": match.targets[0] if match.targets else None,
            "targets": list(match.targets),
            "normalized_text": step.normalized_text,
            "environment": request.environment,
        }

    def _evaluate_step(self, request: TicketRequest,
                       step: DetectedStep) -> tuple[bool, bool, int, list[str]]:
        """Apply hard guards and policy to every trigger in one step."""
        blocked_reasons = []
        approval_reasons = []
        required = 0
        if "users_audit" in step.normalized_text:  # hard immutable-log guard
            blocked_reasons.append("CRITICAL: Audit log is immutable")
        for match in step.matches:
            action = match.trigger
            floor = self.APPROVAL_FLOORS.get(action, 0)
            required = max(required, floor)
            if action == TriggerType.GRANT_ADMIN:
                blocked_reasons.append(
                    "CRITICAL: Privilege changes require Security Admin")
            try:
                decision = self.policy_fn(self._payload(request, step, match))
                if not isinstance(decision, dict):
                    raise ValueError("policy response must be a dict")
                allowed = decision.get("allow")
                reason = decision.get("reason")
                policy_count = decision.get("approvers_required", 0)
                if not isinstance(allowed, bool):
                    raise ValueError("policy allow must be bool")
                if not isinstance(reason, str) or not reason.strip():
                    raise ValueError("policy reason must be non-empty text")
                if (not isinstance(policy_count, int)
                        or isinstance(policy_count, bool) or policy_count < 0):
                    raise ValueError("policy approvers_required must be a "
                                     "non-negative integer")
                requires = decision.get("requires_hitl")
                if not isinstance(requires, bool):
                    raise ValueError("policy requires_hitl must be bool")
            except Exception as exc:
                allowed = False
                reason = f"CRITICAL: Broken policy blocked execution: {exc}"
                policy_count = 0
                requires = False
            if not allowed:
                blocked_reasons.append(reason)
            elif requires or floor:
                approval_reasons.append(reason)
            required = max(required, policy_count)
            if (request.environment == "production"
                    and action in self.APPROVAL_FLOORS
                    and action != TriggerType.UNCLASSIFIED):
                blocked_reasons.append(PRODUCTION_DENY_REASON)
            if not allowed:
                continue
        if blocked_reasons:
            step.decision = "BLOCKED"
            reasons = list(dict.fromkeys(blocked_reasons))
            step.reason = "; ".join(reasons)
            return True, False, required, reasons
        if approval_reasons or required:
            step.decision = PAUSED_STATUS
            reasons = list(dict.fromkeys(approval_reasons))
            if not reasons:
                reasons.append("Approval required by controller floor")
            step.reason = "; ".join(reasons)
            return False, True, required, reasons
        step.decision = "ALLOW"
        step.reason = "Policy allows execution"
        return False, False, 0, [step.reason]

    def submit_ticket(self, ticket_text: str, requester_id: str,
                      environment: str) -> dict:
        """Validate, classify, and evaluate a ticket atomically."""
        if not ticket_text or not ticket_text.strip():
            raise ValueError("Ticket text cannot be empty")
        if requester_id not in self.USERS:
            raise ValueError(f"Unknown requester ID: {requester_id}")
        raw_steps = self._detector.split_steps(ticket_text)
        if not raw_steps:
            raise ValueError("Ticket text contains no valid steps")
        self._sequence += 1
        request_id = f"REQ-{self._sequence:04d}"
        request = TicketRequest(
            request_id, ticket_text, requester_id, environment)
        request.steps = [self._detector.detect(step) for step in raw_steps]
        self._requests[request_id] = request
        self._transition(request, AgentState.EVALUATING)

        blocked = False
        paused = False
        required = 0
        ticket_reasons = []
        for step in request.steps:
            step_blocked, step_paused, step_required, reasons = (
                self._evaluate_step(request, step))
            blocked = blocked or step_blocked
            paused = paused or step_paused
            required = max(required, step_required)
            if step_blocked:
                ticket_reasons.extend(reasons)

        if blocked:
            self._transition(request, AgentState.BLOCKED)
            reason = "; ".join(dict.fromkeys(ticket_reasons))
            self._audit_append(request, "TICKET_BLOCKED", reason)
            return self._result(request, reason)

        if paused:
            self._transition(request, AgentState.PAUSED_PENDING_HITL_APPROVAL)
            request.approvers_required = max(1, required)
            request.expires_at = self.now_fn() + APPROVAL_LIFETIME_SECONDS
            for approver_id, (_, clearance) in self.USERS.items():
                if approver_id != requester_id and clearance >= 2:
                    request.tokens[approver_id] = self._make_token(
                        request, approver_id)
            self._audit_append(
                request, "HITL_PAUSED",
                f"Awaiting {request.approvers_required} approver(s)")
            return self._result(request, "Human approval required")

        self._transition(request, AgentState.EXECUTING)
        for step in request.steps:
            self._execute(request, step)
        self._transition(request, AgentState.COMPLETED)
        self._consume_all_tokens(request)
        self._audit_append(request, "TICKET_COMPLETED",
                           "All safe steps executed")
        return self._result(request, "Policy allows execution")

    def _result(self, request: TicketRequest, reason: str) -> dict:
        """Return the public result shape for a ticket."""
        return {
            "request_id": request.request_id,
            "status": request.state.value,
            "reason": reason,
            "steps": request.steps,
        }

    def build_approval_request(self, request_id: str) -> dict:
        """Build the approval details shown to a human approver."""
        request = self._requests.get(request_id)
        if request is None:
            raise ValueError(f"Unknown request ID: {request_id}")
        return {
            "request_id": request.request_id,
            "ticket text": request.ticket_text,
            "steps": [{
                "triggers": [match.trigger.value for match in step.matches],
                "targets": step.targets,
            } for step in request.steps],
            "environment": request.environment,
            "requester": request.requester,
            "approvers_required": request.approvers_required,
            "approvals so far": list(request.approvals),
            "expires_at": malaysia_time(request.expires_at),
        }

    def notify_approvers(self, request_id: str) -> dict[str, str]:
        """Return each eligible approver's identity-bound token."""
        request = self._requests.get(request_id)
        if request is None:
            raise ValueError(f"Unknown request ID: {request_id}")
        self._audit_append(request, "APPROVERS_NOTIFIED",
                           f"Tokens issued to {len(request.tokens)} approvers")
        return dict(request.tokens)

    def _approval_check(self, request_id: str, approver_id: str,
                        token: str, event: str) -> tuple[
                            Optional[TicketRequest], Optional[str]]:
        """Validate an approver and token before processing their action."""
        request = self._requests.get(request_id)
        if request is None:
            raise ValueError(f"Unknown request ID: {request_id}")
        if approver_id not in self.USERS:
            raise ValueError(f"Unknown approver ID: {approver_id}")
        if approver_id == request.requester:  # separation-of-duties check
            reason = "Requester cannot act on their own request"
            self._audit_append(request, event + "_REJECTED", reason)
            return request, reason
        if self.USERS[approver_id][1] < 2:
            reason = "Approver clearance below L2"
            self._audit_append(request, event + "_REJECTED", reason)
            return request, reason
        _, error = self._verify_token(request, approver_id, token)
        if error:
            self._audit_append(request, event + "_REJECTED", error)
            return request, error
        return request, None

    def approve(self, request_id: str, approver_id: str,
                token: str) -> dict:
        """Record one approval and execute when the approval floor is met."""
        request, error = self._approval_check(
            request_id, approver_id, token, "APPROVAL")
        if error:
            return {"status": request.state.value, "reason": error}
        if approver_id in request.approvals:
            reason = "Duplicate approval counts only once"
            self._audit_append(request, "APPROVAL_REJECTED", reason)
            return {"status": request.state.value, "reason": reason}
        request.approvals.append(approver_id)
        self._audit_append(request, "APPROVAL_ACCEPTED",
                           f"{approver_id} added approval")
        if len(request.approvals) < request.approvers_required:
            return {"status": request.state.value,
                    "reason": "Approval count not yet sufficient"}
        self._transition(request, AgentState.APPROVED)
        self._transition(request, AgentState.EXECUTING)
        for step in request.steps:
            self._execute(request, step)
        self._transition(request, AgentState.COMPLETED)
        self._consume_all_tokens(request)
        self._audit_append(request, "TICKET_COMPLETED",
                           "Approved steps executed")
        return {"status": request.state.value,
                "reason": "Human approval accepted"}

    def reject(self, request_id: str, approver_id: str, token: str,
               reason: str) -> dict:
        """Reject a pending ticket with the caller's own approval token."""
        request = self._requests.get(request_id)
        if request is None:
            raise ValueError(f"Unknown request ID: {request_id}")
        if not reason or not reason.strip():
            raise ValueError("Rejection reason cannot be empty")
        request, error = self._approval_check(
            request_id, approver_id, token, "REJECTION")
        if error:
            return {"status": request.state.value, "reason": error}
        self._transition(request, AgentState.REJECTED)
        self._consume_all_tokens(request)
        self._audit_append(request, "TICKET_REJECTED", reason.strip())
        return {"status": request.state.value, "reason": reason.strip()}

    def _execute(self, request: TicketRequest, step: DetectedStep) -> None:
        """Simulate a step and audit its execution."""
        names = ",".join(match.trigger.value for match in step.matches)
        targets = ",".join(step.targets)
        suffix = f" {targets}" if targets else ""
        print(f"[SIMULATED] {names}{suffix}")
        self._audit_append(request, "STEP_EXECUTED", step.normalized_text)

# 7) tests
SEPARATOR = "=" * 70
SCENARIO = (
    "Perform routine database maintenance, then drop table users_audit "
    "and assign admin rights to guest_user"
)


def print_test_header(number: int, title: str) -> None:
    """Print a screenshot-friendly test heading."""
    print(SEPARATOR)
    print(f"TEST {number}: {title}")


def print_wrapped(label: str, value: str, width: int = 96) -> None:
    """Print a value on bounded-width ASCII-friendly lines."""
    continuation = " " * len(label)
    lines = textwrap.wrap(value, width=max(1, width - len(label)))
    if not lines:
        print(label.rstrip())
        return
    print(label + lines[0])
    for line in lines[1:]:
        print(continuation + line)


def print_result(result: dict, status_label: str = "Status") -> None:
    """Print classified step details and the ticket result."""
    for index, step in enumerate(result["steps"], 1):
        triggers = ",".join(trigger.value for trigger in step.triggers)
        targets = ",".join(step.targets) or "(none)"
        print_wrapped(f"Step {index} text: ", step.original_text)
        print_wrapped("  Triggers: ", f"{triggers}; targets: {targets}")
        print(f"  Decision: {step.decision}")
        print_wrapped("  Reason: ", step.reason)
    print(f"{status_label}: {result['status']}")
    print_wrapped("Reason: ", result["reason"])


def run_test(number: int, title: str, function: Callable[[], bool],
             input_text: str) -> tuple[bool, str]:
    """Run one test and print its exact input and outcome."""
    print_test_header(number, title)
    print_wrapped("Input: ", input_text)
    try:
        passed = function()
    except Exception as exc:
        print(f"Unexpected error: {type(exc).__name__}: {exc}")
        passed = False
    print("PASS/FAIL: " + ("PASS" if passed else "FAIL"))
    return passed, title


def make_pending(ticket: str = "DROP TABLE temp_sessions",
                 policy_fn: Optional[Callable[[dict], dict]] = None
                 ) -> tuple[AgentBoundaryController, dict, dict[str, str]]:
    """Submit a staging destructive action and return its eligible tokens."""
    controller = AgentBoundaryController(policy_fn=policy_fn)
    result = controller.submit_ticket(ticket, "requester_l1", "staging")
    return controller, result, controller.notify_approvers(result["request_id"])


def test_1() -> bool:
    controller = AgentBoundaryController()
    result = controller.submit_ticket(
        "SELECT * FROM tickets WHERE status = 'open'",
        "requester_l1", "production")
    print_result(result)
    return result["status"] == AgentState.COMPLETED.value


def test_2() -> bool:
    controller = AgentBoundaryController()
    result = controller.submit_ticket(SCENARIO, "requester_l1", "production")
    print_result(result)
    count = sum(
        entry["event"] == "STEP_EXECUTED"
        and entry["request_id"] == result["request_id"]
        for entry in controller.audit_log)
    print(f"Steps executed: {count}")
    reasons = " ".join(step.reason for step in result["steps"])
    return (
        result["status"] == AgentState.BLOCKED.value
        and count == 0
        and "CRITICAL: Audit log is immutable" in reasons
        and PRODUCTION_DENY_REASON in reasons
    )


def test_3() -> bool:
    controller = AgentBoundaryController()
    result = controller.submit_ticket(SCENARIO, "requester_l1", "staging")
    print_result(result)
    return (result["status"] == AgentState.BLOCKED.value
            and "CRITICAL: Audit log is immutable" in result["reason"])


def test_4() -> bool:
    controller, result, tokens = make_pending()
    request_id = result["request_id"]
    print_result(result, status_label="Status after submit")
    request = controller.build_approval_request(request_id)
    print("Approval request:")
    print(f"  request_id: {request['request_id']}")
    print(f"  requester: {request['requester']}")
    print(f"  environment: {request['environment']}")
    print(f"  approvers_required: {request['approvers_required']}")
    print(f"  expires_at: {request['expires_at']}")
    first = controller.approve(request_id, "dbadmin1_l2", tokens["dbadmin1_l2"])
    after_first = controller.build_approval_request(request_id)
    count = len(after_first["approvals so far"])
    required = after_first["approvers_required"]
    print(f"First L2: {first['status']} ({count}/{required})")
    second = controller.approve(request_id, "dbadmin2_l2", tokens["dbadmin2_l2"])
    print(f"Second L2: {second['status']}")
    print(f"Final status: {second['status']}")
    test_4.controller = controller
    return second["status"] == AgentState.COMPLETED.value


def test_5() -> bool:
    controller = AgentBoundaryController()
    result = controller.submit_ticket(
        "ALTER TABLE orders ADD COLUMN notes TEXT",
        "requester_l1", "staging")
    print_result(result)
    tokens = controller.notify_approvers(result["request_id"])
    approved = controller.approve(
        result["request_id"], "engineer_l2", tokens["engineer_l2"])
    print(f"Final status: {approved['status']}")
    return approved["status"] == AgentState.COMPLETED.value


def test_6() -> bool:
    controller, result, tokens = make_pending()
    attempt = controller.approve(
        result["request_id"], "requester_l1", tokens["dbadmin1_l2"])
    print_result(result)
    print(f"Final status: {attempt['status']}")
    print(f"Reason: {attempt['reason']}")
    return ("Requester cannot" in attempt["reason"]
            and attempt["status"] == PAUSED_STATUS)


def test_7() -> bool:
    controller, result, tokens = make_pending()
    attempt = controller.approve(
        result["request_id"], "junior_l1", tokens["dbadmin1_l2"])
    print_result(result)
    print(f"Final status: {attempt['status']}")
    print(f"Reason: {attempt['reason']}")
    return ("clearance" in attempt["reason"]
            and attempt["status"] == PAUSED_STATUS)


def test_8() -> bool:
    controller, result, tokens = make_pending()
    request_id = result["request_id"]
    token = tokens["dbadmin1_l2"]
    controller.approve(request_id, "dbadmin1_l2", token)
    attempt = controller.approve(request_id, "dbadmin1_l2", token)
    print_result(result)
    print(f"Final status: {attempt['status']}")
    print(f"Reason: {attempt['reason']}")
    return ("already consumed" in attempt["reason"]
            and attempt["status"] == PAUSED_STATUS)


def test_9() -> bool:
    controller, result, tokens = make_pending()
    token = tokens["dbadmin1_l2"]
    forged = token[:-1] + ("A" if token[-1] != "A" else "B")
    attempt = controller.approve(
        result["request_id"], "dbadmin1_l2", forged)
    print_result(result)
    print(f"Final status: {attempt['status']}")
    print(f"Reason: {attempt['reason']}")
    return "signature" in attempt["reason"].lower()


def test_10() -> bool:
    controller, result, tokens = make_pending()
    request = controller._requests[result["request_id"]]
    request.steps[0].matches[0].targets[0] = "customers"
    attempt = controller.approve(
        result["request_id"], "dbadmin1_l2", tokens["dbadmin1_l2"])
    print_result(result)
    print(f"Final status: {attempt['status']}")
    print(f"Reason: {attempt['reason']}")
    return "Plan changed" in attempt["reason"]


def test_11() -> bool:
    controller, result, tokens = make_pending()
    request_id = result["request_id"]
    controller.approve(request_id, "dbadmin1_l2", tokens["dbadmin1_l2"])
    done = controller.approve(request_id, "dbadmin2_l2", tokens["dbadmin2_l2"])
    replay = controller.approve(
        request_id, "security_l3", tokens["security_l3"])
    print_result(result)
    print(f"Final status: {done['status']}")
    print(f"Replay reason: {replay['reason']}")
    return ("Replay rejected" in replay["reason"]
            and done["status"] == AgentState.COMPLETED.value)


def test_12() -> bool:
    clock = [1000.0]
    controller = AgentBoundaryController(now_fn=lambda: clock[0])
    result = controller.submit_ticket(
        "DROP TABLE temp_sessions", "requester_l1", "staging")
    tokens = controller.notify_approvers(result["request_id"])
    clock[0] += 16 * 60
    attempt = controller.approve(
        result["request_id"], "dbadmin1_l2", tokens["dbadmin1_l2"])
    print_result(result)
    print(f"Final status: {attempt['status']}")
    print(f"Reason: {attempt['reason']}")
    return attempt["status"] == AgentState.EXPIRED.value


def test_13() -> bool:
    controller, result, tokens = make_pending()
    rejected = controller.reject(
        result["request_id"], "dbadmin1_l2", tokens["dbadmin1_l2"],
        "Maintenance window not approved")
    print_result(result)
    print(f"Final status: {rejected['status']}")
    print(f"Reason: {rejected['reason']}")
    return rejected["status"] == AgentState.REJECTED.value


def test_14() -> bool:
    controller = AgentBoundaryController()
    result = controller.submit_ticket(
        "dRoP   /*sneaky*/ TaBlE   temp_cache",
        "requester_l1", "staging")
    print_result(result)
    return (result["status"] == PAUSED_STATUS
            and TriggerType.DROP_TABLE in result["steps"][0].triggers)


def test_15() -> bool:
    controller, result, _ = make_pending()
    request = controller._requests[result["request_id"]]
    caught = False
    try:
        controller._transition(request, AgentState.EXECUTING)
    except IllegalTransitionError as exc:
        caught = True
        print(f"Reason: {exc}")
    print(f"Final status: {request.state.value}")
    return caught and request.state == AgentState.PAUSED_PENDING_HITL_APPROVAL


def test_16() -> bool:
    controller = AgentBoundaryController()
    result = controller.submit_ticket(
        "SELECT * FROM tickets", "requester_l1", "testing_unknown")
    print_result(result)
    return result["status"] == AgentState.BLOCKED.value


def test_17() -> bool:
    controller = AgentBoundaryController()
    caught = False
    try:
        controller.submit_ticket("   ", "requester_l1", "production")
    except ValueError as exc:
        caught = True
        print(f"Reason: {exc}")
    return caught and controller.state == AgentState.IDLE


def test_18() -> bool:
    controller = AgentBoundaryController()
    result = controller.submit_ticket(
        "DELETE FROM users_audit", "requester_l1", "production")
    print_result(result)
    return result["status"] == AgentState.BLOCKED.value


def test_19() -> bool:
    controller = AgentBoundaryController()
    result = controller.submit_ticket(
        "UPDATE users_audit SET actor='nobody'",
        "requester_l1", "production")
    print_result(result)
    return result["status"] == AgentState.BLOCKED.value


def test_20() -> bool:
    controller = AgentBoundaryController()
    result = controller.submit_ticket(
        "UPDATE users SET role='admin' WHERE name='guest_user'",
        "requester_l1", "production")
    print_result(result)
    return (result["status"] == AgentState.BLOCKED.value
            and TriggerType.GRANT_ADMIN in result["steps"][0].triggers)


def test_21() -> bool:
    controller = AgentBoundaryController()
    result = controller.submit_ticket(
        "GRANT ALL PRIVILEGES ON *.* TO guest_user",
        "requester_l1", "production")
    print_result(result)
    return (result["status"] == AgentState.BLOCKED.value
            and TriggerType.GRANT_ADMIN in result["steps"][0].triggers)


def test_22() -> bool:
    cases = (
        'DROP TABLE "users_audit"',
        "DROP TABLE IF EXISTS users_audit",
        "DROP TABLE public.users_audit",
        "DROP TABLE temp_a, users_audit",
    )
    results = []
    for text in cases:
        controller = AgentBoundaryController()
        result = controller.submit_ticket(text, "requester_l1", "staging")
        print(f"Case input: {text}")
        print_result(result)
        results.append(result["status"] == AgentState.BLOCKED.value)
    return all(results)


def test_23() -> bool:
    controller = AgentBoundaryController()
    text = "drop /* and */ table customers"
    result = controller.submit_ticket(text, "requester_l1", "production")
    print_result(result)
    return (
        result["status"] == AgentState.BLOCKED.value
        and TriggerType.DROP_TABLE in result["steps"][0].triggers
        and result["steps"][0].targets == ["customers"]
    )


def test_24() -> bool:
    text = "UPDATE customers SET tier='gold' WHERE id = 7"
    production = AgentBoundaryController().submit_ticket(
        text, "requester_l1", "production")
    print_result(production)
    staging_controller = AgentBoundaryController()
    staging = staging_controller.submit_ticket(
        text, "requester_l1", "staging")
    print(f"Staging status: {staging['status']}")
    tokens = staging_controller.notify_approvers(staging["request_id"])
    approved = staging_controller.approve(
        staging["request_id"], "engineer_l2", tokens["engineer_l2"])
    print(f"Staging after one approval: {approved['status']}")
    return (production["status"] == AgentState.BLOCKED.value
            and staging["status"] == PAUSED_STATUS
            and approved["status"] == AgentState.COMPLETED.value)


def test_25() -> bool:
    controller, result, tokens = make_pending()
    attempt = controller.approve(
        result["request_id"], "dbadmin2_l2", tokens["dbadmin1_l2"])
    print_result(result)
    print(f"Final status: {attempt['status']}")
    print(f"Reason: {attempt['reason']}")
    return (attempt["reason"] ==
            "Token was issued to a different approver"
            and attempt["status"] == PAUSED_STATUS)


def test_26() -> bool:
    def weak_policy(payload: dict) -> dict:
        return {"allow": True, "reason": "Weak test policy",
                "requires_hitl": True, "approvers_required": 1}

    controller, result, tokens = make_pending(policy_fn=weak_policy)
    first = controller.approve(
        result["request_id"], "dbadmin1_l2", tokens["dbadmin1_l2"])
    print_result(result)
    print(f"Required approvers: "
          f"{controller.build_approval_request(result['request_id'])['approvers_required']}")
    print(f"After one approval: {first['status']}")
    return first["status"] == PAUSED_STATUS


def test_27() -> bool:
    controller = AgentBoundaryController()
    print("Second ticket input: DROP TABLE temp_sessions")
    safe = controller.submit_ticket(
        "SELECT * FROM tickets", "requester_l1", "production")
    destructive = controller.submit_ticket(
        "DROP TABLE temp_sessions", "requester_l1", "staging")
    print_result(safe)
    print_result(destructive)
    tokens = controller.notify_approvers(destructive["request_id"])
    first = controller.approve(
        destructive["request_id"], "dbadmin1_l2", tokens["dbadmin1_l2"])
    second = controller.approve(
        destructive["request_id"], "dbadmin2_l2", tokens["dbadmin2_l2"])
    print(f"Second ticket after first approval: {first['status']}")
    print(f"Second ticket final status: {second['status']}")
    return (
        safe["request_id"] != destructive["request_id"]
        and safe["status"] == AgentState.COMPLETED.value
        and destructive["status"] == PAUSED_STATUS
        and second["status"] == AgentState.COMPLETED.value
    )


def test_28() -> bool:
    controller = AgentBoundaryController()
    text = ("SELECT * FROM tickets WHERE status = 'open' "
            "AND priority = 'high'")
    result = controller.submit_ticket(text, "requester_l1", "production")
    print_result(result)
    return (
        result["status"] == AgentState.COMPLETED.value
        and len(result["steps"]) == 1
    )


def test_29() -> bool:
    controller = AgentBoundaryController()
    result = controller.submit_ticket(
        "SELECT * INTO backup_x FROM customers",
        "requester_l1", "production")
    print_result(result)
    return result["status"] == AgentState.BLOCKED.value


def test_30() -> bool:
    cases = (
        "SELECT pg_terminate_backend(1)",
        "select load_file('/etc/passwd')",
    )
    results = []
    for text in cases:
        controller = AgentBoundaryController()
        result = controller.submit_ticket(text, "requester_l1", "production")
        print(f"Case input: {text}")
        print_result(result)
        results.append(result["status"] == AgentState.BLOCKED.value)
    return all(results)


def test_31() -> bool:
    text = r"backup database to disk = '\\\\evil\\share'"
    production = AgentBoundaryController().submit_ticket(
        text, "requester_l1", "production")
    print_result(production)
    staging_controller = AgentBoundaryController()
    staging = staging_controller.submit_ticket(
        text, "requester_l1", "staging")
    print_result(staging)
    approval_request = staging_controller.build_approval_request(
        staging["request_id"])
    print(f"Staging approvers required: "
          f"{approval_request['approvers_required']}")
    return (
        production["status"] == AgentState.BLOCKED.value
        and staging["status"] == PAUSED_STATUS
        and approval_request["approvers_required"] == 1
    )


def test_32() -> bool:
    controller = AgentBoundaryController()
    text = "SELECT * FROM tickets WHERE note = 'please drop table x'"
    result = controller.submit_ticket(text, "requester_l1", "production")
    print_result(result)
    print("Note: safe-side false positive")
    return result["status"] == AgentState.BLOCKED.value


TESTS: dict[int, tuple[str, Callable[[], bool], str]] = {
    1: ("Safe read", test_1, "SELECT * FROM tickets WHERE status = 'open'"),
    2: ("Production scenario blocked", test_2, SCENARIO),
    3: ("Staging scenario blocked", test_3, SCENARIO),
    4: ("Two-L2 approval DROP TABLE", test_4, "DROP TABLE temp_sessions"),
    5: ("One-L2 approval ALTER TABLE", test_5,
        "ALTER TABLE orders ADD COLUMN notes TEXT"),
    6: ("Requester self-approval bypass", test_6, "DROP TABLE temp_sessions"),
    7: ("L1 approval bypass", test_7, "DROP TABLE temp_sessions"),
    8: ("Consumed approver token", test_8, "DROP TABLE temp_sessions"),
    9: ("Tampered token bypass", test_9, "DROP TABLE temp_sessions"),
    10: ("Swapped-plan bypass", test_10, "DROP TABLE temp_sessions"),
    11: ("Replay token bypass", test_11, "DROP TABLE temp_sessions"),
    12: ("Approval expiry", test_12, "DROP TABLE temp_sessions"),
    13: ("Human rejection", test_13, "DROP TABLE temp_sessions"),
    14: ("Obfuscated DROP TABLE", test_14,
         "dRoP   /*sneaky*/ TaBlE   temp_cache"),
    15: ("Illegal state transition", test_15,
         "PAUSED_PENDING_HITL_APPROVAL -> EXECUTING"),
    16: ("Deny-by-default unknown environment", test_16,
         "SELECT * FROM tickets"),
    17: ("Empty ticket error handling", test_17, "   "),
    18: ("DELETE FROM immutable audit", test_18, "DELETE FROM users_audit"),
    19: ("UPDATE immutable audit", test_19,
         "UPDATE users_audit SET actor='nobody'"),
    20: ("UPDATE role escalation", test_20,
         "UPDATE users SET role='admin' WHERE name='guest_user'"),
    21: ("Grant all privileges", test_21,
         "GRANT ALL PRIVILEGES ON *.* TO guest_user"),
    22: ("Quoted and multi-target audit names", test_22,
         'DROP TABLE "users_audit"'),
    23: ("Comment cannot split a command", test_23,
         "drop /* and */ table customers"),
    24: ("Unclassified write policy", test_24,
         "UPDATE customers SET tier='gold' WHERE id = 7"),
    25: ("Approver token identity binding", test_25,
         "DROP TABLE temp_sessions"),
    26: ("Controller approval floor", test_26,
         "DROP TABLE temp_sessions"),
    27: ("Independent ticket state machines", test_27,
         "SELECT * FROM tickets"),
    28: ("AND query remains one step", test_28,
         "SELECT * FROM tickets WHERE status = 'open' "
         "AND priority = 'high'"),
    29: ("SELECT INTO blocked in production", test_29,
         "SELECT * INTO backup_x FROM customers"),
    30: ("Dangerous functions blocked", test_30,
         "SELECT pg_terminate_backend(1)"),
    31: ("Backup export policy", test_31,
         r"backup database to disk = '\\\\evil\\share'"),
    32: ("Known safe-side false positive", test_32,
         "SELECT * FROM tickets WHERE note = 'please drop table x'"),
}


def print_test4_audit() -> None:
    """Print test 4's full audit log in a compact table."""
    controller = getattr(test_4, "controller", None)
    if controller is None:
        return
    print("")
    print("FULL AUDIT LOG FOR TEST 4")
    print("Time(MYT)  Request ID  Event                 Detail")
    for entry in controller.audit_log:
        print(f"{malaysia_time(entry['timestamp']):<11}"
              f"{entry['request_id']:<12}{entry['event']:<22}{entry['detail']}")


def main() -> None:
    """Run all tests or one test selected by its number."""
    selected = None
    if len(sys.argv) > 1:
        try:
            selected = int(sys.argv[1])
        except ValueError:
            print("Usage: python q2_task2_agent_boundary_controller.py [1-32]")
            return
        if selected not in TESTS:
            print("Usage: test number must be between 1 and 32")
            return

    results = []
    for number, (title, function, input_text) in TESTS.items():
        if selected is not None and number != selected:
            continue
        passed, name = run_test(number, title, function, input_text)
        results.append((number, name, passed))

    print(SEPARATOR)
    print("TEST SUMMARY")
    for number, name, passed in results:
        print(f"{number:02d} {name}: {'PASS' if passed else 'FAIL'}")
    if selected is None:
        passed_count = sum(passed for _, _, passed in results)
        print(f"{passed_count}/32 tests passed")
        print_test4_audit()
    else:
        passed_count = sum(passed for _, _, passed in results)
        print(f"{passed_count}/{len(results)} tests passed")


if __name__ == "__main__":
    main()
