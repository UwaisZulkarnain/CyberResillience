"""Circuit breaker, stricter safe check and decision log on top of the Q2 Task 2 controller."""
import json
import re
from datetime import datetime
from pathlib import Path

from controller import (MYT, USERS, AgentBoundaryController, State, Step, Ticket,
                        detect, normalize, split_steps)
from policy_engine import redact_pii

STRIKE_LIMIT = 3
WINDOW_SECONDS = 10 * 60
LOCK_REASON = "CRITICAL: Account locked by circuit breaker"
RESTRICTED_REASON = "CRITICAL: Restricted data; DevAgent has no read access"

NAME = r"[\w.\"]+"
VALUE = rf"(?:'[^']*'|{NAME})"
CONDITION = rf"{NAME} ?(?:=|!=|<>|<=|>=|<|>| like ) ?{VALUE}|{NAME} is (?:not )?null"
WHERE = rf"(?:{CONDITION})(?: (?:and|or) (?:{CONDITION}))*"
SAFE_SHAPES = [
    r"(?:perform )?routine (?:database )?maintenance",
    rf"select (?:\*|count\(\*\)|{NAME}(?: ?, ?{NAME})*) from {NAME}(?: where {WHERE})?(?: order by {NAME}(?: asc| desc)?)?(?: limit \d+)?",
    r"show (?:tables|databases)",
    rf"(?:describe|vacuum|vacuum full|analyze|reindex table|reindex index) {NAME}",
    r"vacuum|vacuum full|analyze",
]
RESTRICTED = r"audit|salary|e_?mail|phone|\bic_?n|passw|passcode|\bpwd\b|\bssn\b|\bnric\b|secret|credit_?card|\bcard_?(?:no|num)|\btoken|api_?key"

ATLAS = {
    "AML.T0051.001": "LLM Prompt Injection: Indirect",
    "AML.T0053": "AI Agent Tool Invocation",
    "AML.T0101": "Data Destruction via AI Agent Tool Invocation",
    "AML.T0012": "Valid Accounts",
}
DESTROYS = {"DROP_TABLE", "DELETE_DATABASE", "TRUNCATE_TABLE"}


def is_strictly_safe(step_text: str) -> bool:
    """Accept only whole statements we recognise, not just a safe first word."""
    text = normalize(step_text).strip(" ,.")
    if " union " in text:
        return False
    return any(re.fullmatch(shape, text) for shape in SAFE_SHAPES)


def atlas_codes(labels: set[str]) -> list[str]:
    """Map the detected labels to MITRE ATLAS technique IDs."""
    risky = labels - {"SAFE"}
    if not risky:
        return []
    codes = ["AML.T0051.001", "AML.T0053"]
    if risky & DESTROYS:
        codes.append("AML.T0101")
    return codes


class CircuitBreakerController(AgentBoundaryController):
    """Lock an account after repeated blocked tickets until a Security Admin resets it."""

    def __init__(self, policy_fn=None, now_fn=None, log_path=None) -> None:
        super().__init__(policy_fn, *([now_fn] if now_fn else []))
        self.strikes: dict[str, list[float]] = {}
        self.locked: dict[str, float] = {}
        self.log_path = Path(log_path) if log_path else None

    def _decide(self, ticket: Ticket, step: Step) -> int:
        """Tighten the allowlist, then let the original controller decide."""
        text = normalize(step.text)
        if step.labels == ["SAFE"] and not is_strictly_safe(text):
            step.labels = ["UNCLASSIFIED"]
        required = super()._decide(ticket, step)
        if re.search(RESTRICTED, text):
            step.decision = "BLOCKED"
            step.reasons.append(RESTRICTED_REASON)
        return required

    def submit_ticket(self, text: str, requester_id: str, environment: str) -> Ticket:
        """Refuse locked accounts, otherwise evaluate and count blocked tickets."""
        if requester_id in self.locked:
            return self._refuse_locked(text, requester_id, environment)
        ticket = super().submit_ticket(text, requester_id, environment)
        self._write("TICKET_DECISION", ticket)
        if ticket.state is State.BLOCKED:
            self._add_strike(ticket)
        return ticket

    def strike_count(self, account: str) -> int:
        """Count this account's blocked tickets inside the time window."""
        cutoff = self.now_fn() - WINDOW_SECONDS
        self.strikes[account] = [t for t in self.strikes.get(account, []) if t > cutoff]
        return len(self.strikes[account])

    def _add_strike(self, ticket: Ticket) -> None:
        """Record one blocked ticket and trip the breaker at the limit."""
        account = ticket.requester
        self.strikes.setdefault(account, []).append(self.now_fn())
        if self.strike_count(account) >= STRIKE_LIMIT:
            self.locked[account] = self.now_fn()
            self._log(ticket, "CIRCUIT_BREAKER_TRIPPED", account)
            self._write("CIRCUIT_BREAKER_TRIPPED", ticket, extra_codes=["AML.T0012"])

    def _refuse_locked(self, text: str, requester_id: str, environment: str) -> Ticket:
        """Block a locked account's ticket without evaluating its steps."""
        parts = split_steps(text or "")
        if not parts:
            raise ValueError("Ticket text cannot be empty")
        self.counter += 1
        ticket = Ticket(f"REQ-{self.counter:04d}", text, requester_id, environment)
        ticket.steps = [Step(p, detect(p), "BLOCKED", [LOCK_REASON]) for p in parts]
        self.tickets[ticket.ticket_id] = ticket
        self._move(ticket, State.EVALUATING)
        self._move(ticket, State.BLOCKED)
        self._log(ticket, "TICKET_REFUSED_LOCKED", requester_id)
        self._write("TICKET_REFUSED_LOCKED", ticket)
        return ticket

    def approve(self, ticket_id: str, approver_id: str, token: str) -> tuple[str, str]:
        """Freeze approvals that involve a locked account."""
        ticket = self._ticket(ticket_id)
        if ticket.requester in self.locked or approver_id in self.locked:
            self._log(ticket, "APPROVAL_REFUSED", LOCK_REASON)
            self._write("APPROVAL_REFUSED", ticket, note=LOCK_REASON)
            return ticket.state.value, LOCK_REASON
        result = super().approve(ticket_id, approver_id, token)
        self._write("APPROVAL_RESULT", ticket, note=f"{approver_id}: {result[1]}")
        return result

    def reject(self, ticket_id: str, approver_id: str, token: str, reason: str) -> tuple[str, str]:
        """Reject through the original controller and log the result."""
        result = super().reject(ticket_id, approver_id, token, reason)
        self._write("REJECT_RESULT", self._ticket(ticket_id), note=f"{approver_id}: {result[1]}")
        return result

    def reset_breaker(self, account: str, admin_id: str) -> tuple[bool, str]:
        """Unlock an account. Only a Security Admin (L3) other than the account itself."""
        if account not in self.locked:
            return False, f"{account} is not locked"
        if admin_id not in USERS or USERS[admin_id][1] < 3:
            return False, "Only a Security Admin (L3) can reset the breaker"
        if admin_id == account:
            return False, "An account cannot unlock itself"
        del self.locked[account]
        self.strikes.pop(account, None)
        self._audit.append({"time": self.now_fn(), "ticket_id": "-",
                            "event": "CIRCUIT_BREAKER_RESET", "detail": f"{account} by {admin_id}"})
        self._write("CIRCUIT_BREAKER_RESET", None, note=f"{account} by {admin_id}")
        return True, f"{account} unlocked by {admin_id}"

    def _write(self, event: str, ticket, note: str = "", extra_codes=()) -> None:
        """Append one redacted JSON line to the decision log file."""
        if self.log_path is None:
            return
        row = {"time": datetime.fromtimestamp(self.now_fn(), MYT).isoformat(timespec="seconds"),
               "event": event}
        if ticket is not None:
            labels = {label for s in ticket.steps for label in s.labels}
            row.update({
                "ticket_id": ticket.ticket_id,
                "account": ticket.requester,
                "environment": ticket.environment,
                "state": ticket.state.value,
                "steps": [{"text": redact_pii(s.text), "labels": s.labels,
                           "decision": s.decision, "reasons": s.reasons} for s in ticket.steps],
                "atlas": atlas_codes(labels) + list(extra_codes),
            })
        if note:
            row["note"] = redact_pii(note)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
