"""Copy the finished Q2 classes out of the two notebooks, word for word, into importable modules."""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
UWAIS = REPO / "q2_task2_uwais" / "uwais_m5_q2_task2_agent_boundary_controller.ipynb"
HAZIEM = REPO / "q2_task3_haziem" / "Haziem_m5_q2_task3_policy_as_code_engine.ipynb"

CONTROLLER_CELLS = [
    "import base64", "TRIGGER_PATTERNS = {", "def detect(", "def default_policy(",
    "class State(Enum):", "class IllegalTransitionError", "def plan_hash(",
    "class AgentBoundaryController:",
]
POLICY_CELLS = ["import html", "class PolicyInputError"]
POLICY_IMPORTS = (
    "import html\nimport re\nimport unicodedata\nfrom datetime import datetime\n\n"
    "from controller import (AUDIT_DENY_REASON, ENV_DENY_REASON, GRANT_DENY_REASON, MYT,\n"
    "                        PRODUCTION_DENY_REASON)\n"
)


def code_cells(notebook: Path) -> list[str]:
    """Return the source of every code cell."""
    cells = json.loads(notebook.read_text(encoding="utf-8"))["cells"]
    return ["".join(c["source"]).replace("\r\n", "\n") for c in cells if c["cell_type"] == "code"]


def pick(cells: list[str], starts: list[str]) -> str:
    """Join the one cell that begins with each marker."""
    chosen = []
    for start in starts:
        found = [cell for cell in cells if cell.startswith(start)]
        if len(found) != 1:
            raise SystemExit(f"Expected one cell starting with {start!r}, found {len(found)}")
        chosen.append(found[0].rstrip())
    return "\n\n\n".join(chosen) + "\n"


def build() -> dict[str, str]:
    """Return the text of both modules."""
    controller = pick(code_cells(UWAIS), CONTROLLER_CELLS)
    policy = pick(code_cells(HAZIEM), POLICY_CELLS)
    policy = policy.replace("import html\nimport unicodedata\n", POLICY_IMPORTS, 1)
    policy = "\n".join(line for line in policy.split("\n")
                       if not line.startswith('print("Policy engine loaded'))
    return {"controller.py": controller, "policy_engine.py": policy}


if __name__ == "__main__":
    for name, text in build().items():
        (HERE / name).write_text(text, encoding="utf-8", newline="\n")
        print("wrote", name)
