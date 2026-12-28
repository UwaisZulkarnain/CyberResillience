| Figure | File | Source cell | Report caption |
|---|---|---|---|
| 6 | [fig06_trigger_patterns.png](png/fig06_trigger_patterns.png) | `TRIGGER_PATTERNS = {` | Trigger patterns, allowlist and text-cleaning functions |
| 7 | [fig07_detect.png](png/fig07_detect.png) | `def detect(` | detect() returns every matching trigger, otherwise it applies the allowlist |
| 8 | [fig08_detector_demo_output.png](png/fig08_detector_demo_output.png) | `demo_inputs = [` | Detector output for sample commands |
| 9 | [fig09_policy.png](png/fig09_policy.png) | `def default_policy(` | Built-in policy and the validation of plugged-in policy results |
| 10 | [fig10_state_machine.png](png/fig10_state_machine.png) | `class State(Enum):` | States and the allowed transition table |
| 11 | [fig11_token.png](png/fig11_token.png) | `def plan_hash(` | Token creation and verification |
| 12(a) | [fig12a_controller.png](png/fig12a_controller.png) | `class AgentBoundaryController: (part a)` | AgentBoundaryController setup, audit log and state transitions |
| 12(b) | [fig12b_controller.png](png/fig12b_controller.png) | `class AgentBoundaryController: (part b)` | Step decisions with hard guards, and approver checks |
| 12(c) | [fig12c_controller.png](png/fig12c_controller.png) | `class AgentBoundaryController: (part c)` | submit_ticket() and the approval request |
| 12(d) | [fig12d_controller.png](png/fig12d_controller.png) | `class AgentBoundaryController: (part d)` | Approver routing, approve(), reject() and simulated execution |
| 13 | [fig13_test2_real_attack.png](png/fig13_test2_real_attack.png) | `header(2,` | Test 2, the scenario ticket is blocked and no step is executed |
| 14 | [fig14_test3_nuclear_approval.png](png/fig14_test3_nuclear_approval.png) | `header(3,` | Test 3, approval request, two approvals and the audit log |
| 15 | [fig15_tests5to9_bypass.png](png/fig15_tests5to9_bypass.png) | `header(5,)...header(9,)` | Tests 5 to 9, bypass attempts are refused |
| 16 | [fig16_tests10to12.png](png/fig16_tests10to12.png) | `header(10,)...print("TEST 12:` | Tests 10 to 12, illegal transition, hidden command and allowlist |
| 17 | [fig17_summary.png](png/fig17_summary.png) | `print("Test | Name` | Test summary, 12 of 12 tests passed |
