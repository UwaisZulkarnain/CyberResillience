# Q2 circuit breaker live demo

I built this as a terminal layer over Uwais's agent boundary controller and Haziem's
policy engine. It demonstrates account-local blocking, stricter statement checks,
and redacted decision logging.

Run it in the `live_demo` folder:

```text
python demo.py
python demo.py --script
python -m unittest -v
python demo.py --script --no-pause
```

Commands:

| Command | Action |
|---|---|
| `/env staging` or `/env production` | Change environment |
| `/as <user>` | Act as another account |
| `/users` | List accounts and locked status |
| `/approve <user>` | Approve the pending ticket |
| `/forge <user>` | Approve with a tampered token |
| `/reject <user>` | Reject the pending ticket |
| `/reset <account> <admin>` | Reset a lock |
| `/log` | Show the last three log lines |
| `/attack` | Send the scenario attack |
| `/script` | Run the scripted demo |
| `/help`, `/quit` | Help or exit |

The breaker works in four parts:

- It records blocked tickets for the requester.
- Three blocked tickets within ten minutes lock only that account.
- A Security Admin with level 3 can reset the lock; the account cannot reset itself.
- Each decision is written as redacted JSON Lines in `logs/decisions.jsonl`.

Limits:

- Strikes and locks live in memory, so a restart clears them.
- The demo picks the account by name. A real system would use the company login.
- There is one Security Admin. If that account gets locked, it needs manual recovery outside this system.
- Commands are matched by pattern, and `SELECT *` could still return a sensitive column.
- With Haziem's engine plugged in, unknown Staging commands are blocked, which is stricter than my controller on its own (1 approver).
- Execution is simulated.
