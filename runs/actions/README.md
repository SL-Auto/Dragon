# Run action journals

Each agent run has one append-only JSON Lines file named `<run_id>.jsonl`. Every meaningful action is recorded immediately after it occurs, and long-running or consequential actions receive both `started` and terminal entries.

Required fields are UTC `timestamp`, monotonic `sequence`, `run_id`, workflow `phase`, `action`, `target`, `outcome`, and concise `details`. Outcomes are `started`, `succeeded`, `failed`, `blocked`, or `skipped`. Logs must describe reads, retrievals, searches, downloads/clones, safety decisions, file mutations, generated artifacts, reviews, rule decisions, validations, state changes, and commits. Never put secrets, credentials, malware content, or full query output in a log.

Example:

```powershell
python tools/runlog/cli.py 2026-08-15T185237Z retrieval knowledge_search --target .knowledge/index.db --outcome succeeded --details "receipt=17; results=4"
```
