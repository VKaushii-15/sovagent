# Known issues after Phase 3

As of 2026-12-18.

## Fix before a demo

1. **Email:** an external email tool receives `[EMAIL_1]` instead of the real address, so it
   could not deliver. Possible fix: let a tool declare which argument needs the real value,
   keeping everything else masked. This relaxes a protection, so decide it as a team.
2. **GitHub tests:** not yet confirmed to pass in GitHub Actions.

## Known limits

3. **Names and places** are detected only with the Phase 3 packages, and a name caught in one
   message can be missed in a later one.
4. **Confidential data** is found by simple rules. They can miss things, such as code names
   that are not listed in the policy (`project_names`).
5. **Task splitting** only works on numbered lists.
6. **Sessions** are kept in memory: they are lost on restart, and the server must run as one
   process.
7. **MCP proxy** works only with stdio tool servers and passes on only text results.
8. **Local model** (`llama3.2`) is weak. In the demo it repeated the revenue sentence instead
   of commenting on it.

## For the paper

9. `docs/ARCHITECTURE.md` still says Llama 3.1 8B and DeBERTa. The code uses `llama3.2`,
   `openai/gpt-oss-120b` on Groq, and rules for confidential data.
10. The rules were tested only on examples written alongside them, so Phase 5 needs fresh
    test data.
