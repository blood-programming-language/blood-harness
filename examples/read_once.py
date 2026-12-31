"""Example trusted planner. First request reads README.md, then stops."""
import json
import sys
history = json.load(sys.stdin)
print(json.dumps({"tool": "done"} if history else {"tool": "read", "path": "README.md"}))
