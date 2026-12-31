# blood-harness — Local tool runner for the Blood programming language ecosystem

**Experimental Python reference harness for policy-controlled tool calls and offline trace inspection.**

Unofficial community project maintained by [@CodesbyFebin](https://github.com/CodesbyFebin) in the [Blood Programming Language organization](https://github.com/blood-programming-language). This release candidate implements a Python reference; it is not a Blood-native runtime, MCP server, LLM provider, or OS sandbox.

## Quick start

Requirements: POSIX (Linux/macOS), Python 3.10+, no third-party Python packages. Use a disposable workspace containing only non-sensitive files.

```bash
python -m unittest discover -v
python harness.py run . --steps 2 --planner python examples/read_once.py > /tmp/blood-trace.json
python harness.py verify /tmp/blood-trace.json
python harness.py replay /tmp/blood-trace.json
```

The planner is a **trusted executable** that receives a JSON history array on stdin and prints one JSON action on stdout. The example reads the local README and then stops. No model service, network or compiler is needed for this example.

## Policy and trace format

| Tool | Exact action shape | Default |
| --- | --- | --- |
| read | `{"tool":"read","path":"hello.txt"}` | Allowed |
| write | `{"tool":"write","path":"hello.txt","text":"hello"}` | Denied |
| check | `{"tool":"check"}` | Denied |
| test | `{"tool":"test"}` | Denied |
| done | `{"tool":"done"}` | Stops |

Explicitly enable tools with `--allow read,write` or `--allow read,check,test`. Compiler operations require an installed Blood compiler and a trusted project; they are not exercised in this environment. The planner command is always the last argument. The limit is 1–100 actions, with a default of 20; read/write payloads are capped at 20,000 UTF-8 bytes. Errors are recorded as structured results. Planner actions must match the exact schema. Trace schema v2 hashes the initial policy, each entry, and the terminal count and stop reason.

Store the final hash separately in a trusted location to detect a rewritten or truncated history:
```bash
python harness.py verify /tmp/blood-trace.json --expected-head YOUR_TRUSTED_HASH
```
Replace YOUR_TRUSTED_HASH with the independently retained value, not a hash read back from an untrusted trace.

## FAQ

| Question | Answer |
| --- | --- |
| Is this an AI agent sandbox? | No. It restricts the runner's own tool handlers, not arbitrary code or the OS. |
| Can replay modify files? | No. Replay verifies and returns archived entries without executing tools. |
| Does this runner call an LLM? | The original harness.py does not; agent.py can use an explicitly configured model endpoint. |
| Can it run Blood checks? | Only when explicitly allowed and Blood is installed. |
| Is the trace authenticated? | No. It is hash-chained, not signed; a trusted external head is needed. |

## Security and limits

Do not run hostile planners, projects, executables or concurrent filesystem mutators. Path checks deny traversal, symlinks, hard links, several sensitive names and non-regular files; they cannot guarantee confinement against mounts, rename races, a compromised host, or sensitive data in an ordinary file. Compiler and planner subprocesses are host code and may access the network, filesystem, credentials or launch child processes. Use containers or micro-VMs with a restricted filesystem, environment, network and resource budget for untrusted workloads. Files may be overwritten only on opt-in; existing file permissions are not preserved by the atomic replacement. Traces and planner input can contain full file contents, action text, paths and compiler output; treat them as sensitive. The runner itself sends no telemetry.

## Verification and version

Historical v0.1.1 reference. 13 local Python tests cover policy denials, read/write limits, trace integrity, replay and bounded subprocess I/O. No production security audit performed.

See [SECURITY.md](SECURITY.md), [llms.txt](llms.txt), and [upstream Blood](https://github.com/anomalyco/blood). MIT licensed.
