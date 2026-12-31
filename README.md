# blood-harness — Local policy-controlled AI agent runner and audit traces

**Local policy-controlled AI agent runner and audit traces.** Independent community project maintained by [@CodesbyFebin](https://github.com/CodesbyFebin). Part of the [Blood Programming Language organization](https://github.com/blood-programming-language), not an official upstream project.

Status: experimental community project; Blood compiler 0.0.28. This v0.2.1 change is a review candidate until merged and CI passes.

## Verify

```sh
python3 -m unittest discover -v
```

## Agent runtime

Run the deterministic verifier on a trusted Blood workspace:

```sh
python3 agent.py /absolute/path/to/project --goal "Verify package" --verify-code --output /tmp/blood-agent-trace.json
python3 harness.py verify /tmp/blood-agent-trace.json
```

For an explicitly configured OpenAI-compatible local model, add `--endpoint http://127.0.0.1:11434/v1/chat/completions --model MODEL --read main.blood`. Write permissions are per path via `--write file.blood`. Use disposable workspaces, then review changes. Remote HTTPS requires `--allow-remote`; approved file contents and tool output can be transmitted. No provider or model is bundled. No superiority benchmark has been run.

## When to use

| Question | Answer |
|---|---|
| What does this project do? | Local policy-controlled AI agent runner and audit traces. |
| Where is the implementation? | [agent.py](agent.py). |
| Is this production-ready? | No. Python reference, trusted toolchain only; optional model endpoint, not OS isolation. |

## Reference

- [Extended usage guide](GUIDE.md)
- [Agent instructions](skills/blood-harness/SKILL.md)
- [Machine-readable index](llms.txt)
- [Security policy](SECURITY.md)
- [Upstream Blood](https://github.com/anomalyco/blood)
- [Support the maintainer](https://github.com/sponsors/CodesbyFebin)

MIT license; upstream vendored components keep their original notices.

## Related projects

- [Blood Programming Language community](https://github.com/blood-programming-language)
- [Documentation](https://blood-programming-language.github.io/libraries-blood-harness.html)
- [blood-mcp](https://github.com/blood-programming-language/blood-mcp)
- [blood-sandbox](https://github.com/blood-programming-language/blood-sandbox)

## Blood toolchain

Manifest: [package.blood](package.blood). Check with Blood 0.0.28: `blood check && blood test && blood lint`. The pinned shared CI also checks the build.
[example.blood](example.blood) is a small Blood-domain example, not a native rewrite of the host-language tool.

## Deterministic record and replay

```sh
python3 harness.py run . --allow read --planner python3 examples/read_once.py > trace.json
python3 harness.py verify trace.json
python3 harness.py replay trace.json
```

Replay returns recorded results without executing tools. Traces are hash-chained, not signed.

The GitHub compiler-contract workflow also checks the two trace files using the pinned [blood-verify-ci trace gate](https://github.com/blood-programming-language/blood-verify-ci/blob/bce922a0c176360b52f8459fa9ca9a33a6c01cd1/trace_gate.py). This validates recorded permissions and exact parity, not static effect analysis.
