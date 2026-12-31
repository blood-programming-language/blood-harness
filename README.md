# blood-harness — Local policy-controlled AI agent runner and audit traces

**Local policy-controlled AI agent runner and audit traces.** Independent community project maintained by [@CodesbyFebin](https://github.com/CodesbyFebin). Part of the [Blood Programming Language organization](https://github.com/blood-programming-language), not an official upstream project.

Status: experimental local v0.2.0 upgrade candidate. Blood-native code targets compiler 0.0.28. GitHub publication and remote CI are separate gates.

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
