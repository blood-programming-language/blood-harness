"""Local policy-controlled tool runner. NOT an OS sandbox or authenticated audit log."""
import argparse
import copy
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import selectors
import signal
import stat
import subprocess
import time

TOOLS = frozenset(("read", "write", "check", "test"))
MAX_BYTES = 20_000
MAX_STEPS = 100
ZERO = "0" * 64


class PolicyError(Exception):
    pass


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def parts(rel):
    if not isinstance(rel, str) or not rel or len(rel) > 4096 or any(c in rel for c in ("\\", "\x00", ":")):
        raise PolicyError("invalid relative path")
    pieces = rel.split("/")
    if any(p in ("", ".", "..") or p.lower() in (".git", ".ssh", ".aws", ".gnupg", ".config")
           or p.lower().startswith(".env") for p in pieces):
        raise PolicyError("invalid or denied path")
    return pieces


def open_parent(root_fd, rel):
    dirs = parts(rel)
    fd = os.dup(root_fd)
    try:
        for part in dirs[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd, dirs[-1]
    except BaseException:
        os.close(fd)
        raise


def read_text(root_fd, rel):
    parent, name = open_parent(root_fd, rel)
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, "rb") as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise PolicyError("only regular, single-link files are allowed")
            if info.st_size > MAX_BYTES:
                raise PolicyError("file too large")
            data = f.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                raise PolicyError("file too large")
            return data.decode("utf-8")
    finally:
        os.close(parent)


def write_text(root_fd, rel, text):
    data = text.encode("utf-8")
    if len(data) > MAX_BYTES:
        raise PolicyError("write too large")
    parent, name = open_parent(root_fd, rel)
    tmp = ".blood-tmp-" + secrets.token_hex(16)
    created = False
    try:
        try:
            info = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise PolicyError("only regular, single-link files are allowed")
        except FileNotFoundError:
            pass
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
        created = True
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, name, src_dir_fd=parent, dst_dir_fd=parent)
        created = False
        return "written"
    finally:
        if created:
            os.unlink(tmp, dir_fd=parent)
        os.close(parent)


def bounded_process(argv, *, cwd=None, input_data=b"", timeout=30, limit=MAX_BYTES):
    """POSIX subprocess pipes: bound combined output and total wall-clock time."""
    if timeout <= 0 or limit <= 0:
        raise ValueError("invalid subprocess limits")
    if isinstance(argv, (str, bytes)) or not argv or any(not isinstance(x, str) or not x or "\x00" in x for x in argv):
        raise ValueError("expected a non-empty argument vector")
    proc = subprocess.Popen(argv, cwd=cwd, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    pending = memoryview(input_data)
    deadline = time.monotonic() + timeout
    completed = False
    try:
        with selectors.DefaultSelector() as sel:
            for stream, label in ((proc.stdout, "stdout"), (proc.stderr, "stderr"), (proc.stdin, "stdin")):
                os.set_blocking(stream.fileno(), False)
                sel.register(stream, selectors.EVENT_WRITE if label == "stdin" else selectors.EVENT_READ, label)
            while sel.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise PolicyError("process timeout")
                for key, _ in sel.select(remaining):
                    stream, label = key.fileobj, key.data
                    if label == "stdin":
                        try:
                            if pending:
                                pending = pending[os.write(stream.fileno(), pending[:65536]):]
                        except BrokenPipeError:
                            pending = pending[:0]
                        if not pending:
                            sel.unregister(stream)
                            stream.close()
                        continue
                    chunk = os.read(stream.fileno(), 8192)
                    if not chunk:
                        sel.unregister(stream)
                        stream.close()
                    else:
                        buffers[label].extend(chunk)
                        if sum(map(len, buffers.values())) > limit:
                            raise PolicyError("process output limit exceeded")
            try:
                rc = proc.wait(timeout=max(0.001, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                raise PolicyError("process timeout") from None
            completed = True
            return rc, bytes(buffers["stdout"]), bytes(buffers["stderr"])
    finally:
        if not completed or proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            stream.close()


def validate_action(a):
    if type(a) is not dict or type(a.get("tool")) is not str:
        raise PolicyError("action must be an object with a tool")
    tool = a["tool"]
    fields = {"read": {"tool", "path"}, "write": {"tool", "path", "text"},
              "check": {"tool"}, "test": {"tool"}, "done": {"tool"}}
    if tool not in fields or set(a) != fields[tool] or any(type(v) is not str for v in a.values()):
        raise PolicyError("invalid action schema")
    if len(canonical(a)) > MAX_BYTES * 6 + 5000:
        raise PolicyError("action too large")
    return copy.deepcopy(a)


def act(root, root_fd, a, allow, compiler):
    tool = a["tool"]
    if tool not in allow:
        raise PolicyError("tool not allowed")
    if tool == "read":
        return read_text(root_fd, a["path"])
    if tool == "write":
        return write_text(root_fd, a["path"], a["text"])
    rc, out, err = bounded_process([compiler, tool], cwd=root, timeout=300)
    return {"exit_code": rc, "stdout": out.decode("utf-8", "replace"), "stderr": err.decode("utf-8", "replace")}


def run(root, planner, allow=("read",), steps=20, compiler="blood"):
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW"):
        raise RuntimeError("POSIX descriptor support is required")
    if type(steps) is not int or not 1 <= steps <= MAX_STEPS:
        raise ValueError("steps must be between 1 and 100")
    allow = frozenset(allow)
    if not allow <= TOOLS:
        raise ValueError("unknown tool in allowlist")
    if not isinstance(compiler, str) or not compiler or "\x00" in compiler:
        raise ValueError("invalid compiler")
    root = Path(root).resolve(strict=True)
    root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    trace = {"schema_version": 2, "policy": {"allow": sorted(allow), "steps": steps, "compiler": compiler}, "entries": []}
    prev = digest({"schema_version": 2, "policy": trace["policy"]})
    reason = "budget"
    try:
        for i in range(steps):
            try:
                a = validate_action(planner(copy.deepcopy(trace["entries"])))
            except Exception:
                reason = "invalid_planner"
                break
            if a["tool"] == "done":
                reason = "done"
                break
            try:
                result = {"ok": True, "value": act(root, root_fd, a, allow, compiler)}
            except (OSError, UnicodeError, PolicyError) as e:
                result = {"ok": False, "error": type(e).__name__, "message": str(e)[:512]}
            entry = {"seq": i, "action": a, "result": result, "prev_hash": prev}
            prev = digest(entry)
            trace["entries"].append({**entry, "hash": prev})
    finally:
        os.close(root_fd)
    trace["stop_reason"] = reason
    trace["final_hash"] = digest({"last": prev, "count": len(trace["entries"]), "stop_reason": reason})
    return trace


def verify(trace, expected_head=None):
    try:
        if set(trace) != {"schema_version", "policy", "entries", "stop_reason", "final_hash"} or trace["schema_version"] != 2:
            return False
        policy = trace["policy"]
        if set(policy) != {"allow", "steps", "compiler"} or policy["allow"] != sorted(set(policy["allow"])) or not set(policy["allow"]) <= TOOLS:
            return False
        if type(policy["steps"]) is not int or not 1 <= policy["steps"] <= MAX_STEPS or not isinstance(policy["compiler"], str):
            return False
        entries = trace["entries"]
        reason = trace["stop_reason"]
        if not isinstance(entries, list) or len(entries) > policy["steps"] or reason not in ("done", "budget", "invalid_planner"):
            return False
        if (reason == "budget") != (len(entries) == policy["steps"]):
            return False
        prev = digest({"schema_version": 2, "policy": policy})
        for i, entry in enumerate(entries):
            if set(entry) != {"seq", "action", "result", "prev_hash", "hash"} or entry["seq"] != i or entry["prev_hash"] != prev:
                return False
            if validate_action(entry["action"])["tool"] == "done":
                return False
            prev = digest({k: v for k, v in entry.items() if k != "hash"})
            if not hmac.compare_digest(prev, entry["hash"]):
                return False
        head = digest({"last": prev, "count": len(entries), "stop_reason": reason})
        return hmac.compare_digest(head, trace["final_hash"]) and (expected_head is None or hmac.compare_digest(head, expected_head))
    except (TypeError, ValueError, KeyError, PolicyError, AttributeError):
        return False


def replay(trace, expected_head=None):
    """Offline inspection: never calls planner, filesystem tools or compiler."""
    if not verify(trace, expected_head):
        raise PolicyError("invalid trace")
    return copy.deepcopy(trace["entries"])


def command_planner(argv, timeout=30):
    def plan(history):
        rc, out, _ = bounded_process(argv, input_data=canonical(history), timeout=timeout, limit=MAX_BYTES)
        if rc:
            raise PolicyError("planner returned a nonzero exit code")
        return json.loads(out)
    return plan


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="command", required=True)
    execute = subs.add_parser("run")
    execute.add_argument("workspace")
    execute.add_argument("--allow", default="read", help="comma-separated tool names")
    execute.add_argument("--steps", type=int, default=20)
    execute.add_argument("--compiler", default="blood")
    execute.add_argument("--planner", nargs=argparse.REMAINDER, required=True, help="trusted program and arguments; place last")
    for command in ("verify", "replay"):
        p = subs.add_parser(command)
        p.add_argument("trace")
        p.add_argument("--expected-head")
    args = parser.parse_args()
    if args.command == "run":
        value = run(args.workspace, command_planner(args.planner), args.allow.split(","), args.steps, args.compiler)
        print(json.dumps(value, indent=2))
    else:
        value = json.loads(Path(args.trace).read_text(encoding="utf-8"))
        if not verify(value, args.expected_head):
            parser.exit(1, "invalid trace\n")
        print("valid" if args.command == "verify" else json.dumps(replay(value, args.expected_head), indent=2))


if __name__ == "__main__":
    main()
