"""Strict pairing of independent-client and owned-host observations; no inferred success."""
import statistics
import json
import tempfile

SIZES = (8, 1024, 16384)
HOST_FIELDS = set("history pending repeat debug elapsed_us turns frames retained pending_wait_turns poll_p50_ns poll_p99_ns poll_max_ns emit_p50_ns emit_p99_ns emit_max_ns cancel_calls cancel_max_ns emit_allocations emit_requested_bytes all_allocations all_requested_bytes".split())
CLIENT_FIELDS = set("history pending initial resumed gi release initial_us resume_us gi_us reads read_sum_us read_max_us schemas schema_sum_us schema_max_us consumer_hold_us overflows".split())


def fields(line, prefix, required):
    result = {}
    for field in line.removeprefix(prefix).split():
        name, value = field.split("=", 1)
        if name in result or not value.isascii() or not value.isdecimal():
            raise ValueError("Duplicate/non-integer observation: " + field)
        result[name] = int(value)
    if set(result) != required:
        raise ValueError("Missing/unexpected observation fields")
    return result


def observations(output, repeats, release):
    if not 1 <= repeats <= 10:
        raise ValueError("Invalid repetition count")
    result, seen, client = [], set(), None
    for line in output.splitlines():
        # Cargo --nocapture can put the first client line after its test name.
        if "UPSTREAM_OWNED_LOAD_RESULT " in line:
            if client is not None:
                raise ValueError("Unmatched client observation")
            client = fields(line[line.index("UPSTREAM_OWNED_LOAD_RESULT "):], "UPSTREAM_OWNED_LOAD_RESULT ", CLIENT_FIELDS)
        if line.startswith("OWNED_LOAD_RESULT "):
            host = fields(line, "OWNED_LOAD_RESULT ", HOST_FIELDS)
            key = host["history"], host["pending"], host["repeat"]
            if client is None or key in seen or host["debug"] != int(not release):
                raise ValueError("Unpaired/duplicate/wrong-mode host observation")
            h, p, _ = key
            if (client["history"], client["pending"]) != (h, p):
                raise ValueError("Client/host case mismatch")
            if (host["frames"], host["retained"], client["initial"], client["resumed"], client["gi"], client["release"]) != (h+p+5, min(h+p+1,16384), h+p, 4, 1, 3):
                raise ValueError("Incomplete drain/reconnect/GI/release evidence")
            if not all(host[n] > 0 for n in ("turns", "cancel_calls", "elapsed_us")) or not all(client[n] > 0 for n in ("reads", "schemas", "initial_us", "consumer_hold_us")):
                raise ValueError("Missing workload/cancellation observation")
            result.append({**host, **{"client_"+k: v for k,v in client.items() if k not in ("history", "pending")}})
            seen.add(key)
            client = None
    expected = {(h,p,r) for h in SIZES for p in SIZES for r in range(repeats)}
    if client is not None or seen != expected:
        raise ValueError("Incomplete/unexpected owned load matrix")
    return result


def summary(rows):
    groups = []
    for h in SIZES:
        for p in SIZES:
            cases = [row for row in rows if (row["history"],row["pending"]) == (h,p)]
            group = {"history":h, "pending":p, "observations":len(cases)}
            for field in ("client_initial_us", "client_resume_us", "client_gi_us", "poll_max_ns", "emit_p99_ns", "emit_max_ns", "cancel_max_ns", "client_read_max_us", "client_schema_max_us"):
                values = [row[field] for row in cases]
                group[field] = {"min":min(values), "median":statistics.median(values), "max":max(values)}
            groups.append(group)
    return groups


def publish(path, payload):
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                         prefix=path.name+".", suffix=".tmp", delete=False) as stream:
            temporary = type(path)(stream.name)
            json.dump(payload, stream, indent=2)
            stream.write("\n")
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def pressure_observations(output):
    required = set("fresh blocked partial appended preserved reads_held cancellation deadline frames".split())
    rows, client = {}, None
    for line in output.splitlines():
        if "UPSTREAM_OWNED_LOAD_RESULT " in line:
            if client is not None:
                raise ValueError("Unmatched pressure client")
            client = fields(line[line.index("UPSTREAM_OWNED_LOAD_RESULT "):], "UPSTREAM_OWNED_LOAD_RESULT ", CLIENT_FIELDS)
        if line.startswith("OWNED PRESSURE PASS "):
            host = fields(line, "OWNED PRESSURE PASS ", required)
            fresh = host["fresh"]
            h,p = (1024,16384) if fresh == 1 else (16384,1024)
            if fresh not in (0,1) or fresh in rows or client is None:
                raise ValueError("Duplicate/unpaired pressure proof")
            if (client["history"],client["pending"],client["initial"],client["resumed"],client["gi"],client["release"],host["frames"]) != (h,p,h+p+1,4,1,3,h+p+6):
                raise ValueError("Wrong pressure drain evidence")
            if (host["appended"],host["preserved"],host["reads_held"],host["cancellation"],host["deadline"]) != (1,32,1,1,1) or host["blocked"] <= 0 or host["partial"] <= 0:
                raise ValueError("Missing actual pressure/transaction evidence")
            rows[fresh] = {**host, "client":client}
            client = None
    if client is not None or set(rows) != {0,1}:
        raise ValueError("Incomplete pressure profiles")
    return [rows[0],rows[1]]


def loss_observations(output):
    required = set("fresh previous_admitted frames slots_released pending_cleared replay_all".split())
    rows, client = {}, None
    for line in output.splitlines():
        if "UPSTREAM_OWNED_LOAD_RESULT " in line:
            if client is not None: raise ValueError("Unpaired loss consumer")
            client = fields(line[line.index("UPSTREAM_OWNED_LOAD_RESULT "):],"UPSTREAM_OWNED_LOAD_RESULT ",CLIENT_FIELDS)
        if line.startswith("OWNED LOSS PASS "):
            host = fields(line,"OWNED LOSS PASS ",required)
            fresh = host["fresh"]
            h,p = (1024,16384) if fresh == 1 else (16384,1024)
            if fresh not in (0,1) or fresh in rows or client is None: raise ValueError("Invalid loss pairing")
            if (client["history"],client["pending"],client["initial"],client["resumed"],client["gi"],client["release"]) != (h,p,h+p+1,4,1,3): raise ValueError("Incomplete loss recovery")
            if host["previous_admitted"] <= 0 or host["frames"] != host["previous_admitted"]+h+p+6 or any(host[k] != 1 for k in ("slots_released","pending_cleared","replay_all")): raise ValueError("Missing local/remote admission distinction")
            rows[fresh] = {**host,"client":client}; client = None
    if client is not None or set(rows) != {0,1}: raise ValueError("Incomplete loss cases")
    return [rows[0],rows[1]]
