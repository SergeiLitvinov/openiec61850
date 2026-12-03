"""Run the hosted R-Session suites and isolated PostgreSQL counter acceptance."""
import argparse
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
SQL = ROOT / "crates/openiec61850-r-session/src/sqlite_epochs/postgres.sql"
CASE = "sqlite_epochs::nonce_writers::external_restore::postgres_authority_survives_double_restore"


def run(bindir, tmp):
    ext = ".exe" if os.name == "nt" else ""
    def tool(name):
        return str(bindir / (name + ext))

    with socket.socket() as replica_socket, socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        replica_socket.bind(("127.0.0.1", 0))
        replica_port = replica_socket.getsockname()[1]
    env = {k:v for k,v in os.environ.items() if not k.startswith("PG")}
    env.update(PGHOST="127.0.0.1", PGPORT=str(port), PGDATABASE="postgres", PGCONNECT_TIMEOUT="5")
    roles = ("writer", "reader", "unbound", "other_key")
    passwords = {name:secrets.token_hex(24) for name in ("admin", *roles)}
    pw = tmp / "initial-password"
    pw.write_text(passwords["admin"] + "\n", encoding="ascii")
    env["PGSERVICEFILE"] = str(tmp / "services")
    services = []
    for role in (*roles, "bad_password"):
        login = "writer" if role == "bad_password" else role
        password = "invalid" if role == "bad_password" else passwords[role]
        services.append(f"[{role}]\nuser={login}\npassword={password}\nhost=127.0.0.1,127.0.0.1\nport={port},{replica_port}\ntarget_session_attrs=read-write\ndbname=postgres\nsslmode=disable\n")
    Path(env["PGSERVICEFILE"]).write_text("".join(services), encoding="ascii")
    data = tmp / "data"
    subprocess.run([tool("initdb"), "-D", data, "-U", "admin", "--auth=scram-sha-256",
                    "--no-locale", "--encoding=UTF8", f"--pwfile={pw}"], env=env, check=True)
    pw.unlink()
    ctl = [tool("pg_ctl"), "-D", data, "-w"]
    with (data / "postgresql.conf").open("a", encoding="ascii") as f:
        f.write(f"\nlisten_addresses='127.0.0.1'\nport={port}\n")
        if os.name != "nt":
            f.write("unix_socket_directories=''\n")
    def start():
        subprocess.run([*ctl, "-l", tmp / "postgres.log", "start"], env=env, check=True)
    def stop():
        subprocess.run([*ctl, "-m", "fast", "stop"], env=env, check=True)
    def sql(query, role="admin", denied=False, endpoint=port):
        auth = dict(env, PGUSER=role, PGPORT=str(endpoint), PGPASSWORD=passwords[role])
        result = subprocess.run([tool("psql"), "-XwqAt", "-v", "ON_ERROR_STOP=1"],
                                input=query, capture_output=True, text=True, env=auth)
        if denied:
            if result.returncode == 0 or "permission denied" not in result.stderr:
                raise RuntimeError(f"Expected permission denial for {role}")
        elif result.returncode:
            raise RuntimeError(f"Database command failed for {role} (exit {result.returncode})")
        return result.stdout.strip()

    def standby(source, destination, listen_port, repl_password):
        subprocess.run([tool("pg_basebackup"), "-D", destination, "-X", "stream", "-w", "-c", "fast"],
                       env=dict(env, PGUSER="nonce_repl", PGPASSWORD=repl_password, PGPORT=str(source)),
                       check=True, timeout=90)
        with (destination / "postgresql.auto.conf").open("a", encoding="ascii") as config:
            config.write(f"\nport={listen_port}\nsynchronous_standby_names='nonce_sync'\n"
                         f"primary_conninfo='host=127.0.0.1 port={source} user=nonce_repl "
                         f"password={repl_password} application_name=nonce_sync'\n")
        (destination / "standby.signal").touch()
        replica_ctl(destination, "start")

    def replica_ctl(directory, action, mode="fast"):
        cmd = [tool("pg_ctl"), "-D", directory, "-w", "-t", "45"]
        if action == "start":
            cmd.extend(["-l", tmp / (directory.name + ".log")])
        if action == "stop":
            cmd.extend(["-m", mode])
        subprocess.run([*cmd, action], env=env, check=True, timeout=55)

    def wait_query(query, endpoint, expected):
        deadline = time.monotonic() + 45
        while sql(query, endpoint=endpoint) != expected:
            if time.monotonic() >= deadline:
                raise RuntimeError(f"Timed out waiting for {expected!r} from {query}")
            time.sleep(0.1)

    def packet_process(first, result_path, marker=None):
        return subprocess.Popen([*args, "--", "--ignored", "--exact",
                                 CASE.rsplit("::", 1)[0] + "::postgres_failover_packets"],
                                cwd=ROOT, env=dict(env, OPENIEC61850_TEST_PSQL=tool("psql"),
                                OPENIEC61850_SQLITE_STATE=str(tmp),
                                OPENIEC61850_FIRST_EPOCH=str(first), OPENIEC61850_IV_RESULT=str(result_path),
                                **({"OPENIEC61850_REFUSED_EPOCH": str(marker)} if marker else {})))

    def restore_local_snapshot():
        # Both SQLite handles are closed between worker processes.
        for name in ("epochs.sqlite", "checkpoint.sqlite"):
            shutil.copyfile(tmp / (name + ".snapshot"), tmp / name)

    replica = tmp / "replica"
    replacement = tmp / "replacement"
    start()
    try:
        sql(SQL.read_text(encoding="utf-8"))
        for role in roles:
            sql(f"CREATE ROLE {role} LOGIN PASSWORD '{passwords[role]}';")
        ns1, ns2 = "aaaaaaaa-0000-0000-0000-000000000001", "aaaaaaaa-0000-0000-0000-000000000002"
        sql(f"""INSERT INTO nonce_authority.counters VALUES ('{ns1}',0),('{ns2}',0);
            INSERT INTO nonce_authority.bindings VALUES ('writer','{ns1}',true),
            ('reader','{ns1}',false),('other_key','{ns2}',true);
            GRANT USAGE ON SCHEMA nonce_authority TO writer,reader,other_key,unbound;
            GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA nonce_authority TO writer,reader,other_key,unbound;""")
        for role in roles:
            for query in ("SELECT * FROM nonce_authority.counters",
                          "UPDATE nonce_authority.counters SET last_value=0",
                          "DELETE FROM nonce_authority.bindings"):
                sql(query + ";", role, denied=True)
        args = ["cargo","test","--locked","--offline","-p","openiec61850-r-session","--all-features","--lib"]
        subprocess.run([*args,"--test","epoch","--test","lifecycle","--test","wire"], cwd=ROOT, env=env, check=True)
        subprocess.run([*args,"--", "--ignored","--exact",CASE], cwd=ROOT,
                       env=dict(env, OPENIEC61850_TEST_PSQL=tool("psql")), check=True)
        stop()
        start()
        if sql("SELECT nonce_authority.watermark();", "reader") != "4":
            raise RuntimeError("Restart lost the confirmed watermark")
        print("PostgreSQL counter PASS: permissions, double restore, IV uniqueness, restart")
        # Deliberately start with a relaxed application login. The issuing
        # adapter must require a synchronous commit for its own transaction.
        sql("ALTER ROLE writer SET synchronous_commit=off;")
        repl_password = secrets.token_hex(24)
        sql(f"CREATE ROLE nonce_repl LOGIN REPLICATION PASSWORD '{repl_password}';")
        standby(port, replica, replica_port, repl_password)
        sql("ALTER SYSTEM SET synchronous_standby_names='nonce_sync';")
        sql("SELECT pg_reload_conf();")
        sync = ("SELECT count(*) FROM pg_stat_replication WHERE application_name='nonce_sync' "
                "AND state='streaming' AND sync_state='sync'")
        wait_query(sync, port, "1")
        replica_ctl(replica, "stop")
        before, after = tmp / "issued-before", tmp / "issued-after"
        marker = tmp / "refused"
        worker = packet_process(6, before, marker)
        try:
            wait_query("SELECT count(*) FROM pg_stat_activity WHERE usename='writer' "
                       "AND wait_event='SyncRep'", port, "1")
            if worker.poll() is not None or before.exists():
                raise RuntimeError("Issued before standby flush")
            canceled = sql("SELECT pg_cancel_backend(pid) FROM pg_stat_activity "
                           "WHERE usename='writer' AND wait_event='SyncRep'")
            if canceled != "t":
                raise RuntimeError("Could not interrupt the outstanding commit")
            deadline = time.monotonic() + 45
            while not marker.exists():
                if worker.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("Interrupted synchronous commit did not refuse issuance")
                time.sleep(0.1)
            wait_query("SELECT count(*) FROM pg_stat_activity WHERE usename='writer' "
                       "AND wait_event='SyncRep'", port, "1")
            replica_ctl(replica, "start")
            if worker.wait(timeout=60) != 0 or len(before.read_bytes()) != 24:
                raise RuntimeError("Missing confirmed pre-failure packets")
        finally:
            if worker.poll() is None:
                worker.kill()
                worker.wait()
        # No orderly shutdown, replay barrier or client-side catch-up delay.
        replica_ctl(data, "stop", "immediate")
        replica_ctl(replica, "promote")
        if sql("SELECT nonce_authority.watermark();", "reader", endpoint=replica_port) != "7":
            raise RuntimeError("Promotion lost a confirmed epoch")
        # Keep synchronous durability for new epochs, too. The old primary
        # stays stopped; a fresh data directory takes over its endpoint.
        standby(replica_port, replacement, port, repl_password)
        wait_query(sync, replica_port, "1")
        restore_local_snapshot()
        worker = packet_process(8, after)
        try:
            if worker.wait(timeout=60) != 0:
                raise RuntimeError("Post-promotion packet issuance failed")
        finally:
            if worker.poll() is None:
                worker.kill()
                worker.wait()
        restore_local_snapshot()
        refused = tmp / "exhausted"
        subprocess.run([*args, "--", "--ignored", "--exact",
                        CASE.rsplit("::", 1)[0] + "::postgres_failover_packets"], cwd=ROOT,
                       env=dict(env, OPENIEC61850_TEST_PSQL=tool("psql"),
                                OPENIEC61850_SQLITE_STATE=str(tmp), OPENIEC61850_FIRST_EPOCH="10",
                                OPENIEC61850_IV_RESULT=str(refused)), check=True, timeout=60)
        if refused.read_bytes() != b"exhausted":
            raise RuntimeError("Missing post-restore refusal at the inclusive epoch limit")
        packets = before.read_bytes() + after.read_bytes()
        if len(packets) != 48 or len({packets[i:i+12] for i in range(0, 48, 12)}) != 4:
            raise RuntimeError("Missing or repeated AES-GCM IV across failover")
        wait_query("SELECT last_value FROM nonce_authority.counters WHERE namespace='"
                   + ns1 + "'", port, "9")
        print("SYNCHRONOUS FAILOVER PASS: unconfirmed commit refused; promoted at 7; "
              "4 distinct packet IVs; double restore at limit 9 refused; replacement replayed 9")
    finally:
        for directory in (replacement, replica):
            if (directory / "postmaster.pid").exists():
                replica_ctl(directory, "stop", "immediate")
        if (data / "postmaster.pid").exists():
            stop()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("postgres_bin", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="openiec-pg-") as directory:
        run(args.postgres_bin.resolve(), Path(directory))
