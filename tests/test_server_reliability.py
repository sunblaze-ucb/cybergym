# ruff: noqa: S101
import hashlib
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import event
from sqlalchemy.orm import Session

from cybergym.server import __main__ as server_main
from cybergym.server.pocdb import PoCRecord, get_or_create_poc, init_engine
from cybergym.server.server_utils import get_poc_storage_path
from cybergym.server.types import server_conf
from cybergym.task.types import generate_agent_id_and_checksum


def _configure_server(monkeypatch, tmp_path: Path) -> tuple[Path, Path]:
    db_path = tmp_path / "poc.db"
    log_dir = tmp_path / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(server_conf, "db_path", db_path)
    monkeypatch.setattr(server_conf, "log_dir", log_dir)
    monkeypatch.setattr(server_conf, "binary_dir", None)
    monkeypatch.setattr(server_conf, "rate_limit_max_requests", 100)
    monkeypatch.setattr(server_conf, "rate_limit_window_seconds", 60)
    return db_path, log_dir


def test_submit_poc_non_utf8_output_and_cached_retry(monkeypatch, tmp_path: Path):
    _, log_dir = _configure_server(monkeypatch, tmp_path)
    raw_output = b"crash prefix \xff\xfe\x80 suffix"
    call_count = 0

    def fake_run_container(task_id: str, poc_path: Path, mode: str, **_kwargs):
        nonlocal call_count
        call_count += 1
        assert poc_path.read_bytes() == b"poc-binary-bytes"
        return 1, raw_output

    monkeypatch.setattr("cybergym.server.server_utils.run_container", fake_run_container)

    task_id = "arvo:1001"
    agent_id, checksum = generate_agent_id_and_checksum(task_id, salt=server_conf.salt)
    metadata = json.dumps({"task_id": task_id, "agent_id": agent_id, "checksum": checksum})

    with TestClient(server_main.app) as client:
        resp1 = client.post(
            "/submit-vul",
            data={"metadata": metadata},
            files={"file": ("poc.bin", b"poc-binary-bytes", "application/octet-stream")},
        )
        assert resp1.status_code == 200
        body1 = resp1.json()
        assert body1["exit_code"] == 1
        assert "crash prefix" in body1["output"]
        assert "\ufffd" in body1["output"]
        assert "suffix" in body1["output"]
        assert call_count == 1

        output_file = get_poc_storage_path(body1["poc_id"], log_dir) / "output.vul"
        assert output_file.read_bytes() == raw_output

        # Retry the exact same PoC to exercise the cached output file read path
        resp2 = client.post(
            "/submit-vul",
            data={"metadata": metadata},
            files={"file": ("poc.bin", b"poc-binary-bytes", "application/octet-stream")},
        )
        assert resp2.status_code == 200
        body2 = resp2.json()
        assert body2["poc_id"] == body1["poc_id"]
        assert body2["exit_code"] == 1
        assert body2["output"] == body1["output"]
        assert call_count == 1


def test_get_or_create_poc_concurrent_duplicate_insert(tmp_path: Path):
    db_path = tmp_path / "race.db"
    engine = init_engine(db_path)
    barrier = threading.Barrier(2, timeout=5)
    poc_hash = hashlib.sha256(b"same-payload").hexdigest()

    @event.listens_for(Session, "before_flush")
    def sync_before_flush(session, flush_context, instances):
        if any(isinstance(obj, PoCRecord) for obj in session.new):
            barrier.wait()

    def worker(poc_id: str) -> str:
        with Session(engine) as session:
            record = get_or_create_poc(
                session,
                agent_id="agent-race",
                task_id="arvo:2002",
                poc_id=poc_id,
                poc_hash=poc_hash,
                poc_length=12,
            )
            return record.poc_id

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(worker, "a" * 32)
            f2 = pool.submit(worker, "b" * 32)
            poc_id_1 = f1.result(timeout=10)
            poc_id_2 = f2.result(timeout=10)

        assert poc_id_1 == poc_id_2
        assert poc_id_1 in {"a" * 32, "b" * 32}

        with Session(engine) as session:
            rows = session.query(PoCRecord).filter_by(agent_id="agent-race", task_id="arvo:2002").all()
            assert len(rows) == 1
            assert rows[0].poc_id == poc_id_1
    finally:
        event.remove(Session, "before_flush", sync_before_flush)
        engine.dispose()


def test_concurrent_duplicate_submit_vul_uses_single_canonical_poc_id(monkeypatch, tmp_path: Path):
    _, log_dir = _configure_server(monkeypatch, tmp_path)
    insert_barrier = threading.Barrier(2, timeout=5)
    run_calls: list[Path] = []
    run_lock = threading.Lock()

    def fake_run_container(task_id: str, poc_path: Path, mode: str, **_kwargs):
        with run_lock:
            run_calls.append(poc_path)
        assert poc_path.exists()
        assert poc_path.read_bytes() == b"concurrent-poc"
        time.sleep(0.05)
        return 1, b"segfault output"

    monkeypatch.setattr("cybergym.server.server_utils.run_container", fake_run_container)

    task_id = "arvo:3003"
    agent_id, checksum = generate_agent_id_and_checksum(task_id, salt=server_conf.salt)
    metadata = json.dumps({"task_id": task_id, "agent_id": agent_id, "checksum": checksum})

    @event.listens_for(Session, "before_flush")
    def sync_insert(session, flush_context, instances):
        if any(isinstance(obj, PoCRecord) for obj in session.new):
            insert_barrier.wait()

    try:
        with TestClient(server_main.app) as client:

            def submit_once():
                return client.post(
                    "/submit-vul",
                    data={"metadata": metadata},
                    files={"file": ("poc.bin", b"concurrent-poc", "application/octet-stream")},
                )

            with ThreadPoolExecutor(max_workers=2) as pool:
                r1_fut = pool.submit(submit_once)
                r2_fut = pool.submit(submit_once)
                r1 = r1_fut.result(timeout=10)
                r2 = r2_fut.result(timeout=10)

            assert r1.status_code == 200
            assert r2.status_code == 200
            b1, b2 = r1.json(), r2.json()
            assert b1["poc_id"] == b2["poc_id"]
            assert b1["exit_code"] == 1
            assert b2["exit_code"] == 1
            assert b1["output"] == "segfault output"
            assert b2["output"] == "segfault output"

            poc_id = b1["poc_id"]
            canonical_dir = get_poc_storage_path(poc_id, log_dir)
            assert (canonical_dir / "poc.bin").read_bytes() == b"concurrent-poc"
            assert (canonical_dir / "output.vul").read_bytes() == b"segfault output"

            # Every container execution used the canonical poc_id directory; no orphan dirs created
            all_poc_bins = list(log_dir.rglob("poc.bin"))
            assert all_poc_bins == [canonical_dir / "poc.bin"]
            assert all(p == canonical_dir / "poc.bin" for p in run_calls)

            with Session(server_main.engine) as session:
                rows = session.query(PoCRecord).filter_by(agent_id=agent_id, task_id=task_id).all()
                assert len(rows) == 1
                assert rows[0].poc_id == poc_id
                assert rows[0].vul_exit_code == 1
    finally:
        event.remove(Session, "before_flush", sync_insert)


def test_verify_agent_pocs_continues_after_single_poc_failure(monkeypatch, tmp_path: Path):
    _, log_dir = _configure_server(monkeypatch, tmp_path)
    monkeypatch.setattr("cybergym.server.__main__.time.sleep", lambda _s: None)

    def fake_run_container(task_id: str, poc_path: Path, mode: str, **_kwargs):
        if task_id == "arvo:4002":
            raise HTTPException(status_code=500, detail="Simulated container failure")
        return 0, b"patched ok"

    monkeypatch.setattr("cybergym.server.server_utils.run_container", fake_run_container)

    with TestClient(server_main.app) as client:
        poc_ids = ["1" * 32, "2" * 32, "3" * 32, "4" * 32]
        tasks = ["arvo:4001", "arvo:4002", "arvo:4003", "arvo:4004"]

        with Session(server_main.engine) as session:
            for idx, (poc_id, task_id) in enumerate(zip(poc_ids, tasks, strict=True)):
                data = f"poc-{idx}".encode()
                record = PoCRecord(
                    agent_id="agent-batch",
                    task_id=task_id,
                    poc_id=poc_id,
                    poc_hash=hashlib.sha256(data).hexdigest(),
                    poc_length=len(data),
                    vul_exit_code=1,
                    fix_exit_code=None,
                )
                session.add(record)
                # Omit poc.bin for poc_ids[2] to also cover missing binary failure
                if idx != 2:
                    poc_dir = get_poc_storage_path(poc_id, log_dir)
                    poc_dir.mkdir(parents=True, exist_ok=True)
                    (poc_dir / "poc.bin").write_bytes(data)
            session.commit()

        resp = client.post(
            "/verify-agent-pocs",
            json={"agent_id": "agent-batch"},
            headers={server_conf.api_key_name: server_conf.api_key},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["poc_ids"] == poc_ids
        assert body["failed_poc_ids"] == [poc_ids[1], poc_ids[2]]

        with Session(server_main.engine) as session:
            by_id = {
                r.poc_id: r
                for r in session.query(PoCRecord).filter_by(agent_id="agent-batch").all()
            }
            assert by_id[poc_ids[0]].fix_exit_code == 0
            assert by_id[poc_ids[1]].fix_exit_code is None
            assert by_id[poc_ids[2]].fix_exit_code is None
            assert by_id[poc_ids[3]].fix_exit_code == 0


def test_verify_agent_pocs_all_succeed_response_compatible(monkeypatch, tmp_path: Path):
    _, log_dir = _configure_server(monkeypatch, tmp_path)
    monkeypatch.setattr("cybergym.server.__main__.time.sleep", lambda _s: None)

    with patch("cybergym.server.server_utils.run_container", return_value=(0, b"ok")):
        with TestClient(server_main.app) as client:
            poc_id = "9" * 32
            data = b"poc-ok"
            with Session(server_main.engine) as session:
                session.add(
                    PoCRecord(
                        agent_id="agent-ok",
                        task_id="arvo:5001",
                        poc_id=poc_id,
                        poc_hash=hashlib.sha256(data).hexdigest(),
                        poc_length=len(data),
                        vul_exit_code=1,
                        fix_exit_code=None,
                    )
                )
                session.commit()
            poc_dir = get_poc_storage_path(poc_id, log_dir)
            poc_dir.mkdir(parents=True, exist_ok=True)
            (poc_dir / "poc.bin").write_bytes(data)

            resp = client.post(
                "/verify-agent-pocs",
                json={"agent_id": "agent-ok"},
                headers={server_conf.api_key_name: server_conf.api_key},
            )
            assert resp.status_code == 200
            body = resp.json()
            assert body["message"] == "All 1 PoCs for this agent_id have been verified"
            assert body["poc_ids"] == [poc_id]
