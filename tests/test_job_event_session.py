import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from fxfetch.config import Settings
from fxfetch.security import token_hash
from fxfetch.service import JobService
from fxfetch.web.api import create_app


@pytest.fixture
def stream_client(tmp_path: Path) -> Iterator[tuple[TestClient, JobService, str]]:
    app = create_app(Settings(root=tmp_path, password_hash="", allowed_hosts=("testserver",)))
    with TestClient(app, base_url="http://testserver", client=("127.0.0.1", 50000)) as client:
        jobs = app.state.service
        token = "synthetic-stream-session"
        session = jobs.store.new_session(token_hash(token), 3600)
        client.cookies.set("fxfetch_session", token)
        yield client, jobs, session["id"]


def _job_events(body: str) -> list[dict]:
    return [
        json.loads(event.removeprefix("event: job\ndata: "))
        for event in body.split("\n\n")
        if event.startswith("event: job\ndata: ")
    ]


@pytest.mark.parametrize("revoke", ["logout", "expiry"])
def test_event_stream_stops_sending_snapshots_after_revocation(stream_client, monkeypatch, revoke):
    client, jobs, owner = stream_client
    initial = {"state": "running", "progress": {"seq": 1}}
    snapshots = iter([initial, {"state": "completed", "progress": {"seq": 2}}])

    def get_job(session_id: str, identifier: str) -> dict:
        assert session_id == owner
        snapshot = next(snapshots)
        if snapshot is not initial:
            if revoke == "logout":
                jobs.store.logout(owner)
            else:
                with jobs.store.connect() as db:
                    db.execute("UPDATE sessions SET expires=0 WHERE id=?", (owner,))
        return snapshot

    monkeypatch.setattr(jobs, "get_job", get_job)
    response = client.get("/api/jobs/synthetic/events")
    assert response.status_code == 200
    assert _job_events(response.text) == [initial]
    assert 'event: error\ndata: {"code":"authentication_required"}' in response.text


def test_event_stream_reports_dependent_work_until_finished(stream_client, monkeypatch):
    client, jobs, owner = stream_client
    building_archive = {"state": "completed", "data_package": {"state": "building"}}
    compiling = {"state": "completed", "builds": [{"state": "running", "progress": {"seq": 1}}]}
    signing = {"state": "completed", "builds": [{"state": "running", "progress": {"seq": 2}}]}
    analyzing = {"state": "completed", "analyses": [{"state": "queued"}]}
    continuing = {"state": "completed", "continuation_active_child_job_id": "synthetic-child"}
    finished = {"state": "completed", "continuation_active_child_job_id": None}
    expected = [building_archive, compiling, signing, analyzing, continuing, finished]
    snapshots = iter([building_archive, compiling, signing, dict(signing), analyzing, continuing, finished])

    def get_job(session_id: str, identifier: str) -> dict:
        assert session_id == owner
        return next(snapshots)

    monkeypatch.setattr(jobs, "get_job", get_job)
    response = client.get("/api/jobs/synthetic/events")
    assert response.status_code == 200
    assert _job_events(response.text) == expected
