import os

from models import db, repository


def test_scan_survives_reopening_database(tmp_path):
    path = str(tmp_path / "persist.db")
    db.init_db(path)
    scan_id = repository.create_scan(path, scan_type="port", target="127.0.0.1", status="completed", port_count=2)
    repository.save_port_results(path, scan_id, [{"port": 80, "state": "open", "reason": "ok"}])
    # A new connection (as after a restart) must see the same data.
    reopened = repository.get_scan(path, scan_id)
    assert reopened["target"] == "127.0.0.1"
    assert repository.get_port_results(path, scan_id)[0]["port"] == 80


def test_init_db_is_idempotent(tmp_path):
    path = str(tmp_path / "again.db")
    db.init_db(path)
    db.init_db(path)
    assert os.path.exists(path)


def test_deleting_scan_cascades_to_children(tmp_path):
    path = str(tmp_path / "cascade.db")
    db.init_db(path)
    scan_id = repository.create_scan(path, scan_type="port", target="10.0.0.1", status="completed")
    repository.save_port_results(path, scan_id, [{"port": 22, "state": "open"}])
    repository.save_findings(path, scan_id, [{
        "rule_id": "NG-003", "title": "t", "severity": "low", "confidence": "port_only", "port": 22,
        "description": "d", "evidence": [], "impact": "i", "remediation": "r", "limitations": "l"}])
    assert repository.delete_scan(path, scan_id) is True
    assert repository.get_port_results(path, scan_id) == []
    assert repository.get_findings(path, scan_id) == []


def test_history_pruning_keeps_newest(tmp_path):
    path = str(tmp_path / "prune.db")
    db.init_db(path)
    ids = []
    for index in range(5):
        ids.append(repository.create_scan(path, scan_type="port", target=f"10.0.0.{index + 1}",
                                          status="completed", created_at=f"2026-01-0{index + 1}T00:00:00+00:00"))
    removed = repository.prune_history(path, keep=2)
    assert removed == 3
    remaining, total = repository.list_scans(path)
    assert total == 2
    assert {row["id"] for row in remaining} == {ids[3], ids[4]}


def test_pruning_never_removes_running_scans(tmp_path):
    path = str(tmp_path / "prune_running.db")
    db.init_db(path)
    running = repository.create_scan(path, scan_type="port", target="10.0.0.1", status="running",
                                     created_at="2020-01-01T00:00:00+00:00")
    for index in range(3):
        repository.create_scan(path, scan_type="port", target=f"10.0.0.{index + 2}", status="completed")
    repository.prune_history(path, keep=0)
    assert repository.get_scan(path, running) is not None


def test_settings_round_trip_and_upsert(tmp_path):
    path = str(tmp_path / "settings.db")
    db.init_db(path)
    repository.save_settings(path, {"max_workers": 20})
    repository.save_settings(path, {"max_workers": 30})
    assert repository.get_setting_overrides(path) == {"max_workers": 30}


def test_audit_log_records_and_orders(tmp_path):
    path = str(tmp_path / "audit.db")
    db.init_db(path)
    repository.write_audit(path, "first", "127.0.0.1", {"a": 1})
    repository.write_audit(path, "second", "127.0.0.1", {"b": 2})
    events = repository.list_audit(path)
    assert [e["event"] for e in events] == ["second", "first"]
    assert events[0]["detail"] == {"b": 2}


def test_sql_metacharacters_in_search_are_bound_not_executed(tmp_path):
    path = str(tmp_path / "sqli.db")
    db.init_db(path)
    repository.create_scan(path, scan_type="port", target="127.0.0.1", status="completed")
    rows, total = repository.list_scans(path, search="' OR 1=1 --")
    assert total == 0 and rows == []
    rows, total = repository.list_scans(path, search="%")
    assert total == 0  # a bare wildcard matches nothing, it is escaped
    # The table must still exist and still hold the row.
    assert repository.list_scans(path)[1] == 1
