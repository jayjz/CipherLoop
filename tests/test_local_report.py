"""Regression tests for the final report's no-network boundary."""

from cipherloop.orchestrator import nodes


def test_verified_evidence_stays_in_local_report(monkeypatch):
    def no_provider(*args, **kwargs):
        raise AssertionError("final report attempted to instantiate a cloud provider")

    monkeypatch.setattr(nodes, "get_cloud_llm", no_provider)
    finding = {
        "id": "verified-example",
        "status": "VERIFIED",
        "evidence_snippet": "private-marker\n[external](https://example.invalid)",
    }
    state = {
        "target_directory": "/private/target-root",
        "verified_findings": [finding, {"id": "discard-marker", "status": "REJECTED"}],
    }
    first = nodes.synthesizer_node(state)
    second = nodes.synthesizer_node(state)
    report = first["messages"][0].content

    assert first["current_plan"] == "AUDIT_COMPLETE"
    assert report == second["messages"][0].content
    assert "1 finding(s)" in report
    assert "/private/target-root" not in report
    assert "discard-marker" not in report
    evidence_line = next(line for line in report.splitlines() if "private-marker" in line)
    assert evidence_line.startswith("    ")
    assert "\\n[external]" in evidence_line


def test_terminal_and_empty_reports_do_not_contact_cloud(monkeypatch):
    def no_provider(*args, **kwargs):
        raise AssertionError("empty or incomplete report attempted to instantiate a cloud provider")

    monkeypatch.setattr(nodes, "get_cloud_llm", no_provider)
    incomplete = nodes.synthesizer_node({"terminal_error": "Stopped early"})["messages"][0].content
    empty = nodes.synthesizer_node({})["messages"][0].content
    assert "Audit Incomplete" in incomplete
    assert "No verified" in empty
