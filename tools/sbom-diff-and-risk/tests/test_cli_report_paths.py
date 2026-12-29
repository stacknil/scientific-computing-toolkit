from __future__ import annotations

import json
import os
from pathlib import Path, PureWindowsPath

import pytest

from sbom_diff_risk import cli


@pytest.fixture
def compare(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    examples = Path(__file__).resolve().parents[1] / "examples"
    monkeypatch.chdir(tmp_path)
    for name in ("cdx_before.json", "cdx_after.json", "policy-minimal.yml"):
        (tmp_path / name).write_bytes((examples / name).read_bytes())
    return [
        "compare",
        "--before",
        "cdx_before.json",
        "--after",
        "cdx_after.json",
        "--policy",
        "policy-minimal.yml",
    ]


@pytest.mark.parametrize(
    "flag,path,conflict",
    [
        ("--summary-json", "cdx_before.json", "--before"),
        ("--policy-json", "policy-minimal.yml", "--policy"),
        ("--out-md", "cdx_after.json", "--after"),
        ("--out-sarif", "report.json", "--out-json"),
        ("--out-md", "nested/../report.json", "--out-json"),
        ("--out-md", "report.json/notes.md", "--out-json"),
    ],
)
def test_path_conflicts_preserve_all_files(
    compare: list[str], flag: str, path: str, conflict: str, capsys: pytest.CaptureFixture[str]
) -> None:
    before = {p: p.read_bytes() for p in Path.cwd().iterdir()}
    assert cli.main([*compare, "--out-json", "report.json", flag, path]) == 2
    error = capsys.readouterr().err
    assert flag in error and conflict in error
    assert {p: p.read_bytes() for p in Path.cwd().iterdir()} == before


@pytest.mark.parametrize("link,target", [("hardlink_to", "cdx_after.json"), ("symlink_to", "report.json")])
def test_existing_and_future_aliases_preserve_files(compare: list[str], link: str, target: str) -> None:
    original = Path("cdx_after.json").read_bytes()
    try:
        getattr(Path("alias"), link)(target)
    except (NotImplementedError, OSError) as exc:
        pytest.skip(f"{link} unavailable on this filesystem: {exc}")
    assert cli.main([*compare, "--out-json", "report.json", "--out-md", "alias"]) == 2
    assert Path("cdx_after.json").read_bytes() == original
    assert not Path("report.json").exists()


def test_link_loop_returns_usage_error(compare: list[str]) -> None:
    try:
        Path("loop").symlink_to("loop")
    except (NotImplementedError, OSError) as exc:
        pytest.skip(f"symlinks unavailable on this filesystem: {exc}")
    assert cli.main([*compare, "--out-json", "report.json", "--policy-json", "loop"]) == 2
    assert not Path("report.json").exists()


def test_directory_output_is_rejected_before_enrichment(
    compare: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def unexpected(**kwargs: object) -> None:
        pytest.fail("attempted enrichment before checking destinations")

    monkeypatch.setattr(cli, "PyPIProvenanceEnricher", unexpected)
    assert cli.main([*compare, "--enrich-pypi", "--out-json", "report.json", "--out-md", "."]) == 2
    assert not Path("report.json").exists()


WINDOWS_RESERVED = [
    "reports/report.json.",
    "reports/report.json ",
    "reports./report.json",
    "reports /report.json",
    "reports/report.json::$DATA",
    "reports/report.json:notes",
    "reports/NUL",
]


def test_windows_report_names() -> None:
    for name in WINDOWS_RESERVED:
        assert cli._reserved_windows_path(PureWindowsPath(name)), name
    for name in ("C:/reports/file.md", "C:file.md", "reports/../file.md", "reports/null.md"):
        assert not cli._reserved_windows_path(PureWindowsPath(name)), name


@pytest.mark.parametrize("other", WINDOWS_RESERVED)
def test_reserved_report_names_follow_platform_semantics(
    compare: list[str], other: str, capsys: pytest.CaptureFixture[str]
) -> None:
    result = cli.main([*compare, "--out-json", "reports/report.json", "--out-md", other])
    if os.name == "nt":
        assert result == 2
        assert "--out-md" in capsys.readouterr().err
        assert not Path("reports").exists()
    else:
        assert result == 0
        assert "summary" in json.loads(Path("reports/report.json").read_text(encoding="utf-8"))
        assert Path(other).read_text(encoding="utf-8").startswith("#")


def test_same_input_and_distinct_reusable_destinations(compare: list[str]) -> None:
    compare[compare.index("--after") + 1] = "cdx_before.json"
    Path("report.json").write_text("old report", encoding="utf-8")
    assert cli.main([*compare, "--out-json", "report.json", "--summary-json", "out/report.json"]) == 0
    report = json.loads(Path("report.json").read_text(encoding="utf-8"))
    assert report["summary"] == json.loads(Path("out/report.json").read_text(encoding="utf-8"))
