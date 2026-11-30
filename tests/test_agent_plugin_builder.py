"""Validate portable source output without calling or publishing to a service."""

import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
from zipfile import ZipFile

import pytest


@pytest.mark.parametrize(
    "registration",
    [
        "valid",
        "missing",
        "foreign",
        "string-scopes",
        "missing-scopes",
        "null-scopes",
        "empty-scope",
        "number-scope",
        "resource-list",
        "metadata-list",
        "null-servers",
        "null-pkce",
        "missing-authorize",
        "foreign-token",
    ],
)
def test_source_archive_has_rooted_brand_assets_and_explains_installation(
    monkeypatch, tmp_path, capsys, registration
):
    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location(
        "builder", root / "scripts/build_agent_plugin.py"
    )
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    issuer = "https://school-api.example"
    resource = {"resource": issuer + "/mcp", "authorization_servers": [issuer]}
    metadata = {
        "issuer": issuer,
        "authorization_endpoint": issuer + "/oauth/authorize",
        "token_endpoint": issuer + "/oauth/token",
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["schoolwork:read"],
    }
    if registration != "missing":
        metadata["registration_endpoint"] = (
            issuer + "/oauth/register"
            if registration != "foreign"
            else "https://other.example/oauth/register"
        )
    if registration == "string-scopes":
        metadata["scopes_supported"] = "schoolwork:read"
    elif registration == "missing-scopes":
        del metadata["scopes_supported"]
    elif registration == "null-scopes":
        metadata["scopes_supported"] = None
    elif registration == "empty-scope":
        metadata["scopes_supported"] = [" "]
    elif registration == "number-scope":
        metadata["scopes_supported"] = [123]
    elif registration == "resource-list":
        resource = []
    elif registration == "metadata-list":
        metadata = []
    elif registration == "null-servers":
        resource["authorization_servers"] = None
    elif registration == "null-pkce":
        metadata["code_challenge_methods_supported"] = None
    if registration == "missing-authorize":
        del metadata["authorization_endpoint"]
    elif registration == "foreign-token":
        metadata["token_endpoint"] = "https://other.example/oauth/token"
    calls = []

    def get(url, **kwargs):
        calls.append(url)
        assert kwargs["allow_redirects"] is False
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: resource if "protected-resource" in url else metadata,
        )

    monkeypatch.setattr(builder.requests, "Session", lambda: SimpleNamespace(get=get))
    output = tmp_path / "source.zip"
    publisher = tmp_path / "publisher"
    publisher.write_text("Example Publisher\n", encoding="utf-8")
    monkeypatch.setattr(
        "sys.argv",
        [
            "builder", "--issuer", issuer, "--output", str(output),
            "--developer-name-file", str(publisher),
        ],
    )
    if registration != "valid":
        with pytest.raises(SystemExit):
            builder.main()
        assert not output.exists()
        return
    builder.main()
    assert len(calls) == 2
    with ZipFile(output) as archive:
        manifest = json.loads(archive.read("lanis/plugin.json"))
        branding = manifest["extensions"]["com.openai"]["interface"]
        assert branding["developerName"] == "Example Publisher"
        for key in ["logo", "composerIcon"]:
            assert branding[key].startswith("./")
            assert archive.read("lanis/" + branding[key][2:])
        config = json.loads(archive.read("lanis/mcp.json"))
        assert config["mcpServers"]["lanis"]["url"] == issuer + "/mcp"
    message = capsys.readouterr().out
    assert "Example Publisher" not in message
    assert "With MCP" in message
    assert "not Skills only" in message
    assert "does not complete deployment" in message


def test_listing_has_review_cases_and_submission_sized_branding():
    import struct

    root = Path(__file__).resolve().parents[1]
    manifest = json.loads((root / "plugins/lanis/plugin.json").read_text())
    settings = manifest["extensions"]["com.openai"]
    interface = settings["interface"]
    assert "developerName" not in interface
    assert len(interface["shortDescription"]) <= 30
    assert len(interface["longDescription"]) <= 4000
    assert interface["category"] == "Education & Research"
    app_import = json.loads((root / "chatgpt-app-submission.json").read_text())
    translation = settings["publication"]["translations"]["de-DE"]
    assert (
        interface["longDescription"]
        == translation["description"]
        == app_import["app_info"]["description"]
    )
    assert "kostenlos" not in json.dumps(settings, ensure_ascii=False).casefold()
    for index, case in enumerate(settings["review"]["test_cases"]["positive"]):
        imported = app_import["test_cases"][index]
        assert imported["user_prompt"] == case["prompt"]
        assert imported["tools_triggered"] == case["tools_triggered"]
        assert imported["expected_output"] == case["expected_behavior"]
    assert any(
        case["prompt"] == "When are my December 2026 exams?"
        and case["tools_triggered"] == "lanis_exams"
        for case in settings["review"]["test_cases"]["positive"]
    )
    assert len(settings["review"]["test_cases"]["positive"]) == 5
    assert len(settings["review"]["test_cases"]["negative"]) == 3
    for case in settings["review"]["test_cases"]["positive"]:
        assert all(
            isinstance(case[key], str) and case[key]
            for key in ["description", "prompt", "tools_triggered", "expected_behavior"]
        )
    icon = (root / "plugins/lanis/assets/icon.png").read_bytes()
    assert icon[:8] == b"\x89PNG\r\n\x1a\n"
    width, height = struct.unpack(">II", icon[16:24])
    assert width == height and width >= 256
    assert len(icon) < 5 * 1024 * 1024


def test_submission_release_refuses_missing_demo(monkeypatch, tmp_path, capsys):
    """A valid live issuer must not turn an incomplete package into a release."""
    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location(
        "builder", root / "scripts/build_agent_plugin.py"
    )
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    issuer = "https://school-api.example"
    resource = {"resource": issuer + "/mcp", "authorization_servers": [issuer]}
    metadata = {
        "issuer": issuer,
        "authorization_endpoint": issuer + "/oauth/authorize",
        "token_endpoint": issuer + "/oauth/token",
        "registration_endpoint": issuer + "/oauth/register",
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["schoolwork:read"],
    }
    monkeypatch.setattr(builder.requests, "Session", lambda: SimpleNamespace(
        get=lambda url, **kwargs: SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: resource if "protected-resource" in url else metadata,
        )
    ))
    output = tmp_path / "release.zip"
    publisher = tmp_path / "publisher"
    publisher.write_text("Example Publisher\n", encoding="utf-8")
    monkeypatch.setattr("sys.argv", [
        "builder", "--issuer", issuer, "--output", str(output), "--submission",
        "--developer-name-file", str(publisher),
    ])
    with pytest.raises(SystemExit):
        builder.main()
    assert not output.exists()
    assert "Submission materials missing: demo recording" in capsys.readouterr().err


@pytest.mark.parametrize("publisher_name", [None, "", "Two\nLines", "x" * 81])
def test_builder_requires_valid_publisher_before_discovery(
    monkeypatch, tmp_path, capsys, publisher_name
):
    from scripts import build_agent_plugin as builder

    output = tmp_path / "release.zip"
    publisher = tmp_path / "publisher"
    if publisher_name is not None:
        publisher.write_text(publisher_name, encoding="utf-8")
    monkeypatch.setattr(
        "sys.argv",
        [
            "builder", "--issuer", "https://school-api.example",
            "--output", str(output), "--submission", "--developer-name-file", str(publisher),
        ],
    )
    monkeypatch.setattr(
        builder.requests, "Session", lambda: pytest.fail("Unexpected discovery")
    )
    with pytest.raises(SystemExit):
        builder.main()
    assert "publisher name" in capsys.readouterr().err
    assert not output.exists()
