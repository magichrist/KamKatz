"""Unit tests for the Nuclei YAML importer.

The importer must stay a YAML parser: the malicious fixtures contain code
blocks and shell commands, and the tests prove that importing and translating
them never creates their marker file.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from kamkatz.poc.nuclei import (
    COMPATIBLE,
    PARTIAL,
    UNSAFE,
    UNSUPPORTED,
    NucleiTemplateError,
    compatibility,
    import_nuclei_directory,
    import_nuclei_template,
    parse_nuclei_template,
    translate_to_native,
)
from kamkatz.templates.engine import parse as parse_native

SIMPLE_HTTP = """\
id: CVE-2024-0001
info:
  name: Example camera disclosure
  author:
    - alice
    - bob
  severity: high
  description: |
    The camera discloses its device info without authentication.
  tags: cve,cve2024,hikvision
  reference:
    - https://example.test/advisory
  classification:
    cve-id: CVE-2024-0001
http:
  - method: GET
    path:
      - "{{BaseURL}}/System/deviceInfo"
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        part: body
        words: ["<deviceInfo>"]
    extractors:
      - type: regex
        name: model
        group: 1
        regex: ["<model>(.+?)</model>"]
"""

CODE_TEMPLATE = """\
id: evil-code
info:
  name: runs a shell
  severity: critical
  tags: code
code:
  - engine:
      - sh
      - -c
    source: |
      touch {marker}
"""


def _write(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


# ------------------------------------------------------------------- importing
def test_import_parses_metadata(tmp_path: Path) -> None:
    path = _write(tmp_path, "simple.yaml", SIMPLE_HTTP)
    template = import_nuclei_template(path)

    assert template.template_id == "CVE-2024-0001"
    assert template.name == "Example camera disclosure"
    assert template.author == "alice, bob"
    assert template.severity == "high"
    assert template.tags == ("cve", "cve2024", "hikvision")
    assert template.references == ("https://example.test/advisory",)
    assert template.cves == ("CVE-2024-0001",)
    assert template.protocol_blocks == ("http",)
    assert len(template.matchers) == 2
    assert len(template.extractors) == 1
    assert template.source_hash == hashlib.sha256(path.read_bytes()).hexdigest()
    assert template.path == path


def test_cve_is_recovered_from_tags_when_classification_is_missing() -> None:
    text = """
id: tagged-cve
info:
  name: tagged
  tags: cve,cve-2021-1234
http:
  - path: ["{{BaseURL}}/"]
    matchers:
      - type: status
        status: [200]
"""
    template = parse_nuclei_template(text)
    assert template.cves == ("CVE-2021-1234",)


def test_nuclei_version_is_read_from_header_comment() -> None:
    text = "# nuclei-version: 3.1.4\n" + SIMPLE_HTTP
    template = parse_nuclei_template(text)
    assert template.nuclei_version == "3.1.4"


def test_invalid_yaml_raises() -> None:
    with pytest.raises(NucleiTemplateError):
        parse_nuclei_template("id: [unclosed")


def test_missing_id_raises() -> None:
    with pytest.raises(NucleiTemplateError):
        parse_nuclei_template("info:\n  name: no id\n")


def test_non_mapping_raises() -> None:
    with pytest.raises(NucleiTemplateError):
        parse_nuclei_template("- just\n- a list\n")


def test_import_directory_skips_invalid_files(tmp_path: Path) -> None:
    _write(tmp_path, "templates/good.yaml", SIMPLE_HTTP)
    _write(tmp_path, "templates/broken.yaml", "id: [unclosed")
    _write(tmp_path, "templates/notes.txt", "not a template")
    templates = import_nuclei_directory(tmp_path)
    assert [template.template_id for template in templates] == ["CVE-2024-0001"]


def test_import_directory_missing_path_raises(tmp_path: Path) -> None:
    with pytest.raises(NucleiTemplateError):
        import_nuclei_directory(tmp_path / "nope")


def test_importing_a_code_template_never_executes_it(tmp_path: Path) -> None:
    marker = tmp_path / "PWNED"
    path = _write(tmp_path, "evil.yaml", CODE_TEMPLATE.format(marker=marker))
    template = import_nuclei_template(path)
    assert compatibility(template).status == UNSAFE
    assert translate_to_native(template) is None
    assert not marker.exists()


# -------------------------------------------------------------- compatibility
def test_simple_http_template_is_compatible(tmp_path: Path) -> None:
    template = import_nuclei_template(_write(tmp_path, "simple.yaml", SIMPLE_HTTP))
    report = compatibility(template)
    assert report.status == COMPATIBLE
    assert report.translatable is True
    assert report.runnable is True
    assert report.safe_for_profile is True
    assert report.protocols == ("http",)


def test_intrusive_tag_is_unsafe() -> None:
    template = parse_nuclei_template(
        """
id: intrusive
info:
  name: changes state
  tags: intrusive,http
http:
  - path: ["{{BaseURL}}/reboot"]
    matchers:
      - type: status
        status: [200]
"""
    )
    report = compatibility(template)
    assert report.status == UNSAFE
    assert report.safe_for_profile is False
    assert any("intrusive" in reason for reason in report.reasons)


@pytest.mark.parametrize("tag", ["fuzz", "brute-force", "dos", "headless", "code"])
def test_dangerous_tags_are_unsafe(tag: str) -> None:
    template = parse_nuclei_template(
        f"""
id: tagged-{tag}
info:
  name: tagged
  tags: http,{tag}
http:
  - path: ["{{BaseURL}}/"]
    matchers:
      - type: status
        status: [200]
"""
    )
    assert compatibility(template).status == UNSAFE


def test_payloads_block_is_unsafe() -> None:
    template = parse_nuclei_template(
        """
id: fuzzer
info:
  name: fuzzes
http:
  - path: ["{{BaseURL}}/{{username}}"]
    payloads:
      username: [admin, root]
    attack: batteringram
    matchers:
      - type: status
        status: [200]
"""
    )
    report = compatibility(template)
    assert report.status == UNSAFE
    assert any("payloads" in reason for reason in report.reasons)


def test_headless_protocol_is_unsafe() -> None:
    template = parse_nuclei_template(
        """
id: browser
info:
  name: headless
headless:
  - steps:
      - args:
          url: "{{BaseURL}}"
        action: navigate
"""
    )
    assert compatibility(template).status == UNSAFE


def test_tcp_protocol_is_unsupported() -> None:
    template = parse_nuclei_template(
        """
id: tcp-check
info:
  name: tcp
tcp:
  - host: ["{{Hostname}}"]
    inputs:
      - data: "PING\\r\\n"
    matchers:
      - type: word
        words: ["PONG"]
"""
    )
    report = compatibility(template)
    assert report.status == UNSUPPORTED
    assert report.safe_for_profile is True
    assert report.runnable is False
    assert translate_to_native(template) is None


def test_ssl_only_template_is_partial() -> None:
    template = parse_nuclei_template(
        """
id: expired-cert
info:
  name: expired certificate
ssl:
  - address: "{{Host}}:{{Port}}"
    matchers:
      - type: dsl
        dsl: ["notAfter < now"]
"""
    )
    report = compatibility(template)
    assert report.status == PARTIAL
    assert report.translatable is False
    assert translate_to_native(template) is None


def test_dns_only_template_is_partial() -> None:
    template = parse_nuclei_template(
        """
id: dns-check
info:
  name: dns
dns:
  - name: "{{FQDN}}"
    type: A
    matchers:
      - type: word
        words: ["1.2.3.4"]
"""
    )
    assert compatibility(template).status == PARTIAL


def test_template_without_protocol_blocks_is_unsafe() -> None:
    template = parse_nuclei_template(
        """
id: empty
info:
  name: nothing to run
"""
    )
    assert compatibility(template).status == UNSAFE


def test_flow_with_javascript_is_unsafe() -> None:
    template = parse_nuclei_template(
        """
id: flow-js
info:
  name: flow
flow: |
  js();
http:
  - path: ["{{BaseURL}}/"]
    matchers:
      - type: status
        status: [200]
"""
    )
    assert compatibility(template).status == UNSAFE


# ----------------------------------------------------------------- translation
def test_simple_http_template_translates_to_native_grammar(tmp_path: Path) -> None:
    template = import_nuclei_template(_write(tmp_path, "simple.yaml", SIMPLE_HTTP))
    native = translate_to_native(template)
    assert native is not None
    assert native["id"] == "CVE-2024-0001"
    assert native["info"]["severity"] == "high"
    assert native["info"]["tags"] == "cve,cve2024,hikvision"

    request = native["http"][0]
    assert request["method"] == "GET"
    assert request["path"] == ["{{BaseURL}}/System/deviceInfo"]
    assert request["matchers-condition"] == "and"
    assert request["matchers"][0]["type"] == "status"
    assert request["matchers"][1] == {
        "type": "word",
        "part": "body",
        "words": ["<deviceInfo>"],
        "condition": "or",
        "negative": False,
        "name": "",
    }
    assert request["extractors"][0]["type"] == "regex"

    # The translation must be a template the native engine actually accepts.
    loaded = parse_native(native)
    assert loaded.id == "CVE-2024-0001"
    assert len(loaded.requests) == 1


def test_translate_maps_or_condition_explicitly() -> None:
    template = parse_nuclei_template(
        """
id: default-condition
info:
  name: default condition
http:
  - path: ["{{BaseURL}}/"]
    matchers:
      - type: status
        status: [200]
      - type: word
        words: ["login"]
"""
    )
    native = translate_to_native(template)
    assert native is not None
    # Nuclei defaults to "or"; the native parser defaults to "and", so it must be explicit.
    assert native["http"][0]["matchers-condition"] == "or"


@pytest.mark.parametrize(
    "block",
    [
        'method: POST\n    path: ["{{BaseURL}}/"]\n    body: "x=1"',
        'method: GET\n    raw:\n      - "GET / HTTP/1.1\\r\\nHost: {{Hostname}}"',
        'method: GET\n    path: ["{{BaseURL}}/{{interactsh-url}}"]',
        'method: GET\n    path: ["{{BaseURL}}/"]\n    redirects: true',
        'method: GET\n    path: ["{{BaseURL}}/"]\n    stop-at-first-match: false',
    ],
)
def test_translate_rejects_unfaithful_http_blocks(block: str) -> None:
    template = parse_nuclei_template(
        f"""
id: unfaithful
info:
  name: unfaithful
http:
  - {block}
    matchers:
      - type: status
        status: [200]
"""
    )
    report = compatibility(template)
    assert report.status == PARTIAL
    assert translate_to_native(template) is None


def test_translate_rejects_unsupported_matcher() -> None:
    template = parse_nuclei_template(
        """
id: size-matcher
info:
  name: size
http:
  - path: ["{{BaseURL}}/"]
    matchers:
      - type: size
        size: [100]
"""
    )
    assert compatibility(template).status == PARTIAL
    assert translate_to_native(template) is None


def test_translate_rejects_dsl_outside_the_native_subset() -> None:
    template = parse_nuclei_template(
        """
id: dsl
info:
  name: dsl
http:
  - path: ["{{BaseURL}}/"]
    matchers:
      - type: dsl
        dsl: ["contains(body, 'admin')"]
"""
    )
    assert translate_to_native(template) is None


def test_translate_accepts_the_native_dsl_subset() -> None:
    template = parse_nuclei_template(
        """
id: dsl-ok
info:
  name: dsl
http:
  - path: ["{{BaseURL}}/"]
    matchers:
      - type: dsl
        dsl: ["status_code == 200", "len(body) > 10"]
"""
    )
    native = translate_to_native(template)
    assert native is not None
    assert native["http"][0]["matchers"][0]["dsl"] == ["status_code == 200", "len(body) > 10"]


def test_translate_translates_kval_extractor() -> None:
    template = parse_nuclei_template(
        """
id: kval
info:
  name: header
http:
  - path: ["{{BaseURL}}/"]
    matchers:
      - type: status
        status: [200]
    extractors:
      - type: kval
        name: server
        kval: [server]
"""
    )
    native = translate_to_native(template)
    assert native is not None
    assert native["http"][0]["extractors"][0] == {
        "type": "kval",
        "name": "server",
        "kval": ["server"],
    }


def test_translate_rejects_json_extractor() -> None:
    template = parse_nuclei_template(
        """
id: json-extractor
info:
  name: json
http:
  - path: ["{{BaseURL}}/"]
    matchers:
      - type: status
        status: [200]
    extractors:
      - type: json
        json: [".model"]
"""
    )
    assert translate_to_native(template) is None


def test_unknown_severity_maps_to_info() -> None:
    template = parse_nuclei_template(
        """
id: weird-severity
info:
  name: weird
  severity: apocalyptic
http:
  - path: ["{{BaseURL}}/"]
    matchers:
      - type: status
        status: [200]
"""
    )
    native = translate_to_native(template)
    assert native is not None
    assert native["info"]["severity"] == "info"


def test_string_matcher_value_is_not_split_into_characters() -> None:
    template = parse_nuclei_template(
        """
id: string-words
info:
  name: string words
http:
  - path: ["{{BaseURL}}/"]
    matchers:
      - type: word
        words: admin
"""
    )
    native = translate_to_native(template)
    assert native is not None
    assert native["http"][0]["matchers"][0]["words"] == ["admin"]


def test_spaced_placeholder_is_rejected() -> None:
    template = parse_nuclei_template(
        """
id: spaced
info:
  name: spaced
http:
  - path: ["{{ BaseURL }}/"]
    matchers:
      - type: status
        status: [200]
"""
    )
    report = compatibility(template)
    assert report.status == PARTIAL
    assert any("placeholder" in reason for reason in report.reasons)
    assert translate_to_native(template) is None
