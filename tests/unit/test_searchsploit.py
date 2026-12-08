"""Unit tests for the SearchSploit / Exploit-DB provider.

The real binary is never used: discovery is given a fake ``which`` and the
provider a fake runner.  Parser fixtures are captured real output shapes
(ANSI-coloured path table, ``-w`` URL table, empty result and JSON).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from kamkatz.integrations.searchsploit.discovery import (
    SearchSploitInstall,
    SearchSploitOptions,
    discover_searchsploit,
    parse_help,
)
from kamkatz.integrations.searchsploit.parser import (
    SearchSploitParseError,
    parse_json_output,
    parse_text_output,
)
from kamkatz.integrations.searchsploit.provider import SearchSploitError, SearchSploitProvider
from kamkatz.integrations.searchsploit.runner import CommandResult
from kamkatz.vuln.cache import ProviderCache
from kamkatz.vuln.providers import SyncOptions, VulnerabilityQuery

# --------------------------------------------------------------- real fixtures
TEXT_PATH_OUTPUT = (
    "\x1b[01;31m\x1b[K---------------------------------------------- "
    "---------------------------------\x1b[m\x1b[K\n"
    " Exploit Title                                |  Path\n"
    "---------------------------------------------- ---------------------------------\n"
    "Hikvision Digital Video Recorder - Cross-Site | hardware/webapps/39677.html\n"
    "Hikvision DVR - RTSP Request Remote Code Exec | linux/remote/35356.rb\n"
    "Hikvision IP Camera 5.4.0 - User Enumeration  | hardware/webapps/45231.rb\n"
    "Hikvision Web Server Build 210702 - Command I | hardware/webapps/50441.py\n"
    "---------------------------------------------- ---------------------------------\n"
    "Shellcodes: No Results\n"
)

TEXT_URL_OUTPUT = (
    "----------------------------------- --------------------------------------------\n"
    " Exploit Title                     |  URL\n"
    "----------------------------------- --------------------------------------------\n"
    "AXIS (Multiple Products) - 'devtoo | https://www.exploit-db.com/exploits/40171\n"
    "AXIS Communications 207W Network C | https://www.exploit-db.com/exploits/30585\n"
    "Apache Axis 1.4 - Remote Code Exec | https://www.exploit-db.com/exploits/46682\n"
)

TEXT_EMPTY_OUTPUT = "Exploits: No Results\nShellcodes: No Results\n"

JSON_OUTPUT = (
    "{\n"
    '\t"SEARCH": "dahua",\n'
    '\t"DB_PATH_EXPLOIT": "/usr/share/exploitdb",\n'
    '\t"RESULTS_EXPLOIT": [\n'
    '\t\t{"Title":"Amcrest Dahua NVR Camera IP2M-841 - Denial of Service (PoC)",'
    '"EDB-ID":"48304",'
    '"Date_Published":"2020-04-08",'
    '"Date_Added":"2020-04-08",'
    '"Date_Updated":"2020-04-08",'
    '"Author":"Jacob Baines",'
    '"Type":"dos",'
    '"Platform":"hardware",'
    '"Port":"",'
    '"Verified":"0",'
    '"Codes":"CVE-2020-5735",'
    '"Tags":"",'
    '"Aliases":"",'
    '"Screenshot":"",'
    '"Application":"",'
    '"Source":"",'
    '"Path":"/usr/share/exploitdb/exploits/hardware/dos/48304.py"},\n'
    '\t\t{"Title":"Dahua DVR 2.608.0000.0/2.608.GV00.0 - Authentication Bypass (Metasploit)",'
    '"EDB-ID":"29673",'
    '"Date_Published":"2013-11-18",'
    '"Date_Added":"2013-11-18",'
    '"Date_Updated":"2013-11-18",'
    '"Author":"Jake Reynolds",'
    '"Type":"webapps",'
    '"Platform":"hardware",'
    '"Port":"37777",'
    '"Verified":"0",'
    '"Codes":"CVE-2013-6117;OSVDB-99783;CVE-2013-3615",'
    '"Tags":"Metasploit Framework (MSF)",'
    '"Aliases":"",'
    '"Screenshot":"",'
    '"Application":"",'
    '"Source":"",'
    '"Path":"/usr/share/exploitdb/exploits/hardware/webapps/29673.txt"}\n'
    "\t],\n"
    '\t"RESULTS_SHELLCODE": []\n'
    "}"
)

HELP_OUTPUT = """Usage: searchsploit [options] term1 [term2] ...
  -c, --case     Perform a case-sensitive search
  -e, --exact    Perform an exact match
  -j, --json     Show result in JSON format
  -w, --www      Show URLs to Exploit-DB.com
  -p, --path     Show the full path to an exploit
      --cve      Search for a specific CVE
      --id       Display the EDB-ID
      --exclude  Exclude terms
      --disable-colour
"""


class Runner:
    """Fake command runner that records argv and replays one result."""

    def __init__(self, stdout: str, *, returncode: int = 0, stderr: str = "") -> None:
        self.stdout = stdout
        self.returncode = returncode
        self.stderr = stderr
        self.calls: list[tuple[str, ...]] = []

    def __call__(self, argv, *, timeout: float = 20.0) -> CommandResult:
        self.calls.append(tuple(argv))
        return CommandResult(
            argv=tuple(argv),
            returncode=self.returncode,
            stdout=self.stdout,
            stderr=self.stderr,
        )


def _install(
    tmp_path: Path,
    *,
    executable: Path | None = Path("/usr/bin/searchsploit"),
    options: SearchSploitOptions | None = None,
    database: bool = True,
) -> SearchSploitInstall:
    db = tmp_path / "exploitdb"
    csv_path = None
    if database:
        db.mkdir(exist_ok=True)
        csv_path = db / "files_exploits.csv"
        csv_path.write_text("id,file,description\n", encoding="utf-8")
    return SearchSploitInstall(
        executable=executable,
        version="2021.11.06",
        database_path=db if database else None,
        database_csv=csv_path,
        database_updated_at="2024-01-01T00:00:00Z" if database else None,
        database_age_days=10.0 if database else None,
        options=options or SearchSploitOptions(json=False, help_available=True),
        source_kind="system",
    )


# ------------------------------------------------------------------- discovery
def test_discovery_absence_is_graceful() -> None:
    install = discover_searchsploit(which=lambda name: None, probe=False)
    assert install.executable is None
    assert install.available is False
    assert any("not found" in detail for detail in install.details)


def test_parse_help_reads_options_and_reports_no_version() -> None:
    version, options = parse_help(HELP_OUTPUT)
    assert version is None
    assert options.json is True
    assert options.cve is True
    assert options.www is True
    assert options.disable_colour is True
    assert options.help_available is True


def test_discovery_probes_help_not_version(tmp_path: Path) -> None:
    runner = Runner(HELP_OUTPUT)
    install = discover_searchsploit(
        which=lambda name: "/usr/bin/searchsploit",
        runner=runner,
        search_paths=(str(tmp_path / "exploitdb"),),
        probe=True,
    )
    assert install.executable == Path("/usr/bin/searchsploit")
    assert runner.calls == [("/usr/bin/searchsploit", "-h")]
    assert install.options.json is True


# ---------------------------------------------------------------------- parser
def test_parse_text_path_table_with_ansi_and_truncated_titles() -> None:
    output = parse_text_output(TEXT_PATH_OUTPUT)
    assert output.format == "text"
    assert [item.edb_id for item in output.results] == ["39677", "35356", "45231", "50441"]
    assert output.results[0].title == "Hikvision Digital Video Recorder - Cross-Site"
    assert output.results[0].path == "hardware/webapps/39677.html"
    assert "\x1b" not in output.results[0].raw


def test_parse_text_url_mode() -> None:
    output = parse_text_output(TEXT_URL_OUTPUT)
    assert [item.edb_id for item in output.results] == ["40171", "30585", "46682"]
    assert output.results[0].path == "https://www.exploit-db.com/exploits/40171"


def test_parse_text_empty_result_is_not_an_error() -> None:
    output = parse_text_output(TEXT_EMPTY_OUTPUT)
    assert output.results == ()
    assert output.empty is True


def test_parse_text_unrecognized_output_reports_incompatibility() -> None:
    with pytest.raises(SearchSploitParseError):
        parse_text_output("something completely unexpected\nno table here\n")


def test_parse_json_output() -> None:
    output = parse_json_output(JSON_OUTPUT)
    assert output.format == "json"
    assert [item.edb_id for item in output.results] == ["48304", "29673"]
    assert output.results[0].cves == ("CVE-2020-5735",)
    assert output.results[1].cves == ("CVE-2013-6117", "CVE-2013-3615")
    assert output.results[1].date == "2013-11-18"
    assert output.results[1].metadata["port"] == "37777"


def test_parse_json_without_result_keys_reports_incompatibility() -> None:
    with pytest.raises(SearchSploitParseError):
        parse_json_output('{"SEARCH": "dahua"}')


# -------------------------------------------------------------------- provider
def test_provider_search_records_keep_source_timestamp_and_hash(tmp_path: Path) -> None:
    cache = ProviderCache(tmp_path / "cache")
    provider = SearchSploitProvider(
        install=_install(tmp_path), runner=Runner(TEXT_PATH_OUTPUT), cache=cache
    )
    records = provider.search(VulnerabilityQuery(text="Hikvision"))
    assert len(records) == 4
    first = records[0]
    assert first.provider == "searchsploit"
    assert first.provider_ids == ("EDB-39677",)
    assert first.retrieved_at
    assert first.content_hash
    assert first.source_timestamp
    assert first.raw
    assert first.applicability
    assert first.provenance["path"] == "hardware/webapps/39677.html"

    cached = cache.read("searchsploit")
    assert cached is not None
    assert cached.source_timestamp == "2024-01-01T00:00:00Z"
    assert cached.content_hash
    assert {record.reference_id for record in cached.records} >= {first.reference_id}


def test_provider_uses_json_when_help_advertises_it(tmp_path: Path) -> None:
    provider = SearchSploitProvider(
        install=_install(tmp_path, options=SearchSploitOptions(json=True, help_available=True)),
        runner=Runner(JSON_OUTPUT),
    )
    records = provider.search(VulnerabilityQuery(cve="CVE-2013-6117"))
    assert {record.provider_ids for record in records} == {("EDB-48304",), ("EDB-29673",)}
    assert records[1].cve == "CVE-2013-6117"


def test_provider_falls_back_to_text_when_json_unsupported(tmp_path: Path) -> None:
    runner = Runner(TEXT_PATH_OUTPUT)
    provider = SearchSploitProvider(
        install=_install(tmp_path, options=SearchSploitOptions(json=False, help_available=True)),
        runner=runner,
    )
    provider.search(VulnerabilityQuery(text="Hikvision"))
    assert all("--json" not in call for call in runner.calls)


def test_offline_search_works_without_the_binary_or_network(tmp_path: Path) -> None:
    cache = ProviderCache(tmp_path / "cache")
    # Prime the cache as a previous online run would have.
    provider = SearchSploitProvider(
        install=_install(tmp_path), runner=Runner(TEXT_PATH_OUTPUT), cache=cache
    )
    provider.search(VulnerabilityQuery(text="Hikvision"))

    offline_runner = Runner("", returncode=127, stderr="should not run")
    offline = SearchSploitProvider(
        install=_install(tmp_path, executable=None),
        runner=offline_runner,
        cache=cache,
    )
    detail = offline.search_detailed(VulnerabilityQuery(text="Hikvision"))
    assert detail.data_mode == "cache"
    assert len(detail.records) == 4
    assert offline_runner.calls == []  # no subprocess, no network


def test_provider_without_binary_or_cache_reports_clearly(tmp_path: Path) -> None:
    provider = SearchSploitProvider(
        install=_install(tmp_path, executable=None), runner=Runner("")
    )
    health = provider.health()
    assert health.available is False
    assert any("not found" in problem for problem in health.problems)
    with pytest.raises(SearchSploitError):
        provider.search(VulnerabilityQuery(text="Hikvision"))


def test_provider_sync_indexes_local_csv_without_network(tmp_path: Path) -> None:
    install = _install(tmp_path)
    assert install.database_csv is not None
    install.database_csv.write_text(
        "id,file,description,date_published,author,type,platform,codes\n"
        "1001,exploits/hardware/1001.py,Hikvision camera bypass,2020-01-01,me,"
        "webapps,hardware,CVE-2020-0001\n"
        "1002,exploits/hardware/1002.py,Dahua NVR issue,2020-02-02,me,webapps,hardware,\n",
        encoding="utf-8",
    )
    cache = ProviderCache(tmp_path / "cache")
    provider = SearchSploitProvider(install=install, runner=Runner(""), cache=cache)
    result = provider.sync(SyncOptions())
    assert result.status == "ok"
    assert result.stored == 2
    cached = cache.read("searchsploit")
    assert cached is not None
    assert cached.source_timestamp == "2024-01-01T00:00:00Z"
    assert cached.records[0].provider_ids == ("EDB-1001",)


def test_provider_preview_never_executes_exploit(tmp_path: Path) -> None:
    marker = tmp_path / "executed.marker"
    exploit = tmp_path / "12345.sh"
    exploit.write_text(f"#!/bin/sh\ntouch {marker}\n", encoding="utf-8")
    provider = SearchSploitProvider(install=_install(tmp_path), runner=Runner(""))
    artifact = provider.preview(exploit)
    assert not marker.exists()
    assert artifact.executed is False
    assert artifact.text.startswith("#!/bin/sh")
