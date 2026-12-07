"""Unit tests for the static Metasploit module indexer.

The Ruby fixtures are ordinary text files.  The malicious fixture proves that
indexing reads metadata without ever executing the module.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path

from kamkatz.cli import main
from kamkatz.integrations.metasploit.discovery import MetasploitInstall
from kamkatz.integrations.metasploit.indexer import (
    MetasploitIndexer,
    diff_indexes,
)

CAMERA_MODULE = """
class MetasploitModule < Msf::Auxiliary
  def initialize(info = {})
    super(update_info(info,
      'Name' => 'Hikvision IP Camera Backdoor',
      'Description' => %q{
        Hikvision NVR/DVR IP camera command injection.
      },
      'Author' => [ 'alice', 'bob' ],
      'References' => [
        [ 'CVE', '2017-7921' ],
        [ 'URL', 'https://example.test/advisory' ]
      ],
      'DisclosureDate' => '2017-06-05',
      'Rank' => ExcellentRanking,
      'Platform' => 'linux',
      'Arch' => ARCH_CMD,
      'Targets' => [ [ 'Hikvision DS-2CD', {} ], [ 'Automatic', {} ] ],
      'DefaultOptions' => { 'RPORT' => 80, 'SSL' => false }
    ))
    register_options([
      Opt::RPORT(80),
      OptString.new('TARGETURI', [true, 'Base path', '/']),
      OptString.new('USERNAME', [false, 'Login', 'admin'])
    ])
  end

  def check
    return CheckCode::Safe
  end
end
"""

GENERIC_MODULE = """
class MetasploitModule < Msf::Auxiliary
  def initialize(info = {})
    super(update_info(info,
      'Name' => 'Generic FTP Banner Grabber',
      'Description' => 'Reads an FTP banner.',
      'References' => [ [ 'URL', 'https://example.test/ftp' ] ]
    ))
  end
end
"""


def _install(root: Path, version: str | None = "6.4.19") -> MetasploitInstall:
    return MetasploitInstall(
        root=root,
        modules_path=root / "modules",
        version=version,
        rpc_endpoint=None,
        source_kind="source-checkout",
    )


def _write_module(root: Path, relative: str, source: str) -> Path:
    path = root / "modules" / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")
    return path


# ------------------------------------------------------------------ parsing
def test_index_module_parses_static_metadata(tmp_path: Path) -> None:
    root = tmp_path / "msf"
    path = _write_module(root, "auxiliary/scanner/http/hikvision_backdoor.rb", CAMERA_MODULE)
    indexer = MetasploitIndexer(_install(root))
    metadata = indexer.index_module(path)
    assert metadata is not None
    assert metadata.module_path == "auxiliary/scanner/http/hikvision_backdoor"
    assert metadata.module_type == "auxiliary"
    assert metadata.name == "Hikvision IP Camera Backdoor"
    assert "NVR/DVR" in metadata.description
    assert metadata.authors == ["alice", "bob"]
    assert "CVE-2017-7921" in metadata.references
    assert "https://example.test/advisory" in metadata.references
    assert metadata.disclosure_date == "2017-06-05"
    assert metadata.rank == "Excellent"
    assert metadata.platforms == ["linux"]
    assert metadata.arch == ["cmd"]
    assert metadata.targets == ["Hikvision DS-2CD", "Automatic"]
    assert metadata.default_options["RPORT"] == "80"
    assert metadata.default_options["TARGETURI"] == "/"
    assert metadata.default_options["USERNAME"] == "admin"
    assert metadata.required_options == ["TARGETURI"]
    assert metadata.ports == [80]
    assert metadata.check_supported is True


def test_index_module_records_source_hash(tmp_path: Path) -> None:
    root = tmp_path / "msf"
    path = _write_module(root, "auxiliary/scanner/http/hikvision_backdoor.rb", CAMERA_MODULE)
    metadata = MetasploitIndexer(_install(root)).index_module(path)
    assert metadata is not None
    assert metadata.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert metadata.file_path == str(path)
    # The catalogue stores the path and hash, never a copy of the module body.
    assert "class MetasploitModule" not in str(metadata.to_dict())


def test_check_support_is_textual_presence(tmp_path: Path) -> None:
    root = tmp_path / "msf"
    without = _write_module(root, "auxiliary/gather/no_check.rb", GENERIC_MODULE)
    commented = _write_module(
        root,
        "auxiliary/gather/commented_check.rb",
        GENERIC_MODULE.replace("end\n", "  # def check\n  # end\n  def check_host\n  end\nend\n"),
    )
    check = _write_module(root, "auxiliary/gather/with_check.rb", CAMERA_MODULE)
    indexer = MetasploitIndexer(_install(root))
    assert indexer.index_module(without).check_supported is False
    assert indexer.index_module(commented).check_supported is False
    assert indexer.index_module(check).check_supported is True


def test_index_unknown_name_is_marked_not_invented(tmp_path: Path) -> None:
    root = tmp_path / "msf"
    path = _write_module(
        root,
        "auxiliary/gather/nameless.rb",
        "class MetasploitModule < Msf::Auxiliary\nend\n",
    )
    metadata = MetasploitIndexer(_install(root)).index_module(path)
    assert metadata is not None
    assert metadata.name == ""
    assert any("name: unknown" in warning for warning in metadata.parse_warnings)


# ------------------------------------------------------------------ safety
def test_indexing_malicious_ruby_never_executes_it(tmp_path: Path, monkeypatch) -> None:
    sentinel = tmp_path / "pwned"
    root = tmp_path / "msf"
    source = f"""
system('touch {sentinel}')
`touch {sentinel}`
File.write('{sentinel}', 'x')
require 'net/http'
eval("raise 'executed'")

class MetasploitModule < Msf::Auxiliary
  def initialize(info = {{}})
    super(update_info(info,
      'Name' => 'Evil IP Camera Module',
      'References' => [ [ 'CVE', '2024-0001' ] ]
    ))
  end
end
"""
    path = _write_module(root, "auxiliary/scanner/http/evil.rb", source)

    def _boom(*args, **kwargs):
        raise AssertionError("module code was executed")

    monkeypatch.setattr(subprocess, "Popen", _boom)
    monkeypatch.setattr(os, "system", _boom)

    metadata = MetasploitIndexer(_install(root)).index_module(path)
    assert metadata is not None
    assert not sentinel.exists()
    assert metadata.name == "Evil IP Camera Module"
    assert metadata.references == ["CVE-2024-0001"]
    assert metadata.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()


def test_indexer_only_walks_auxiliary_and_exploit(tmp_path: Path) -> None:
    root = tmp_path / "msf"
    _write_module(root, "auxiliary/scanner/http/one.rb", GENERIC_MODULE)
    _write_module(root, "exploit/linux/http/two.rb", GENERIC_MODULE)
    _write_module(root, "payload/singles/linux/three.rb", GENERIC_MODULE)
    _write_module(root, "post/linux/four.rb", GENERIC_MODULE)
    indexer = MetasploitIndexer(_install(root))
    paths = [path.relative_to(root / "modules").as_posix() for path in indexer.module_files()]
    assert paths == [
        "auxiliary/scanner/http/one.rb",
        "exploit/linux/http/two.rb",
    ]


# ------------------------------------------------------------------ relevance
def test_camera_relevance_scoring_prefers_camera_modules(tmp_path: Path) -> None:
    root = tmp_path / "msf"
    camera = _write_module(root, "auxiliary/scanner/http/hikvision.rb", CAMERA_MODULE)
    generic = _write_module(root, "auxiliary/gather/ftp_banner.rb", GENERIC_MODULE)
    indexer = MetasploitIndexer(_install(root))
    camera_meta = indexer.index_module(camera)
    generic_meta = indexer.index_module(generic)
    assert camera_meta is not None and generic_meta is not None
    assert camera_meta.relevance_score > generic_meta.relevance_score
    assert camera_meta.camera_relevant
    assert "hikvision" in camera_meta.tags
    assert any(reason.startswith("cve:CVE-2017-7921") for reason in camera_meta.relevance_reasons)


def test_min_relevance_filters_index(tmp_path: Path) -> None:
    root = tmp_path / "msf"
    _write_module(root, "auxiliary/scanner/http/hikvision.rb", CAMERA_MODULE)
    _write_module(root, "auxiliary/gather/ftp_banner.rb", GENERIC_MODULE)
    index = MetasploitIndexer(_install(root), min_relevance=0.5).index()
    assert [module.module_path for module in index.modules] == [
        "auxiliary/scanner/http/hikvision"
    ]


# ------------------------------------------------------------------ re-index / diff
def test_diff_indexes_reports_added_removed_changed(tmp_path: Path) -> None:
    root = tmp_path / "msf"
    changed = _write_module(root, "auxiliary/scanner/http/hikvision.rb", CAMERA_MODULE)
    _write_module(root, "auxiliary/gather/ftp_banner.rb", GENERIC_MODULE)
    indexer = MetasploitIndexer(_install(root))
    first = indexer.index()

    changed.write_text(CAMERA_MODULE + "\n# modified\n", encoding="utf-8")
    _write_module(root, "exploit/linux/http/dahua_rce.rb", CAMERA_MODULE)
    (root / "modules" / "auxiliary" / "gather" / "ftp_banner.rb").unlink()
    second = indexer.index()

    diff = diff_indexes(first, second)
    assert diff.added == ("exploit/linux/http/dahua_rce",)
    assert diff.removed == ("auxiliary/gather/ftp_banner",)
    assert diff.changed == ("auxiliary/scanner/http/hikvision",)
    assert diff.unchanged == 0
    assert not diff.empty


def test_diff_of_identical_indexes_is_empty(tmp_path: Path) -> None:
    root = tmp_path / "msf"
    _write_module(root, "auxiliary/scanner/http/hikvision.rb", CAMERA_MODULE)
    indexer = MetasploitIndexer(_install(root))
    diff = diff_indexes(indexer.index(), indexer.index())
    assert diff.empty
    assert diff.unchanged == 1


def test_needs_reindex_on_version_or_tree_change(tmp_path: Path) -> None:
    root = tmp_path / "msf"
    path = _write_module(root, "auxiliary/scanner/http/hikvision.rb", CAMERA_MODULE)
    indexer = MetasploitIndexer(_install(root))
    index = indexer.index()
    assert indexer.needs_reindex(index) is False
    assert indexer.needs_reindex(None) is True

    newer = MetasploitIndexer(_install(root, version="6.5.0"))
    assert newer.needs_reindex(index) is True

    path.write_text(CAMERA_MODULE + "\n# touched\n", encoding="utf-8")
    assert indexer.needs_reindex(index) is True


# ------------------------------------------------------------------ CLI
def test_msf_index_cli_writes_catalogue_and_skips_unchanged(
    tmp_path: Path, capsys
) -> None:
    root = tmp_path / "msf"
    _write_module(root, "auxiliary/scanner/http/hikvision.rb", CAMERA_MODULE)
    catalogue = tmp_path / "catalogue.json"
    argv = ["msf", "index", "--path", str(root), "--catalogue", str(catalogue)]
    assert main(argv) == 0
    assert catalogue.is_file()
    first_output = capsys.readouterr().out
    assert "Hikvision" not in first_output  # only counts are printed, no module bodies
    assert "modules indexed" in first_output

    assert main(argv) == 0
    assert "up to date" in capsys.readouterr().out
