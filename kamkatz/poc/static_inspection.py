"""Static inspection of untrusted PoC source.

This module reads source code as *text* and never imports, compiles or executes
it. Python is parsed with :mod:`ast` (parsing is not execution); every other
language is matched with regular expressions. The output is a description of
what the code appears to do, not a verdict: :mod:`kamkatz.poc.trust` turns it
into a trust classification.

The inspection is deliberately conservative. False positives only push an
artifact toward more review; false negatives would push it toward execution, so
patterns err on the side of reporting.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

#: never inspect more than this many bytes of one file
MAX_INSPECT_BYTES = 1_000_000
#: cap every finding list so a hostile file cannot exhaust memory
MAX_FINDINGS = 100

#: languages whose source is executable in principle
EXECUTABLE_LANGUAGES: frozenset[str] = frozenset(
    {
        "python",
        "ruby",
        "shell",
        "powershell",
        "javascript",
        "typescript",
        "go",
        "c",
        "cpp",
        "lua",
        "perl",
        "php",
        "java",
        "binary",
        "unknown",
    }
)

#: languages treated as inert data: they are read, never run
DATA_LANGUAGES: frozenset[str] = frozenset({"markdown", "yaml", "json", "xml", "text", "csv", "html"})

_EXTENSION_LANGUAGES: dict[str, str] = {
    ".py": "python",
    ".rb": "ruby",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ps1": "powershell",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".go": "go",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".hpp": "cpp",
    ".lua": "lua",
    ".pl": "perl",
    ".php": "php",
    ".java": "java",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".json": "json",
    ".xml": "xml",
    ".md": "markdown",
    ".markdown": "markdown",
    ".rst": "markdown",
    ".txt": "text",
    ".csv": "csv",
    ".html": "html",
    ".htm": "html",
}

_SHEBANG_LANGUAGES: tuple[tuple[str, str], ...] = (
    ("python", "python"),
    ("ruby", "ruby"),
    ("bash", "shell"),
    ("zsh", "shell"),
    ("/sh", "shell"),
    ("node", "javascript"),
    ("pwsh", "powershell"),
    ("perl", "perl"),
    ("php", "php"),
)

_BINARY_SUFFIXES: frozenset[str] = frozenset(
    {".exe", ".dll", ".so", ".dylib", ".bin", ".elf", ".o", ".a", ".jar", ".war", ".pyc"}
)

_URL_RE = re.compile(r"https?://[^\s\"'<>)\]}]+")
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?![\d.])")
_HOST_PORT_RE = re.compile(r"(?<![\w.-])([a-zA-Z0-9][a-zA-Z0-9.-]{2,})[:](\d{1,5})\b")

#: patterns shared by every executable language: (field, regex, label)
_COMMON_PATTERNS: tuple[tuple[str, str, str], ...] = (
    ("subprocess", r"\bos\.system\s*\(", "os.system"),
    ("subprocess", r"\bos\.popen\s*\(", "os.popen"),
    ("subprocess", r"\bsubprocess\s*\.", "subprocess module"),
    ("subprocess", r"\bpopen\s*\(", "popen"),
    ("subprocess", r"\bsystem\s*\(", "system()"),
    ("subprocess", r"\bexec\s*\(", "exec()"),
    ("subprocess", r"\bspawn\s*\(", "spawn()"),
    ("eval", r"\beval\s*\(", "eval()"),
    ("eval", r"\bexec\s*\(", "exec()"),
    ("eval", r"\bcompile\s*\(", "compile()"),
    ("eval", r"new\s+Function\s*\(", "Function constructor"),
    ("download", r"\b(?:curl|wget)\b", "download command"),
    ("download", r"\bInvoke-WebRequest\b", "Invoke-WebRequest"),
    ("download", r"\burlopen\s*\(", "urlopen"),
    ("download", r"\brequests\s*\.\s*(?:get|post)\s*\(", "requests call"),
    ("download", r"\bhttp\s*\.\s*(?:Get|Post)\s*\(", "http client"),
    ("download", r"\bfetch\s*\(", "fetch()"),
    ("download", r"\bNet::HTTP\b", "Net::HTTP"),
    ("credentials", r"/etc/(?:passwd|shadow)\b", "/etc/passwd or /etc/shadow"),
    ("credentials", r"\bid_rsa\b", "ssh private key"),
    ("credentials", r"\.ssh/", ".ssh directory"),
    ("credentials", r"\b(?:password|passwd|credential|api[_-]?key|secret|token)\b", "credential material"),
    ("credentials", r"\blsass\b|\bntds\.dit\b|\bsam\b", "windows credential store"),
    ("persistence", r"\bcrontab\b", "crontab"),
    ("persistence", r"\bauthorized_keys\b", "authorized_keys"),
    ("persistence", r"\brc\.local\b|\binit\.d\b|\bsystemd\b", "boot persistence"),
    ("persistence", r"\bschtasks\b|\breg\s+add\b|\bRun\\?\b", "windows persistence"),
    ("persistence", r"\blaunchd\b|\bLaunchAgents\b", "launchd persistence"),
    ("persistence", r"\bnohup\b|\bdisown\b", "background persistence"),
    ("destructive", r"\brm\s+-[a-zA-Z]*[rf]", "recursive delete"),
    ("destructive", r"\bmkfs\b|\bdd\s+if=|\bshred\b|\btruncate\b", "disk destructive command"),
    ("destructive", r"\b(?:reboot|shutdown|halt|poweroff)\b", "reboot/shutdown"),
    ("destructive", r"\bformat\s+[a-zA-Z]:", "format drive"),
    ("destructive", r"\bRemove-Item\b.*-Recurse", "recursive delete"),
    ("destructive", r"\bkill\s+-9\b", "forced kill"),
    ("destructive", r":\(\)\s*\{.*:\|:", "fork bomb"),
    ("privilege", r"\bsudo\b", "sudo"),
    ("privilege", r"\bsetuid\b|\bsetgid\b|\bseteuid\b", "setuid/setgid"),
    ("privilege", r"\bchmod\s+(?:[0-7]*s|[0-7]*4[0-7]{3})\b", "setuid file mode"),
    ("privilege", r"\brunas\b|\bAdministrator\b", "windows elevation"),
    ("payload", r"/dev/tcp/", "reverse shell via /dev/tcp"),
    ("payload", r"\bnc\s+[^\n]*-e\b", "netcat exec"),
    ("payload", r"\bbash\s+-i\b|\bsh\s+-i\b", "interactive shell"),
    ("payload", r"\bmsfvenom\b", "metasploit payload generation"),
    ("payload", r"\bbase64\s+(?:-d|--decode)\b|\bfromBase64String\b", "base64 payload decode"),
    ("payload", r"\becho\s+[^\n|]*\|\s*(?:bash|sh)\b", "piped shell payload"),
    ("payload", r"\bmeterpreter\b|\breverse[_-]?shell\b", "reverse shell"),
    ("payload", r"\bpowershell\b[^\n]*-enc\b", "encoded powershell"),
)

_LANGUAGE_PATTERNS: dict[str, tuple[tuple[str, str, str], ...]] = {
    "python": (
        ("file_write", r"\.write_text\s*\(|\.write_bytes\s*\(", "pathlib write"),
        ("file_write", r"\bshutil\s*\.\s*(?:copy|move|rmtree)\s*\(", "shutil write/delete"),
        (
            "file_write",
            r"\bos\s*\.\s*(?:remove|unlink|rmdir|removedirs|rename|chmod)\s*\(",
            "os filesystem change",
        ),
        ("destructive", r"\bshutil\s*\.\s*rmtree\s*\(", "shutil.rmtree"),
        (
            "network",
            r"\b(?:socket|httpx|requests|urllib|ftplib|paramiko|telnetlib|smtplib)\b",
            "network library",
        ),
        ("payload", r"\b(?:pickle|marshal)\s*\.\s*loads?\s*\(", "unsafe deserialization"),
        ("payload", r"\byaml\s*\.\s*load\s*\(", "unsafe yaml load"),
        ("payload", r"\bctypes\s*\.\s*(?:CDLL|windll|c_int)\b", "ctypes native call"),
        ("payload", r"\b__import__\s*\(", "dynamic import"),
    ),
    "shell": (
        ("file_write", r"(?:^|\s)>{1,2}\s*\S", "shell redirection"),
        ("file_write", r"\b(?:tee|touch|mkdir|cp|mv|chmod|chown)\b", "shell filesystem change"),
        ("destructive", r"\bdd\s+of=", "dd write"),
        ("network", r"\bnc\b|\bnetcat\b|\bsocat\b", "netcat/socat"),
        ("network", r"\bssh\b|\bscp\b|\bftp\b|\btelnet\b", "remote shell client"),
        ("payload", r"\$\([^)]*\)|`[^`]+`", "command substitution"),
    ),
    "ruby": (
        ("subprocess", r"%x\{", "percent-x shell"),
        ("subprocess", r"`[^`]+`", "backtick shell"),
        ("file_write", r"File\s*\.\s*(?:write|open|delete)\s*\(", "ruby file change"),
        ("file_write", r"FileUtils\s*\.", "FileUtils"),
        ("network", r"\b(?:Net::HTTP|TCPSocket|UDPSocket|open-uri|RestClient)\b", "ruby network"),
        ("payload", r"\bMarshal\s*\.\s*load\b", "unsafe deserialization"),
    ),
    "javascript": (
        ("subprocess", r"\bchild_process\b", "child_process"),
        ("subprocess", r"\bexecSync\s*\(|\bspawnSync\s*\(", "sync process execution"),
        ("file_write", r"\bfs\s*\.\s*(?:writeFile|appendFile|unlink|rm|mkdir|rename)", "fs write/delete"),
        (
            "network",
            r"\b(?:http|https|net|dgram)\s*\.\s*(?:request|get|connect|createSocket)",
            "node network",
        ),
    ),
    "go": (
        ("subprocess", r"\bexec\s*\.\s*Command\s*\(", "exec.Command"),
        ("file_write", r"\bos\s*\.\s*(?:Remove|WriteFile|Create|Chmod)\s*\(", "os file change"),
        ("network", r"\bhttp\s*\.\s*(?:Get|Post)\s*\(|\bnet\s*\.\s*(?:Dial|Listen)\s*\(", "go network"),
    ),
    "c": (
        ("subprocess", r"\b(?:system|popen|execv?e?|fork)\s*\(", "process execution"),
        ("file_write", r"\bfopen\s*\([^)]*\"[wa]", "fopen write"),
        ("network", r"\b(?:socket|connect|bind|listen)\s*\(", "socket call"),
        ("credentials", r"\bgetpwnam\b|\bgetpwuid\b", "passwd lookup"),
    ),
    "powershell": (
        ("subprocess", r"\bStart-Process\b|\bInvoke-Expression\b|\biex\b", "powershell execution"),
        ("download", r"\bDownloadString\b|\bDownloadFile\b", "download cradle"),
        ("file_write", r"\bSet-Content\b|\bOut-File\b|\bRemove-Item\b", "powershell file change"),
        ("credentials", r"\bGet-Credential\b|\bConvertTo-SecureString\b", "credential handling"),
    ),
    "lua": (
        ("subprocess", r"\bos\s*\.\s*execute\s*\(", "os.execute"),
        ("file_write", r"\bio\s*\.\s*open\s*\([^)]*[\"'][wa]", "io.open write"),
        ("network", r"\bsocket\s*\.", "lua socket"),
    ),
}
_LANGUAGE_PATTERNS["cpp"] = _LANGUAGE_PATTERNS["c"]

#: YAML keys that turn a declarative template into executable behaviour
_YAML_EXECUTABLE_KEYS: tuple[str, ...] = (
    "code",
    "javascript",
    "headless",
    "payloads",
    "attack",
)

#: template tags that make even a declarative template unsafe to run by default
_YAML_DANGEROUS_TAGS: frozenset[str] = frozenset(
    {
        "intrusive",
        "fuzzing",
        "fuzz",
        "brute-force",
        "bruteforce",
        "dos",
        "headless",
        "code",
        "javascript",
        "payload",
        "file",
        "exploit",
    }
)


@dataclass(slots=True)
class InspectionReport:
    """What static inspection saw. Empty lists mean "nothing matched", not "safe"."""

    language: str = ""
    dangerous_calls: list[str] = field(default_factory=list)
    network_destinations: list[str] = field(default_factory=list)
    file_writes: list[str] = field(default_factory=list)
    subprocess_calls: list[str] = field(default_factory=list)
    eval_calls: list[str] = field(default_factory=list)
    downloads: list[str] = field(default_factory=list)
    credentials_touched: list[str] = field(default_factory=list)
    privilege_escalation_hints: list[str] = field(default_factory=list)
    #: KAMKATZ extensions used by the trust classifier
    persistence_hints: list[str] = field(default_factory=list)
    destructive_operations: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    risk_score: int = 0

    @property
    def has_code_indicators(self) -> bool:
        return bool(
            self.subprocess_calls
            or self.eval_calls
            or self.downloads
            or self.credentials_touched
            or self.persistence_hints
            or self.destructive_operations
            or self.privilege_escalation_hints
            or self.file_writes
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "language": self.language,
            "dangerous_calls": list(self.dangerous_calls),
            "network_destinations": list(self.network_destinations),
            "file_writes": list(self.file_writes),
            "subprocess_calls": list(self.subprocess_calls),
            "eval_calls": list(self.eval_calls),
            "downloads": list(self.downloads),
            "credentials_touched": list(self.credentials_touched),
            "privilege_escalation_hints": list(self.privilege_escalation_hints),
            "persistence_hints": list(self.persistence_hints),
            "destructive_operations": list(self.destructive_operations),
            "notes": list(self.notes),
            "risk_score": self.risk_score,
        }


# ------------------------------------------------------------------- language
def language_for_path(path: str | Path) -> str:
    """Language from the file name alone, without reading the file."""
    suffix = Path(path).suffix.lower()
    if suffix in _BINARY_SUFFIXES:
        return "binary"
    return _EXTENSION_LANGUAGES.get(suffix, "unknown")


def language_for_source(path: str | Path, source: str) -> str:
    """Language from the file name, falling back to the shebang line."""
    language = language_for_path(path)
    if language != "unknown":
        return language
    first_line = source.splitlines()[0] if source else ""
    if first_line.startswith("#!"):
        lowered = first_line.lower()
        for needle, name in _SHEBANG_LANGUAGES:
            if needle in lowered:
                return name
    if "\x00" in source[:4096]:
        return "binary"
    return "text"


# ---------------------------------------------------------------- inspection
def inspect_source(source: str, language: str = "", filename: str = "") -> InspectionReport:
    """Inspect source text. Parses and matches only; never imports or runs it."""
    if len(source) > MAX_INSPECT_BYTES:
        source = source[:MAX_INSPECT_BYTES]
    language = (language or "unknown").lower()
    report = InspectionReport(language=language)
    if language == "python":
        _inspect_python(source, filename, report)
        _scan_text(source, language, report)
    elif language == "yaml":
        _inspect_yaml(source, report)
    elif language in DATA_LANGUAGES:
        report.notes.append("data file: inspected structurally, never executed")
    else:
        _scan_text(source, language, report)
    _finalize(report)
    return report


def inspect_file(path: str | Path) -> InspectionReport:
    """Read (bounded) and inspect one file. The file is never imported."""
    file_path = Path(path)
    data = file_path.read_bytes()[:MAX_INSPECT_BYTES]
    source = data.decode("utf-8", "replace")
    language = language_for_source(file_path, source)
    return inspect_source(source, language, filename=str(file_path))


# --------------------------------------------------------------------- python
def _inspect_python(source: str, filename: str, report: InspectionReport) -> None:
    try:
        tree = ast.parse(source, filename=filename or "<poc>")
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        line = getattr(exc, "lineno", None)
        where = f" (line {line})" if line else ""
        report.notes.append(f"python parse failed: {type(exc).__name__}{where}")
        return

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            _inspect_python_call(node, report)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            # strings often hide the real shell command; scan their text
            _scan_text(node.value, "shell", report)


def _inspect_python_call(call: ast.Call, report: InspectionReport) -> None:
    name = _dotted_name(call.func)
    if not name:
        return
    canonical = name.removeprefix("builtins.")
    if canonical in {
        "subprocess.run",
        "subprocess.call",
        "subprocess.Popen",
        "subprocess.check_call",
        "subprocess.check_output",
        "os.system",
        "os.popen",
        "os.spawnl",
        "os.spawnv",
        "pty.spawn",
    } or canonical.startswith(("os.exec", "os.spawn", "asyncio.create_subprocess")):
        _add(report.subprocess_calls, f"{canonical}()")
    if canonical in {"eval", "exec", "compile", "__import__", "importlib.import_module"}:
        _add(report.eval_calls, f"{canonical}()")
    if canonical.endswith(".write_text") or canonical.endswith(".write_bytes"):
        _add(report.file_writes, f"{canonical}()")
    if canonical in {
        "os.remove",
        "os.unlink",
        "os.rmdir",
        "os.removedirs",
        "os.rename",
        "shutil.rmtree",
        "shutil.move",
    }:
        _add(report.file_writes, f"{canonical}()")
    if canonical == "shutil.rmtree":
        _add(report.destructive_operations, "shutil.rmtree()")
    if canonical in {"os.chmod", "os.chown", "os.setuid", "os.setgid", "os.seteuid"}:
        _add(report.privilege_escalation_hints, f"{canonical}()")
    if canonical in {"pickle.loads", "marshal.loads", "yaml.load", "ctypes.CDLL"}:
        _add(report.dangerous_calls, f"{canonical}()")
    if canonical.startswith(
        (
            "requests.",
            "httpx.",
            "urllib.request.",
            "socket.",
            "ftplib.",
            "paramiko.",
            "telnetlib.",
            "smtplib.",
        )
    ):
        _add(report.dangerous_calls, f"{canonical}()")
    if canonical == "open":
        mode = _open_mode(call)
        if mode and any(flag in mode for flag in "wax+"):
            _add(report.file_writes, f"open(mode={mode!r})")
        for arg in call.args[:1]:
            _add_path_credentials(arg, report)
    for keyword in call.keywords:
        if keyword.arg == "shell" and isinstance(keyword.value, ast.Constant) and keyword.value.value:
            _add(report.subprocess_calls, f"{canonical}(shell=True)")
    for arg in (*call.args, *(kw.value for kw in call.keywords)):
        _add_path_credentials(arg, report)


def _add_path_credentials(node: ast.AST, report: InspectionReport) -> None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        value = node.value
        if value.startswith(("/etc/passwd", "/etc/shadow")) or "/.ssh/" in value:
            _add(report.credentials_touched, value[:120])


def _open_mode(call: ast.Call) -> str:
    if len(call.args) >= 2 and isinstance(call.args[1], ast.Constant):
        value = call.args[1].value
        if isinstance(value, str):
            return value
    for keyword in call.keywords:
        if keyword.arg == "mode" and isinstance(keyword.value, ast.Constant):
            value = keyword.value.value
            if isinstance(value, str):
                return value
    return ""


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        base = _dotted_name(node.func)
        return f"{base}()" if base else ""
    return ""


# ------------------------------------------------------------------ text scan
def _scan_text(source: str, language: str, report: InspectionReport) -> None:
    patterns = _COMMON_PATTERNS + _LANGUAGE_PATTERNS.get(language, ())
    for category, pattern, label in patterns:
        matches = re.findall(pattern, source, re.I | re.M)
        if not matches:
            continue
        if category == "network":
            _add(report.dangerous_calls, label)
        elif category == "subprocess":
            _add(report.subprocess_calls, label)
        elif category == "eval":
            _add(report.eval_calls, label)
        elif category == "file_write":
            _add(report.file_writes, label)
        elif category == "download":
            _add(report.downloads, label)
        elif category == "credentials":
            _add(report.credentials_touched, label)
        elif category == "privilege":
            _add(report.privilege_escalation_hints, label)
        elif category == "persistence":
            _add(report.persistence_hints, label)
        elif category == "destructive":
            _add(report.destructive_operations, label)
        else:
            _add(report.dangerous_calls, label)

    for url in _URL_RE.findall(source):
        _add(report.network_destinations, url.rstrip(".,;"))
    for candidate in _IPV4_RE.findall(source):
        host = candidate.split(":")[0]
        if all(0 <= int(octet) <= 255 for octet in host.split(".")):
            _add(report.network_destinations, candidate)
    for host, port in _HOST_PORT_RE.findall(source):
        if host.lower() in {"http", "https", "ftp", "ws", "wss"}:
            continue
        _add(report.network_destinations, f"{host}:{port}")


# ------------------------------------------------------------------------ yaml
def _inspect_yaml(source: str, report: InspectionReport) -> None:
    """Structural inspection of a YAML template. Parses data; never executes it."""
    import yaml

    try:
        data = yaml.safe_load(source)
    except (yaml.YAMLError, RecursionError, MemoryError) as exc:
        report.notes.append(f"yaml parse failed: {type(exc).__name__}")
        return
    if not isinstance(data, dict):
        report.notes.append("yaml document is not a mapping")
        return
    for key in _YAML_EXECUTABLE_KEYS:
        if data.get(key):
            _add(report.dangerous_calls, f"executable template block: {key}")
            if key in {"code", "javascript", "payloads"}:
                _add(report.subprocess_calls, f"template {key} block")
    info = data.get("info") if isinstance(data.get("info"), dict) else {}
    tags = info.get("tags", "")
    tag_list = (
        [t.strip().lower() for t in tags.split(",")]
        if isinstance(tags, str)
        else [str(t).strip().lower() for t in (tags or [])]
    )
    for tag in tag_list:
        if tag in _YAML_DANGEROUS_TAGS:
            _add(report.dangerous_calls, f"template tag: {tag}")
    requests = data.get("http") or data.get("requests") or []
    if isinstance(requests, list):
        for request in requests:
            if isinstance(request, dict) and request.get("raw"):
                _scan_text("\n".join(str(r) for r in request["raw"]), "shell", report)
    # a template's paths point at the target, but placeholders are not destinations
    for url in _URL_RE.findall(source):
        _add(report.network_destinations, url.rstrip(".,;"))


# -------------------------------------------------------------------- scoring
#: contribution of each indicator category to the heuristic risk score
_RISK_WEIGHTS: tuple[tuple[str, int], ...] = (
    ("destructive_operations", 25),
    ("persistence_hints", 20),
    ("credentials_touched", 20),
    ("eval_calls", 15),
    ("subprocess_calls", 15),
    ("privilege_escalation_hints", 15),
    ("downloads", 10),
    ("file_writes", 10),
    ("network_destinations", 8),
    ("dangerous_calls", 8),
)


def _finalize(report: InspectionReport) -> None:
    score = 0
    for attribute, weight in _RISK_WEIGHTS:
        if getattr(report, attribute):
            score += weight
    report.risk_score = min(100, score)


def _add(target: list[str], value: str) -> None:
    """Append one unique finding, bounded."""
    value = value.strip()
    if value and value not in target and len(target) < MAX_FINDINGS:
        target.append(value)
