"""Steps 1, 4 and 6: Hound (commit 83ce761) reviews each case with Gemma 4 31B on Ollama Cloud.

    PYTHONHASHSEED=0 python -s -P run_hound.py [--graph reduced|default|new_reduced] [--navigation | --reference2]
                                               [--case ID] [--max-usd USD]

For each case: the filtered snapshot of the buggy commit (checked against its SHA-256), Hound's graphs, one
focused review of ten steps and Hound's finalizer.
- Step 1: `--graph reduced` (2 graphs x 1 iteration), the reference review, and with `--navigation` the
  review with the three read-only scout actions of `navigation.py`. Both reviews share the case's graphs.
- Step 4: `--graph new_reduced`, the same on the 107 new cases, plus `--reference2`, a second reference review
  on the same graphs that measured the run-to-run noise.
- Step 6: `--graph default` (Hound's 5 graphs x 3 iterations) and the reference review.
Results go to `results/<graph>/`, and `results/<graph>/<review>_outputs.json` holds the confirmed hypotheses
in data/outputs' shape for score.py. A rerun skips what finished and reruns an interrupted part under a new
attempt number. Every value that reaches the model or steers Hound is the one that ran. Labels are never read.
"""
import argparse
import copy
import functools
import hashlib
import importlib
import importlib.metadata
import importlib.util
import json
import os
import random
import re
import shutil
import sys
import tarfile
import tempfile
import urllib.request
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from pathlib import Path
from types import ModuleType
from unittest.mock import patch

# Importing rich draws once from the global `random`; it happens here, before any graph seed, as it did in
# most of the runs (`draw_after_seed` below lists the graph builds where it happened after the seed).
import rich.console  # noqa: F401

sys.dont_write_bytecode = True  # never write __pycache__ into Hound's folder
KIT_FOLDER = Path(__file__).resolve().parent
sys.path.insert(0, str(KIT_FOLDER))  # `python -P` leaves the script's folder off the path
from navigation import (  # noqa: E402
    SCHEMA_INSTRUCTIONS,
    NavigationActions,
    NavigationFault,
    add_navigation_section,
    attach_navigation_actions,
    is_scout_decision_prompt,
)
from ollama_client import (  # noqa: E402,F401  (shortlist.py imports ask_model and Spending from here too)
    MODEL,
    TIMEOUT_SECONDS,
    PromptTooLarge,
    RunStop,
    Spending,
    ask_model,
    read_json,
    save_json,
)

RESULTS = KIT_FOLDER / "results"

# Hound at commit 83ce761 (https://github.com/scabench-org/hound), never edited: the files it runs and their SHA-256.
HOUND_ROOT = Path(os.environ.get("HOUND_DIR", KIT_FOLDER / "hound"))
HOUND_SOURCES = {
    "analysis/agent_core.py": "6ac619ed8af6dfcbbc095437f057f02028b73289231aacd80d217e03a934c067",
    "analysis/cards.py": "2940e5ba332b20a3ce4bea1d738a715399a5eb4a8d3bc053f895372a62a6a34a",
    "analysis/concurrent_knowledge.py": "e113dbb4fdab277667e09c3988c84bc8916770d771ca8f4139a092b9d8544909",
    "analysis/coverage_index.py": "7e54599662ed54680adbcfd06dd21a02e6cede367a1d67da3370a1a768da1439",
    "analysis/graph_builder.py": "c546bda92503bcd0c17313cb54771e53780740b6cb2b6ac4afa6ecf8a8e5b10f",
    "analysis/hypothesis_dedup.py": "ac7e49957c28544802bb44ef585238afc7d3338749274cc59c3234cac19ffe26",
    "analysis/parsing.py": "2440656f57c997471d6d7994f41a311c331c4da26f9b17d75a7aeae09510c93e",
    "analysis/path_utils.py": "37bacf474fa000a105aa77515a66bb18f9639ea9e1eea81a252d826660728b61",
    "analysis/strategist.py": "063591045be3f56f8db2fcac3c40500fdfcb3d119fdc80c611825848bf24cc07",
    "commands/finalize.py": "3f53142f7e8384a75243faedd82cd47c5bb89437b148069895683a0b1df7f09f",
    "ingest/manifest.py": "1d47f1eedcf18dab86617a3b94e80b64b768bef2b80d5445c1c23badf17c5696",
    "llm/token_tracker.py": "dad00e617de7a3a5d68c7844112a0443cae8e712f43bbab0a46e827ca2a85814",
    "llm/tokenization.py": "c36676589d18c5b70e6903ffea13491667dcba446e634727caeababd61a09748",
    "utils/json_utils.py": "2ba992057c9958cf902914739570db3996114284315c17c59c4e1a7060d2bc25",
}
HOUND_PACKAGES = ("analysis", "ingest", "llm", "commands", "utils")
# pydantic writes the JSON Schema text of every structured request, rich draws from `random` on import, and
# Python's version sets the order of Hound's sets.
PYTHON_VERSION = (3, 13)
LIBRARY_VERSIONS = {"pydantic": "2.14.4", "rich": "15.0.0"}

# ---- Hound's configuration -----------------------------------------------------------------------
INVESTIGATION_STEPS = 10
FINALIZER_THRESHOLD = 0.5
OUTPUT_FIELDS = ("title", "description", "details", "reasoning", "confidence", "file")
GRAPH_SEED_PREFIX = "thesis-2026-12-08"
# One entry per run, also its folder under results/. `cases_root` appears in Hound's graph-discovery prompt.
# `draw_after_seed`: the graph builds that opened a new process, which imported rich, and rich drew once from
# `random` right after the graph seed (found by replay).
GRAPH_BUDGETS = {
    "reduced": {"cases": "cwebench_cases.json", "max_graphs": 2, "iterations": 1,
                "cases_root": Path("/Volumes/hcases"), "draw_after_seed": {"c578b497d2c", "c92daef499d"}},
    "default": {"cases": "cwebench_cases.json", "max_graphs": 5, "iterations": 3, "cases_root": Path("/Volumes/hcwe"),
                "draw_after_seed": {"c0facff9d79", "c125565a22c", "c43f0ebf880", "c485e645127", "c50b48fb945",
                                    "c609be08b8f", "c73d01018b2", "c789c42bcc9", "cb5d3e69c22"}},
    "new_reduced": {"cases": "new_cases.json", "max_graphs": 2, "iterations": 1,
                    "cases_root": Path("/Volumes/hfresh"), "draw_after_seed": {"ce1984d7f56"}},
}
PROFILE_SETTINGS = {"provider": "ollama-cloud", "model": MODEL, "max_context": 131072}
HOUND_SETTINGS = {
    "models": {"graph": dict(PROFILE_SETTINGS), "agent": dict(PROFILE_SETTINGS), "scout": dict(PROFILE_SETTINGS),
               "strategist": dict(PROFILE_SETTINGS), "guidance": dict(PROFILE_SETTINGS),
               "finalize": dict(PROFILE_SETTINGS), "qa": dict(PROFILE_SETTINGS)},
    "context": {"max_tokens": 131072, "compression_threshold": 0.75, "keep_recent_actions": 5},
    "timeouts": {"request_seconds": TIMEOUT_SECONDS},
    "retries": {"max_attempts": 1},
    "strategist_two_pass_review": False,
    "file_extensions": [],
}
REVIEW_MISSION = ("Perform a defensive static security review of this repository. "
                  "Navigate the graphs and source, trace relevant relationships, "
                  "and record evidence and uncertainty. Do not execute repository code.")
# Hound asks for these client profiles; "agent" and "guidance" are other names of "scout" and "strategist".
PROFILES = ("graph", "scout", "strategist", "finalize")
PROFILE_ALIASES = {"agent": "scout", "guidance": "strategist"}

# ---- what our client adds to Hound's requests and replies ---------------------------------------------
EMPTY_REPLY_REPAIR_INSTRUCTIONS = "\nReturn the final textual JSON answer in message content. Do not issue a tool call."
# Word for word as the study's client said it: Hound may carry an error's text into later prompts.
EMPTY_REPLY_ERROR = "El servicio devolvió contenido vacío tras la recuperación común."
DECISION_FIELDS = ("action", "reasoning", "parameters")

# ---- the snapshot filter (the study's common filter of 19 November 2026) --------------------------------
REMOVED_ANYWHERE = {".git", ".github", ".gitlab", ".circleci", ".buildkite", ".idea", ".vscode", ".settings",
                    ".cursor", ".mvn", ".gradle", "node_modules", "bower_components"}
REMOVED_OUTSIDE_SOURCE = {"docs", "doc", "documentation", "site", "javadoc", "target", "advisories"}
REMOVED_FILE_NAMES = {".gitignore", ".gitattributes", ".gitmodules", ".mailmap", ".git-blame-ignore-revs",
                      ".travis.yml", ".gitlab-ci.yml", "jenkinsfile", "appveyor.yml", "azure-pipelines.yml",
                      "codecov.yml", ".codecov.yml", ".coveralls.yml", ".cursorrules", ".clinerules",
                      ".windsurfrules", "agents.md", "claude.md", "copilot-instructions.md"}
DOCUMENT_STEMS = {"readme", "changelog", "changes", "history", "news", "release-notes", "releasenotes",
                  "release_notes", "contributing", "security", "authors", "maintainers", "code_of_conduct"}
DOCUMENT_SUFFIXES = {".md", ".markdown", ".rst", ".adoc", ".asciidoc"}
REMOVED_SUFFIXES = {".patch", ".diff", ".orig", ".rej", ".class", ".jar", ".war", ".ear"}
TEST_PATH_MARKERS = ("/src/test/", "/test/", "/tests/")
TEST_FILE_SUFFIXES = ("Test.java", "Tests.java", "IT.java")
MAX_EXTRACTED_BYTES = 8 * 1024 ** 3


# ==== snapshots ===================================================================================

def is_test_path(path: str) -> bool:
    """Tell whether a repository path belongs to tests rather than to the product code."""
    is_in_test_folder = any(marker in "/" + path for marker in TEST_PATH_MARKERS)
    return is_in_test_folder or path.endswith(TEST_FILE_SUFFIXES)


def is_removed(relative_path: str) -> bool:
    """Tell whether the filter removes a file: history, CI, IDE, tests, documentation or build output."""
    parts = relative_path.split("/")
    name = parts[-1].lower()
    folders = parts[:-1]
    for index, folder in enumerate(folders):
        if folder in REMOVED_ANYWHERE:
            return True
        if folder.lower() in REMOVED_OUTSIDE_SOURCE and "src" not in folders[:index]:
            return True
    if is_test_path(relative_path) or name in REMOVED_FILE_NAMES:
        return True
    suffix = Path(name).suffix
    if suffix in DOCUMENT_SUFFIXES or suffix in REMOVED_SUFFIXES:
        return True
    return Path(name).stem in DOCUMENT_STEMS and suffix in {"", ".txt"}


def download_and_extract(case: dict, folder: Path) -> Path:
    """Download GitHub's tarball of the buggy commit into `folder`, extract it, and return its top folder."""
    archive = folder / "source.tar.gz"
    url = case["repository"].replace("https://github.com/", "https://codeload.github.com/")
    request = urllib.request.Request(f"{url}/tar.gz/{case['buggy_commit']}", headers={"User-Agent": "thesis-kit"})
    with urllib.request.urlopen(request, timeout=300) as response, archive.open("wb") as output:
        shutil.copyfileobj(response, output)
    with tarfile.open(archive, "r:gz") as tar:
        if sum(member.size for member in tar.getmembers()) > MAX_EXTRACTED_BYTES:
            raise ValueError("Archive expands beyond the limit")
        tar.extractall(folder / "raw", filter="data")
    top_folders = [entry for entry in (folder / "raw").iterdir() if entry.is_dir()]
    if len(top_folders) != 1:
        raise ValueError("Expected one top folder in the archive")
    return top_folders[0]


def prepare_snapshot(case: dict, case_folder: Path) -> None:
    """Keep the filtered snapshot of one case at `<case_folder>/snapshot` (once), with its file list."""
    if (case_folder / "preparation.json").exists():
        return
    case_folder.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=case_folder) as work_folder:
        source_root = download_and_extract(case, Path(work_folder))
        kept_files = []
        for path in sorted(source_root.rglob("*")):
            if path.is_symlink() or not path.is_file():
                continue
            relative_path = path.relative_to(source_root).as_posix()
            if not is_removed(relative_path):
                (case_folder / "snapshot" / relative_path).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, case_folder / "snapshot" / relative_path)
                kept_files.append(relative_path)
    save_json(case_folder / "preparation.json", {"slug": case["slug"], "kept_files": kept_files})


def snapshot_files(case_folder: Path) -> list[str]:
    """Return the snapshot's files as recorded at preparation, after checking nothing was added or removed."""
    recorded = sorted(read_json(case_folder / "preparation.json")["kept_files"])
    present = []
    for path in (case_folder / "snapshot").rglob("*"):
        if path.is_file() or path.is_symlink():
            present.append(path.relative_to(case_folder / "snapshot").as_posix())
    if sorted(present) != recorded:  # an extra .DS_Store would reach list_files
        raise RunStop(f"The snapshot of {case_folder.name} differs from its recorded file list")
    return recorded


def snapshot_digest(snapshot: Path, files: list[str]) -> str:
    """Return the SHA-256 of the sorted lines 'path NUL file SHA-256', the digest each case records."""
    lines = []
    for file in sorted(files):
        lines.append(f"{file}\0{hashlib.sha256((snapshot / file).read_bytes()).hexdigest()}\n")
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()


# ==== Hound's model client ============================================================================

def strip_code_fences(content: str) -> str:
    """Remove a Markdown code fence the way Hound's scout does before reading its decision."""
    text = content.strip()
    if text.startswith("```json"):
        text = text[7:]
    if text.startswith("```"):
        text = text[3:]
    if text.endswith("```"):
        text = text[:-3]
    return text.strip()


def is_clean_decision(data) -> bool:
    """Tell whether a parsed reply is a valid Hound `AgentDecision`: only its fields, with their types."""
    if not isinstance(data, dict) or not set(data) <= set(DECISION_FIELDS):
        return False
    has_text_fields = isinstance(data.get("action"), str) and isinstance(data.get("reasoning"), str)
    return has_text_fields and (data.get("parameters") is None or isinstance(data.get("parameters"), dict))


def first_json_object(text: str) -> dict | None:
    """Return the first JSON object of a reply (code fences removed, text around it ignored), or None."""
    cleaned = strip_code_fences(text)
    start = cleaned.find("{")
    if start < 0:
        return None
    try:
        data, _ = json.JSONDecoder().raw_decode(cleaned, start)
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def repaired_decision(content: str) -> str:
    """Return a scout decision Hound reads cleanly: other fields move into `parameters`, a missing reasoning
    becomes "" and text around the JSON is dropped. A clean reply, or one without an action, stays as it is.

    Hound's `AgentDecision` forbids extra fields; its fallback would then load nodes or end the investigation.
    """
    try:
        if is_clean_decision(json.loads(strip_code_fences(content))):
            return content
    except json.JSONDecodeError:
        pass
    data = first_json_object(content)
    if data is None or not isinstance(data.get("action"), str):
        return content
    parameters = data.get("parameters")
    if not isinstance(parameters, dict):
        parameters = {}
    for key in sorted(data):
        if key not in DECISION_FIELDS:
            parameters.setdefault(key, data[key])
    reasoning = data.get("reasoning")
    if not isinstance(reasoning, str):
        reasoning = ""
    repaired = {"action": data["action"], "reasoning": reasoning, "parameters": parameters}
    return json.dumps(repaired, ensure_ascii=False)


class ModelSession:
    """The model as one graph build or review sees it; `arm` is None for a graph build."""

    def __init__(self, arm: str | None, calls_folder: Path, spending: Spending):
        self.arm = arm
        self.calls_folder = calls_folder
        self.spending = spending
        self.refused_prompts = 0
        self.failed_calls = 0

    def calls(self) -> int:
        """Return how many requests were sent."""
        return len(list(self.calls_folder.glob("*.json")))

    def request(self, profile: str, system: str, user: str, schema_name: str) -> str:
        """Send one of Hound's requests and return the reply text; a scout decision comes back repaired.

        In the navigation arm the scout's decision prompt also lists the three navigation actions.
        """
        if (profile == "graph") != (self.arm is None):
            raise RunStop(f"Profile {profile} does not belong to this stage")
        is_decision = is_scout_decision_prompt(system)
        if self.arm == "navigation" and is_decision:
            system = add_navigation_section(system)
        try:
            reply, _usage = ask_model(system, user, self.calls_folder, self.spending, profile, schema_name)
        except PromptTooLarge:
            self.refused_prompts += 1
            raise
        if is_decision:
            return repaired_decision(reply)
        return reply


def json_reply(text: str):
    """Parse a reply as JSON, first removing a surrounding Markdown code fence."""
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.split("\n", 1)[1].rsplit("```", 1)[0].strip()
    return json.loads(cleaned)


class ModelClient:
    """Hound's view of the model under one profile: `parse` for structured replies, `raw` for text."""

    provider_name = "ollama-cloud"  # Hound counts tokens with this name and `model`

    def __init__(self, session: ModelSession, profile: str):
        self.session = session
        self.model = MODEL
        self.profile = profile

    def parse(self, *, system, user, schema, **kwargs):
        """Ask for JSON matching a pydantic `schema` and return the validated object."""
        try:
            schema_text = json.dumps(schema.model_json_schema(), ensure_ascii=False, separators=(",", ":"))
            system_with_schema = system + SCHEMA_INSTRUCTIONS + schema_text
            reply = self.session.request(self.profile, system_with_schema, user, schema.__name__)
            return schema.model_validate(json_reply(reply))
        except Exception:
            self.session.failed_calls += 1
            raise

    def raw(self, *, system, user, **kwargs):
        """Ask for free text; an empty reply is asked for once more with a repair instruction."""
        try:
            reply = self.session.request(self.profile, system, user, "raw")
            if not reply.strip():
                repair_system = system + EMPTY_REPLY_REPAIR_INSTRUCTIONS
                reply = self.session.request(self.profile, repair_system, user, "raw_empty_repair")
            if not reply.strip():
                raise RuntimeError(EMPTY_REPLY_ERROR)
            return reply
        except Exception:
            self.session.failed_calls += 1
            raise


class HoundClients:
    """Stands in for Hound's `LLMClient` and `UnifiedLLMClient` classes (not used): our client per profile."""

    def __init__(self, session: ModelSession):
        self.session = session

    def __call__(self, cfg=None, profile="scout", debug_logger=None, **kwargs):
        profile = PROFILE_ALIASES.get(profile, profile)
        if profile not in PROFILES:  # Hound's deduplication asks for "lightweight" first, then falls back
            raise ValueError(f"Unsupported client profile: {profile}")
        return ModelClient(self.session, profile)


# ==== Hound =======================================================================================

def check_hound_files() -> None:
    """Refuse to run unless every Hound file the kit uses is byte for byte the pinned one."""
    for relative_path, expected_hash in HOUND_SOURCES.items():
        path = HOUND_ROOT / relative_path
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != expected_hash:
            raise SystemExit(f"{relative_path} is missing in HOUND_DIR or is not Hound 83ce761's file")


@contextmanager
def load_hound(session: ModelSession):
    """Make Hound's packages importable by name, with our model client, for one run; then forget them all.

    Hound's modules are imported inside the block, when each step needs them, as in the study.
    """
    check_hound_files()
    for name in HOUND_PACKAGES:
        package = ModuleType(name)
        package.__path__ = [str(HOUND_ROOT / name)]
        sys.modules[name] = package
    for module_name, class_name in (("llm.client", "LLMClient"), ("llm.unified_client", "UnifiedLLMClient")):
        client_module = ModuleType(module_name)
        setattr(client_module, class_name, HoundClients(session))
        sys.modules[module_name] = client_module
    try:
        yield
    finally:  # the next run starts from fresh module state
        for module_name in list(sys.modules):
            if module_name.split(".")[0] in HOUND_PACKAGES:
                del sys.modules[module_name]


@contextmanager
def hound_output(workdir: Path):
    """Send everything Hound prints to `workdir/native.stdout`."""
    with (workdir / "native.stdout").open("w") as log, redirect_stdout(log), redirect_stderr(log):
        yield


def graph_is_usable(events: list[dict], result: dict, session: ModelSession, workdir: Path) -> bool:
    """Tell whether a graph build can be reviewed: Hound reported no problem, or its only problems were updates
    whose first answer was unusable but whose retry worked."""
    printed_lines = (workdir / "native.stdout").read_text().splitlines()
    has_warnings = any("[!]" in line or "ERROR:" in line for line in printed_lines)
    if session.refused_prompts or has_warnings:
        return False
    messages = [str(event.get("message", "")) for event in events]
    first_tries_failed = sum(1 for message in messages if message.startswith("Failed to get update"))
    retries_failed = sum(1 for message in messages if message.startswith("Retry failed"))
    has_nodes = bool(result.get("total_nodes"))
    had_failures = bool(result.get("had_failures"))
    errors = session.failed_calls + int(had_failures) + int(not has_nodes)
    for event in events:
        if isinstance(event.get("result"), dict) and event["result"].get("status") == "error":
            errors += 1
    is_recovered = retries_failed == 0 and errors == first_tries_failed and has_nodes and not had_failures
    return errors == 0 or is_recovered


def build_graph(case: dict, snapshot: Path, workdir: Path, session: ModelSession, graph: str) -> dict:
    """Build the case's graphs with Hound at the chosen budget, with a fixed sampling seed; return the outcome."""
    budget = GRAPH_BUDGETS[graph]
    workdir.mkdir(parents=True)
    settings = copy.deepcopy(HOUND_SETTINGS)
    events = []
    result = {}
    crashed = False
    random.seed(f"{GRAPH_SEED_PREFIX}/{case['slug']}")  # Hound samples graph cards with the unseeded `random`
    if case["case_id"] in budget["draw_after_seed"]:
        random.getrandbits(32)  # the draw rich's import made after this seed in the study's process
    with hound_output(workdir), load_hound(session):
        try:
            manifest_module = importlib.import_module("ingest.manifest")
            builder_module = importlib.import_module("analysis.graph_builder")
            manifest = manifest_module.RepositoryManifest(str(snapshot), settings)
            cards, _files = manifest.walk_repository()
            manifest.save_manifest(workdir / "manifest")
            if not cards:
                raise ValueError("No code cards ingested")
            result = builder_module.GraphBuilder(settings).build(
                workdir / "manifest", workdir / "graphs", max_iterations=budget["iterations"],
                max_graphs=budget["max_graphs"], refine_existing=False, progress_callback=events.append)
            save_json(workdir / "graphs" / "knowledge_graphs.json", result)  # keeps had_failures on disk
        except Exception as error:
            print(f"Graph build failed: {type(error).__name__}: {error}", file=sys.stderr)
            crashed = True
    usable = not crashed and graph_is_usable(events, result, session, workdir)
    return {"status": "completed" if usable else "failed"}


def copy_graph(graph_workdir: Path, workdir: Path, snapshot: Path) -> None:
    """Copy the built graphs and manifest into the review's folder and point every path at the copies."""
    shutil.copytree(graph_workdir / "graphs", workdir / "graphs")
    shutil.copytree(graph_workdir / "manifest", workdir / "manifest")
    manifest = read_json(workdir / "manifest" / "manifest.json")
    manifest["repo_path"] = str(snapshot)
    save_json(workdir / "manifest" / "manifest.json", manifest)
    metadata = read_json(workdir / "graphs" / "knowledge_graphs.json")
    metadata["manifest"] = manifest
    rebased_graphs = {}
    for graph_name, graph_path in metadata["graphs"].items():
        rebased_graphs[graph_name] = str(workdir / "graphs" / Path(graph_path).name)
    metadata["graphs"] = rebased_graphs
    metadata["card_store_path"] = str(workdir / "graphs" / "card_store.json")
    save_json(workdir / "graphs" / "knowledge_graphs.json", metadata)


def focused_goal(case: dict) -> str:
    """Return Hound's review mission plus the case's weakness class (never its location)."""
    return f"{REVIEW_MISSION} Focus on {case['cwe_id']}: {case['cwe_name']}."


def run_review(case: dict, arm: str, snapshot: Path, files: list[str], graph_workdir: Path, workdir: Path,
               session: ModelSession) -> dict:
    """Run one investigation of the goal (10 steps) on a copy of the graphs, then Hound's finalizer.

    The goal is also the agent's mission, so deep_think shows it as Hound's "GLOBAL MISSION". An ordinary
    failure inside Hound ends the review early, and the review still counts.
    """
    workdir.mkdir(parents=True)
    agent = None
    error = None
    goal = focused_goal(case)
    settings = copy.deepcopy(HOUND_SETTINGS)  # one object for the agent and the finalizer
    with hound_output(workdir):
        try:
            copy_graph(graph_workdir, workdir, snapshot)
            with load_hound(session):
                agent_module = importlib.import_module("analysis.agent_core")
                agent = agent_module.AutonomousAgent(workdir / "graphs" / "knowledge_graphs.json",
                                                     workdir / "manifest", "native", config=settings)
                agent.mission = goal
                if arm == "navigation":
                    attach_navigation_actions(agent, NavigationActions(snapshot, files))
                agent.investigate(goal, max_iterations=INVESTIGATION_STEPS)
                agent.coverage_index.record_investigation(None, list(agent.loaded_data["nodes"]), "done")
                run_finalizer(workdir, snapshot, files, settings)
        except Exception as hound_error:
            error = f"{type(hound_error).__name__}: {hound_error}"
            print(error, file=sys.stderr)
    steps = len(agent.action_log) if agent is not None else 0
    return {"status": "failed" if error else "completed", "error": error, "steps": steps}


# ---- Hound's finalizer -----------------------------------------------------------------------------

def hypothesis_text(hypothesis: dict) -> str:
    """Return the title, description, details and reasoning of a hypothesis, one per line."""
    texts = []
    for field in ("title", "description", "details", "reasoning"):
        if hypothesis.get(field):
            texts.append(hypothesis[field])
    return "\n".join(texts)


def ordered_source_files(hypothesis: dict, files: list[str]) -> list[str]:
    """Return the snapshot files the hypothesis text names (in order of appearance), then the rest of its
    `source_files` sorted by path.

    Hound's finalizer re-reads only the first 10, and Hound builds the list from a set, so its order would
    change with the hash seed. A word names a file by its full path, or by a file name unique in the snapshot.
    """
    snapshot = set(files)
    paths_by_name = {}
    for path in files:
        paths_by_name.setdefault(path.rsplit("/", 1)[-1], []).append(path)
    ordered = []
    for word_match in re.finditer(r"[\w./-]+", hypothesis_text(hypothesis)):
        word = word_match.group().rstrip(".")  # a sentence can end right after a file name
        path = word if word in snapshot else None
        same_name = paths_by_name.get(word.rsplit("/", 1)[-1], [])
        if path is None and len(same_name) == 1:
            path = same_name[0]
        if path is not None and path not in ordered:
            ordered.append(path)
    properties = hypothesis.get("properties") or {}
    for path in sorted(set(properties.get("source_files") or [])):
        if path in snapshot and path not in ordered:
            ordered.append(path)
    return ordered


class SnapshotOnlyOpen:
    """Stands in for `open` in Hound's finalize module: only the snapshot's files and the run's own two files."""

    def __init__(self, allowed_paths: set):
        self.allowed_paths = allowed_paths

    def __call__(self, file, *args, **kwargs):
        if Path(file).resolve() not in self.allowed_paths:
            raise PermissionError("Path is outside this snapshot")
        return open(file, *args, **kwargs)


def project_module(workdir: Path) -> ModuleType:
    """Return a stand-in `commands.project` (not vendored) whose only project is the review's folder."""

    class ProjectManager:
        def get_project(self, name):
            return {"path": str(workdir)}

    module = ModuleType("commands.project")
    module.ProjectManager = ProjectManager
    return module


def run_finalizer(workdir: Path, snapshot: Path, files: list[str], settings: dict) -> None:
    """Run Hound's `finalize` command once (threshold 0.5) on the review's hypotheses; it may open only the
    snapshot's files."""
    store = read_json(workdir / "hypotheses.json")
    for hypothesis in store.get("hypotheses", {}).values():
        properties = hypothesis.setdefault("properties", {})
        properties["source_files"] = ordered_source_files(hypothesis, files)
    save_json(workdir / "hypotheses.json", store)
    with patch.dict(sys.modules, {"commands.project": project_module(workdir)}), \
            tempfile.TemporaryDirectory(prefix="hound-finalize-") as config_folder:
        finalize_module = importlib.import_module("commands.finalize")
        config_path = Path(config_folder) / "config.yaml"  # JSON is YAML; finalize reads it next to __file__
        save_json(config_path, settings)
        allowed = {config_path.resolve(), (workdir / "manifest" / "manifest.json").resolve()}
        for file in files:
            allowed.add((snapshot / file).resolve())
        with patch.object(finalize_module, "__file__", str(Path(config_folder) / "commands" / "finalize.py")), \
                patch.object(finalize_module, "open", SnapshotOnlyOpen(allowed), create=True):
            try:
                finalize_module.finalize.callback(project_name="native", threshold=FINALIZER_THRESHOLD,
                                                  include_below_threshold=False, debug=False, platform=None,
                                                  model=None)
            except SystemExit as exit_request:  # Hound exits 0 when nothing is left to review
                if exit_request.code not in (None, 0):
                    raise RuntimeError(f"Hound's finalizer exited {exit_request.code}") from exit_request


# ==== running the cases =============================================================================

def read_outcomes(results: Path) -> list[dict]:
    """Return the outcome lines written so far, one per graph build or review attempt."""
    path = results / "outcomes.jsonl"
    if not path.exists():
        return []
    outcomes = []
    for line in path.read_text().splitlines():
        if line.strip():
            outcomes.append(json.loads(line))
    return outcomes


def closing_outcome(results: Path, case_id: str, part: str) -> dict | None:
    """Return the line that closed a part of a case ("graph", "reference" or "navigation"), or None."""
    for outcome in read_outcomes(results):
        if outcome["case_id"] == case_id and outcome["part"] == part and outcome["final"]:
            return outcome
    return None


def run_part(case: dict, part: str, results: Path, spending: Spending, work) -> dict:
    """Run a graph build or a review under a new attempt name and append its outcome line; stops re-raise."""
    attempt = 1
    while (results / case["case_id"] / f"{case['case_id']}-{part}-a{attempt}").exists():
        attempt += 1
    job = f"{case['case_id']}-{part}-a{attempt}"
    arm = None if part == "graph" else part
    session = ModelSession(arm, results / case["case_id"] / "requests" / job, spending)
    outcome = {"case_id": case["case_id"], "part": part, "job": job, "status": "interrupted", "final": False}
    try:
        outcome.update(work(results / case["case_id"] / job, session))
        outcome["final"] = part == "graph" or session.calls() > 0  # a review that never called the model reruns
    except NavigationFault as fault:
        outcome.update(status="navigation_fault", error=str(fault)[:500], final=True)
    finally:
        outcome.update(calls=session.calls(), refused_prompts=session.refused_prompts)
        with (results / "outcomes.jsonl").open("a", encoding="utf-8") as outcomes:
            outcomes.write(json.dumps(outcome, ensure_ascii=False) + "\n")
        print(json.dumps({"job": job, "status": outcome["status"], "calls": outcome["calls"]}), flush=True)
    return outcome


def run_case(case: dict, graph: str, arm: str, cases_root: Path, spending: Spending) -> None:
    """Prepare the snapshot and check it is the study's, build the graphs once, then run the review once
    (no review after an unusable graph)."""
    results = RESULTS / graph
    results.mkdir(parents=True, exist_ok=True)
    case_folder = cases_root / case["case_id"]
    prepare_snapshot(case, case_folder)
    snapshot = (case_folder / "snapshot").resolve()
    files = snapshot_files(case_folder)
    if snapshot_digest(snapshot, files) != case["snapshot_sha256"]:
        raise RunStop(f"The snapshot of {case['case_id']} is not the study's (file contents differ)")
    graph_outcome = closing_outcome(results, case["case_id"], "graph")
    if graph_outcome is None:
        build = functools.partial(build_graph, case, snapshot, graph=graph)
        graph_outcome = run_part(case, "graph", results, spending, build)
    if graph_outcome["status"] != "completed" or closing_outcome(results, case["case_id"], arm) is not None:
        return
    graph_workdir = results / case["case_id"] / graph_outcome["job"]
    review = functools.partial(run_review, case, arm, snapshot, files, graph_workdir)
    run_part(case, arm, results, spending, review)


def write_outputs(results: Path, arm: str) -> None:
    """Write {case_id: confirmed hypotheses} of every finished review in data/outputs' shape, ordered by the
    finalizer's confidence with Hound's store order breaking ties, as the study's scoring ordered them."""
    outputs = {}
    for outcome in read_outcomes(results):
        if outcome["part"] != arm or not outcome["final"] or "steps" not in outcome:
            continue
        store_path = results / outcome["case_id"] / outcome["job"] / "hypotheses.json"
        store = read_json(store_path) if store_path.exists() else {}  # a review that wrote no hypothesis
        confirmed = []
        for hypothesis in store.get("hypotheses", {}).values():
            if hypothesis.get("status") == "confirmed":
                confirmed.append(hypothesis)
        confirmed.sort(key=finalizer_confidence_first)
        kept_hypotheses = []
        for hypothesis in confirmed:
            kept = {}
            for field in OUTPUT_FIELDS:
                if field in hypothesis:
                    kept[field] = hypothesis[field]
            kept_hypotheses.append(kept)
        outputs[outcome["case_id"]] = kept_hypotheses
    save_json(results / f"{arm}_outputs.json", outputs)


def finalizer_confidence_first(hypothesis: dict) -> float:
    """Sort key: higher confidence first (a stable sort keeps Hound's order among equals)."""
    return -float(hypothesis.get("confidence") or 0)


def check_interpreter() -> None:
    """Refuse to run unless Python starts as in the study (PYTHONHASHSEED=0, -s, -P, no PYTHONPATH) with the
    study's Python and library versions, and without the tokenizer libraries."""
    if sys.flags.hash_randomization != 0:  # only PYTHONHASHSEED=0 turns it off
        raise SystemExit("Start Python with PYTHONHASHSEED=0 (Hound iterates over sets)")
    if not sys.flags.no_user_site or not sys.flags.safe_path or "PYTHONPATH" in os.environ:
        raise SystemExit("Start Python with -s and -P, and without PYTHONPATH")
    if sys.version_info[:2] != PYTHON_VERSION:
        raise SystemExit(f"Use Python {PYTHON_VERSION[0]}.{PYTHON_VERSION[1]}, as the study did")
    for library, version in LIBRARY_VERSIONS.items():
        if importlib.metadata.version(library) != version:
            raise SystemExit(f"Install {library}=={version}, as the study did")
    for library in ("tiktoken", "anthropic"):  # Hound would count tokens differently and compress history earlier
        if importlib.util.find_spec(library) is not None:
            raise SystemExit(f"Uninstall {library}: the study ran without it")


def selected_cases(graph: str, case_id: str | None) -> list[dict]:
    """Return every case of the run in the fixed order, or the one named by id or slug."""
    cases_file = KIT_FOLDER / "data" / GRAPH_BUDGETS[graph]["cases"]
    cases = read_json(cases_file)
    if case_id is None:
        return cases
    for case in cases:
        if case_id in (case["case_id"], case["slug"]):
            return [case]
    raise SystemExit(f"No case {case_id!r} in {cases_file.name}")


def main() -> None:
    """Parse the command line and run the chosen condition on the chosen cases."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--graph", choices=sorted(GRAPH_BUDGETS), default="reduced",
                        help="reduced: 2 graphs x 1 iteration (step 1); default: Hound's 5 x 3 (step 6); "
                             "new_reduced: 2 x 1 on the new cases (step 4)")
    reviews = parser.add_mutually_exclusive_group()
    reviews.add_argument("--navigation", action="store_true", help="review with the three navigation actions")
    reviews.add_argument("--reference2", action="store_true", help="a second reference review (step 4's noise run)")
    parser.add_argument("--case", help="one case id or slug (default: all)")
    parser.add_argument("--max-usd", type=float, default=10.0, help="hard cap on total spending (default 10)")
    parser.add_argument("--cases-root", type=Path, default=None,
                        help="where snapshots live; it appears in Hound's prompt (default: the study's root)")
    options = parser.parse_args()
    check_interpreter()
    check_hound_files()
    arm = "reference"
    if options.navigation:
        arm = "navigation"
    if options.reference2:
        arm = "reference2"  # the reference arm again, saved apart
    cases_root = options.cases_root or GRAPH_BUDGETS[options.graph]["cases_root"]
    spending = Spending(RESULTS / "spending.json", options.max_usd)
    for case in selected_cases(options.graph, options.case):
        try:
            run_case(case, options.graph, arm, cases_root, spending)
        except RunStop as stop:
            raise SystemExit(f"Stopped: {stop}") from stop
    write_outputs(RESULTS / options.graph, arm)


if __name__ == "__main__":
    main()
