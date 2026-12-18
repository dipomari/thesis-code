"""Step 4: the 107 new cases, built from GitHub security advisories, and where each fix lies.

The rule was fixed before any model call. Reviewed Maven advisories with CWE-22, CWE-78, CWE-79 or CWE-94 that
have a CVE, are not withdrawn and whose CVE is not one of CWE-Bench-Java's; exactly one GitHub commit link in
the references, in the advisory's own repository; the commit has one parent (the vulnerable version) and
modifies 1 to 5 Java files that are not tests, all already present in the parent, with at most 400 changed
lines in them; the repository is at most 500 MB; the case's CWE is the first of the four the advisory lists.
One case per repository (the smallest order hash). Cases are ordered by sha256("fresh-2026-12-10:" + GHSA id)
and prepared in that order until 120 are ready, or all of them.

A fix location is the innermost method of the vulnerable file that holds a deleted or changed line (for an
added line, both lines around it); a file whose changes all fall outside methods is a file-level location.

    PYTHONHASHSEED=0 python -s -P build_new_cases.py --cwe-bench-java-projects project_info.csv \
        --downloads downloads --cases-root cases --out results/new_cases

GitHub data is read with `gh api` and cached in --downloads (advisories_pages.json, commits/, repos/); the
download of 10 December 2026 gives the thesis's 107 cases. Writes new_cases.json and new_labels.json.
"""
import argparse
import csv
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

KIT_FOLDER = Path(__file__).resolve().parent
sys.path.insert(0, str(KIT_FOLDER))  # `python -P` leaves the script's folder off the path
from ollama_client import read_json, save_json  # noqa: E402
from run_hound import prepare_snapshot, snapshot_digest, snapshot_files  # noqa: E402

ADVISORIES_QUERY = "/advisories?ecosystem=maven&cwes=22,78,79,94&type=reviewed&per_page=100"
CWE_NAMES = {
    "CWE-022": "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
    "CWE-078": "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
    "CWE-079": "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    "CWE-094": "Improper Control of Generation of Code ('Code Injection')",
}
TARGET_CWES = ("CWE-22", "CWE-78", "CWE-79", "CWE-94")
COMMIT_URL = re.compile(r"^https://github\.com/([^/]+)/([^/]+)/commit/([0-9a-f]{7,40})/?$")
TEST_PATH = re.compile(r"(^|/)(src/test|test|tests|testing|it)/|Test\w*\.java$|\w+Tests?\.java$|IT\.java$")
MAX_JAVA_FILES = 5
MAX_CHANGED_LINES = 400
MAX_COMMIT_FILES = 300
MAX_REPOSITORY_KB = 500_000
ORDER_SEED = "fresh-2026-12-10:"
CASE_ID_SEED = "thesis-2026-12-08"
MAX_CASES = 120
CVE_ID = re.compile(rb"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
GHSA_ID = re.compile(rb"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}", re.IGNORECASE)


# ==== GitHub, cached ==============================================================================

def github(path: str, cache: Path):
    """Return a GitHub API response (None for 404/422), from the cache when it is there."""
    if cache.exists():
        return read_json(cache)
    result = subprocess.run(["gh", "api", path], capture_output=True, text=True)
    if result.returncode != 0 and not ("404" in result.stderr or "422" in result.stderr):
        raise SystemExit(f"gh api {path}: {result.stderr.strip()[:300]}")
    data = json.loads(result.stdout) if result.returncode == 0 else None
    save_json(cache, data)
    return data


def advisories(downloads: Path) -> list[dict]:
    """Return every advisory of the paginated download; gh writes one JSON array per page, back to back."""
    pages_file = downloads / "advisories_pages.json"
    if not pages_file.exists():
        command = ["gh", "api", "--paginate", ADVISORIES_QUERY]
        pages = subprocess.run(command, capture_output=True, text=True, check=True)
        pages_file.parent.mkdir(parents=True, exist_ok=True)
        pages_file.write_text(pages.stdout, encoding="utf-8")
    text = pages_file.read_text(encoding="utf-8")
    decoder = json.JSONDecoder()
    found = []
    position = 0
    while text[position:].strip():
        while text[position].isspace():
            position += 1
        page, position = decoder.raw_decode(text, position)
        found.extend(page)
    return found


# ==== the selection rule ==========================================================================

def candidate_of(advisory: dict, cwe_bench_java_cves: set[str]) -> dict | None:
    """Return the advisory as a candidate when it passes the rules that need no commit, else None."""
    if not advisory.get("cve_id") or advisory.get("withdrawn_at") or advisory["cve_id"] in cwe_bench_java_cves:
        return None
    cwes = []
    for cwe in advisory.get("cwes") or []:
        if cwe["cwe_id"] in TARGET_CWES:
            cwes.append(cwe["cwe_id"])
    source = (advisory.get("source_code_location") or "").rstrip("/")
    if not cwes or not source.startswith("https://github.com/"):
        return None
    owner, repository = source.removeprefix("https://github.com/").split("/")[:2]
    commits = set()
    for reference in advisory.get("references") or []:
        link = COMMIT_URL.match(reference.strip())
        if link:
            commits.add((link.group(1).lower(), link.group(2).lower(), link.group(3)))
    if len(commits) != 1:
        return None
    commit_owner, commit_repository, sha = commits.pop()
    if (commit_owner, commit_repository) != (owner.lower(), repository.lower()):
        return None
    return {"ghsa_id": advisory["ghsa_id"], "cve_id": advisory["cve_id"], "cwe_id": "CWE-" + cwes[0][4:].zfill(3),
            "owner": owner, "repository": repository, "fix_commit": sha,
            "order": hashlib.sha256((ORDER_SEED + advisory["ghsa_id"]).encode()).hexdigest()}


def java_changes(commit: dict) -> list[dict] | None:
    """Return the commit's changes to non-test .java files, or None when one is not a modification with a patch."""
    changes = []
    for changed in commit.get("files") or []:
        if not changed["filename"].endswith(".java") or TEST_PATH.search(changed["filename"]):
            continue
        if changed["status"] != "modified" or "patch" not in changed:
            return None
        changes.append({"file": changed["filename"], "patch": changed["patch"], "changed_lines": changed["changes"]})
    return changes


def breaks_a_rule(commit: dict | None, repository: dict | None) -> bool:
    """Tell whether the fix commit or its repository breaks a rule of the selection."""
    if not commit or not repository or len(commit.get("parents") or []) != 1:
        return True
    if repository["size"] > MAX_REPOSITORY_KB or len(commit.get("files") or []) >= MAX_COMMIT_FILES:
        return True
    changes = java_changes(commit)
    if changes is None or not 1 <= len(changes) <= MAX_JAVA_FILES:
        return True
    changed_lines = 0
    for change in changes:
        changed_lines += change["changed_lines"]
    return changed_lines > MAX_CHANGED_LINES


def by_order_hash(candidate: dict) -> str:
    return candidate["order"]


def eligible_cases(downloads: Path, cwe_bench_java_cves: set[str]) -> list[dict]:
    """Return the cases that pass every rule, one per repository, in order-hash order."""
    candidates = []
    for advisory in advisories(downloads):
        candidate = candidate_of(advisory, cwe_bench_java_cves)
        if candidate is not None:
            candidates.append(candidate)
    cases = []
    used_repositories = set()
    for candidate in sorted(candidates, key=by_order_hash):
        owner, name = candidate["owner"], candidate["repository"]
        commit = github(f"/repos/{owner}/{name}/commits/{candidate['fix_commit']}",
                        downloads / "commits" / f"{candidate['ghsa_id']}.json")
        repository = github(f"/repos/{owner}/{name}", downloads / "repos" / f"{owner}__{name}.json")
        if breaks_a_rule(commit, repository) or repository["full_name"].lower() in used_repositories:
            continue
        used_repositories.add(repository["full_name"].lower())
        owner, name = repository["full_name"].split("/")
        buggy_commit = commit["parents"][0]["sha"]
        slug = f"{owner}__{name}_{candidate['cve_id']}_{buggy_commit[:7]}"
        case_id = "c" + hashlib.sha256(f"{CASE_ID_SEED}\0{slug}".encode()).hexdigest()[:10]
        cases.append({"case_id": case_id, "slug": slug, "repository": f"https://github.com/{owner}/{name}",
                      "buggy_commit": buggy_commit, "cwe_id": candidate["cwe_id"],
                      "cwe_name": CWE_NAMES[candidate["cwe_id"]], "ghsa_id": candidate["ghsa_id"],
                      "cve_id": candidate["cve_id"], "fix_commit": commit["sha"], "changes": java_changes(commit)})
    return cases


def is_ready(case: dict, case_folder: Path, files: list[str]) -> bool:
    """Tell whether a prepared case can run: every fix file survived the filter and no file names its CVE or GHSA."""
    for change in case["changes"]:
        if change["file"] not in files:
            return False
    own_identifiers = {case["cve_id"].upper(), case["ghsa_id"].upper()}
    for file in files:
        data = (case_folder / "snapshot" / file).read_bytes()
        for identifier in CVE_ID.findall(data) + GHSA_ID.findall(data):
            if identifier.decode("ascii").upper() in own_identifiers:
                return False
    return True


# ==== Java declarations (the study's scanner: a name followed by "(" is a declaration, not a call) ===========

NON_CODE = re.compile(  # comments, text blocks, strings and character literals, in one left-to-right pass
    r"//[^\n]*"
    r"|/\*.*?\*/"
    r'|""".*?"""'
    r'|"(?:\\.|[^"\\\n])*"'
    r"|'(?:\\.|[^'\\\n])*'",
    re.DOTALL)
ANNOTATION_WITH_ARGUMENTS = re.compile(r"@[\w$.]+\s*\([^()]*\)")
ANNOTATION = re.compile(r"@[\w$.]+")
TYPE_ARGUMENTS = re.compile(r"<[^<>]*>")
FINAL = re.compile(r"(?<![\w$])final(?![\w$])")
PARAMETER = re.compile(r"(?P<type>[\w$]+(?:\s*\.\s*[\w$]+)*)(?P<type_brackets>(?:\s*\[\s*\])*)\s*(?P<varargs>\.\.\.)?"
                       r"\s*(?P<name>[\w$]+)?(?P<name_brackets>(?:\s*\[\s*\])*)")
EXPRESSION_KEYWORDS = frozenset(("return", "throw", "new", "else", "case", "yield", "assert", "do", "instanceof"))
MAX_DECLARATION_LINES = 30
AFTER_TYPE, AFTER_BOUNDARY, IN_EXPRESSION = "after_type", "after_boundary", "in_expression"


def blank_out(non_code: re.Match) -> str:
    return re.sub(r"[^\n]", " ", non_code.group())


def blank_non_code(java_text: str) -> str:
    """Return the text with comments, strings and character literals blanked out, keeping its length and lines."""
    return NON_CODE.sub(blank_out, java_text)


def remove_repeatedly(pattern: re.Pattern, text: str) -> str:
    previous_text = None
    while text != previous_text:
        previous_text = text
        text = pattern.sub(" ", text)
    return text


def parameter_types(parameter_list: str) -> tuple[str, ...] | None:
    """Return the simple types of a declared parameter list, or None when it is not one (a call's arguments)."""
    text = ANNOTATION.sub(" ", remove_repeatedly(ANNOTATION_WITH_ARGUMENTS, parameter_list))
    text = remove_repeatedly(TYPE_ARGUMENTS, FINAL.sub(" ", text))
    if not text.strip():
        return ()
    types = []
    for parameter_text in text.split(","):
        parameter = PARAMETER.fullmatch(parameter_text.strip())
        if parameter is None or parameter.group("name") is None:
            return None
        brackets = parameter.group("type_brackets") + parameter.group("name_brackets")
        simple_type = parameter.group("type").split(".")[-1].strip() + "[]" * brackets.count("[")
        if parameter.group("varargs"):
            simple_type += "..."
        types.append(simple_type)
    return tuple(types)


def closing_parenthesis(code: str, opening: int, search_end: int) -> int | None:
    depth = 0
    for index in range(opening, search_end):
        if code[index] == "(":
            depth += 1
        elif code[index] == ")":
            depth -= 1
            if depth == 0:
                return index
    return None


def end_of_lines(code: str, start: int, line_count: int) -> int:
    """Return the index just past line_count lines, counting from the line that holds start."""
    end = start
    for _ in range(line_count):
        newline = code.find("\n", end)
        if newline < 0:
            return len(code)
        end = newline + 1
    return end


def is_identifier_character(character: str) -> bool:
    return character.isalnum() or character in "_$"


def previous_code_index(code: str, position: int) -> int:
    index = position - 1
    while index >= 0 and code[index].isspace():
        index -= 1
    return index


def kind_after_word(code: str, last_index: int) -> str:
    """Tell what a name after the word ending at last_index is: called after `return` or `new`, else declared."""
    start = last_index
    while start > 0 and is_identifier_character(code[start - 1]):
        start -= 1
    return IN_EXPRESSION if code[start:last_index + 1] in EXPRESSION_KEYWORDS else AFTER_TYPE


def kind_after_type_arguments(code: str, closing: int) -> str:
    """Tell what a name after ">" is: declared after a generic type, called after `.<T>` or a comparison."""
    depth = 0
    for index in range(closing, -1, -1):
        character = code[index]
        if character == ">":
            depth += 1
        elif character == "<":
            depth -= 1
            if depth == 0:
                before = previous_code_index(code, index)
                if before < 0:
                    return AFTER_TYPE
                if code[before] == ".":
                    return IN_EXPRESSION
                if is_identifier_character(code[before]):
                    return kind_after_word(code, before)
                return AFTER_TYPE
        elif not (is_identifier_character(character) or character.isspace() or character in ".,?&[]@"):
            return IN_EXPRESSION
    return IN_EXPRESSION


def preceding_kind(code: str, name_start: int) -> str:
    """Tell what comes before a name: a type or modifier, a member boundary, or part of an expression."""
    index = previous_code_index(code, name_start)
    if index < 0 or code[index] in "{};)":
        return AFTER_BOUNDARY
    if code[index] == "]":
        return AFTER_TYPE
    if code[index] == ">":
        return kind_after_type_arguments(code, index)
    if is_identifier_character(code[index]):
        return kind_after_word(code, index)
    return IN_EXPRESSION


def ends_declaration(code: str, after_parameters: int, kind: str) -> bool:
    """Tell whether a body, `throws` or (after a type) `;` follows the parameter list."""
    index = after_parameters
    while index < len(code) and code[index].isspace():
        index += 1
    after_throws = index + len("throws")
    declares_exceptions = code.startswith("throws", index) and not (
        after_throws < len(code) and is_identifier_character(code[after_throws]))
    if kind == AFTER_TYPE:
        return code.startswith("{", index) or declares_exceptions or code.startswith(";", index)
    return code.startswith("{", index) or declares_exceptions  # a constructor always has a body


def declared_parameter_types(code: str, name: re.Match) -> tuple[str, ...] | None:
    """Return the parameter types when the matched name is declared there, or None when it is called."""
    kind = preceding_kind(code, name.start())
    if kind == IN_EXPRESSION:
        return None
    opening = name.end() - 1
    closing = closing_parenthesis(code, opening, end_of_lines(code, name.start(), MAX_DECLARATION_LINES))
    if closing is None or not ends_declaration(code, closing + 1, kind):
        return None
    return parameter_types(code[opening + 1:closing])


# ==== fix locations ===============================================================================

HUNK_HEADER = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
NAME_BEFORE_PARENTHESIS = re.compile(r"(?<![\w$])([A-Za-z_$][\w$]*)\s*\(")
TYPE_DECLARATION = re.compile(r"(?<![\w$])(?:class|interface|enum|record)\s+([A-Za-z_$][\w$]*)")
CONTROL_WORDS = frozenset(("if", "for", "while", "switch", "catch", "synchronized", "try", "else", "do", "return",
                           "new", "throw", "super", "this", "assert", "yield", "case"))


def line_of(code: str, index: int) -> int:
    return code.count("\n", 0, index) + 1


def matching_brace(code: str, opening: int) -> int | None:
    depth = 0
    for index in range(opening, len(code)):
        if code[index] == "{":
            depth += 1
        elif code[index] == "}":
            depth -= 1
            if depth == 0:
                return index
    return None


def method_spans(code: str) -> list[dict]:
    """Return every method or constructor with a body: name, parameter types, first and last line."""
    spans = []
    for name in NAME_BEFORE_PARENTHESIS.finditer(code):
        if name.group(1) in CONTROL_WORDS:
            continue
        types = declared_parameter_types(code, name)
        if types is None:
            continue
        closing = closing_parenthesis(code, name.end() - 1, end_of_lines(code, name.start(), MAX_DECLARATION_LINES))
        brace = code.find("{", closing + 1)
        semicolon = code.find(";", closing + 1)
        if brace < 0 or 0 <= semicolon < brace:
            continue
        end = matching_brace(code, brace)
        if end is not None:
            spans.append({"name": name.group(1), "types": types, "first": line_of(code, name.start()),
                          "last": line_of(code, end)})
    return spans


def type_spans(code: str) -> list[dict]:
    """Return every class, interface, enum or record with its first and last line."""
    spans = []
    for declaration in TYPE_DECLARATION.finditer(code):
        brace = code.find("{", declaration.end())
        end = matching_brace(code, brace) if brace >= 0 else None
        if end is not None:
            spans.append({"name": declaration.group(1), "first": line_of(code, declaration.start()),
                          "last": line_of(code, end)})
    return spans


def span_length(span: dict) -> int:
    return span["last"] - span["first"]


def innermost(spans: list[dict], lines: tuple[int, ...]) -> dict | None:
    """Return the smallest span holding every given line (the first one on a tie), or None."""
    holding = []
    for span in spans:
        if all(span["first"] <= line <= span["last"] for line in lines):
            holding.append(span)
    return min(holding, key=span_length, default=None)


def changed_points(patch: str) -> list[tuple[int, ...]]:
    """Return the old-file lines each change touches: (line,) for a deleted line, (before, after) for an insertion."""
    points = []
    old_line = 0
    for line in patch.split("\n"):
        header = HUNK_HEADER.match(line)
        if header:
            old_line = int(header.group(1))
        elif line.startswith("-"):
            points.append((old_line,))
            old_line += 1
        elif line.startswith("+"):
            points.append((max(old_line - 1, 1), old_line))
        elif line.startswith(" ") or line == "":
            old_line += 1
    return points


def file_locations(file: str, java_text: str, patch: str) -> list[dict]:
    """Return the fix locations of one file: one per method touched (by name and signature), or one file-level."""
    code = blank_non_code(java_text)
    methods = method_spans(code)
    types = type_spans(code)
    found = {}
    for point in changed_points(patch):
        method = innermost(methods, point)
        if method is None:
            continue
        owner = innermost(types, (method["first"],))
        signature = f"{method['name']}({', '.join(method['types'])})"
        found[(method["name"], signature)] = {"file": file, "class": owner["name"] if owner else Path(file).stem,
                                              "method": method["name"]}
    if not found:
        return [{"file": file, "class": Path(file).stem, "method": ""}]
    return list(found.values())


# ==== the command =================================================================================

def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--cwe-bench-java-projects", type=Path, required=True,
                        help="CWE-Bench-Java's data/project_info.csv (its CVEs are excluded)")
    parser.add_argument("--downloads", type=Path, default=Path("downloads"), help="cache of GitHub API replies")
    parser.add_argument("--cases-root", type=Path, default=Path("cases"), help="where snapshots are prepared")
    parser.add_argument("--out", type=Path, default=Path("results") / "new_cases")
    arguments = parser.parse_args()
    with arguments.cwe_bench_java_projects.open(newline="", encoding="utf-8") as table:
        cwe_bench_java_cves = {row["cve_id"] for row in csv.DictReader(table)}
    cases = []
    labels = {}
    for case in eligible_cases(arguments.downloads, cwe_bench_java_cves):
        if len(cases) == MAX_CASES:
            break
        case_folder = arguments.cases_root / case["case_id"]
        prepare_snapshot(case, case_folder)
        files = snapshot_files(case_folder)
        if not is_ready(case, case_folder, files):
            continue
        locations = []
        for change in case.pop("changes"):
            java_text = (case_folder / "snapshot" / change["file"]).read_bytes().decode("utf-8", errors="replace")
            locations.extend(file_locations(change["file"], java_text, change["patch"]))
        case["snapshot_sha256"] = snapshot_digest(case_folder / "snapshot", files)
        cases.append(case)
        labels[case["case_id"]] = {"fix_locations": locations, "added_methods": []}
        print(f"{case['case_id']} {case['slug']}: {len(locations)} fix locations", flush=True)
    save_json(arguments.out / "new_cases.json", cases)
    save_json(arguments.out / "new_labels.json", labels)


if __name__ == "__main__":
    main()
