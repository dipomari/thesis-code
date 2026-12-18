"""Steps 4 and 7: the shortlist condition.

For each case, ten files of the vulnerable snapshot are chosen by a fixed rule that never reads the labels:
the five files with the most distinct sink/source pattern families (then the most matching lines), then the
largest files by lines; ties go by path. Each file gets one strategist request with the whole file. Every
hypothesis with a confidence of at least 0.5 gets one request to Hound's finalizer prompt with that file, and
is confirmed when the verdict is "confirmed". No graph, no scout.

The strategist prompt is copied from one request Hound's strategist sent in the follow-up navigation review
(system prompt, which carries that review's ClassName.methodName( naming rule and Hound's JSON schema, and the
output instructions, in prompts/), with the file as the only code read and no existing hypotheses. The
finalizer prompt is Hound's commands/finalize.py prompt with the analysed file as its source code.

    PYTHONHASHSEED=0 python -s -P shortlist.py --cases data/new_cases.json --results results/new_shortlist
    PYTHONHASHSEED=0 python -s -P shortlist.py --cases data/new_cases.json --fixed-code \
        --results results/new_shortlist_fixed_code
    PYTHONHASHSEED=0 python -s -P shortlist.py --cases data/cwebench_cases.json --results results/cwebench_shortlist
"""
import argparse
import functools
import hashlib
import json
import re
import sys
from pathlib import Path

KIT_FOLDER = Path(__file__).resolve().parent
sys.path.insert(0, str(KIT_FOLDER))  # `python -P` leaves the script's folder off the path
from navigation import cut_line, source_lines  # noqa: E402
from ollama_client import PromptTooLarge, RunStop, Spending, ask_model, read_json, save_json  # noqa: E402
from run_hound import focused_goal, json_reply, prepare_snapshot, snapshot_digest, snapshot_files  # noqa: E402

# One regex per sink/source family, written before any fix file was seen, the same for every weakness class.
SINK_SOURCE_PATTERNS = {
    "file_io": r"\bnew\s+(File|FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile)\s*\(",
    "nio_paths": r"\b(Paths\.get|Path\.of|Files\.(newInputStream|newOutputStream|copy|move|write|readAllBytes|"
                 r"readString|delete|createDirectories|newBufferedReader|newBufferedWriter|walk|list))\s*\(|\.resolve\s*\(",
    "archive": r"\b(ZipEntry|ZipInputStream|ZipFile|JarEntry|JarInputStream|TarArchiveEntry|ArchiveEntry|"
               r"getNextEntry)\b",
    "path_strings": r"\.\./|getCanonicalPath|normalize\s*\(\)|getAbsolutePath",
    "resource_load": r"\b(getResource|getResourceAsStream|getRealPath|ServletContext)\b",
    "exec": r"\bRuntime\.getRuntime\(\)\.exec|\.exec\s*\(|\bProcessBuilder\b|\bCommandLine\b",
    "http_source": r"\b(HttpServletRequest|getParameter|getParameterValues|getHeader|getQueryString|getPathInfo|"
                   r"getRequestURI|getInputStream|getCookies|@RequestParam|@PathVariable|@RequestBody|@QueryParam|"
                   r"@PathParam|@FormParam|MultipartFile|getPart)\b",
    "http_sink": r"\b(HttpServletResponse|getWriter|getOutputStream|sendRedirect|setHeader|addHeader|PrintWriter)\b",
    "html_output": r"(innerHTML|<script|\.write\s*\(|\.print(ln)?\s*\(\s*\"<|escapeHtml|StringEscapeUtils|Encode\.for)",
    "script_engine": r"\b(ScriptEngine|ScriptEngineManager|Nashorn|GroovyShell|Rhino|Context\.evaluateString|"
                     r"eval\s*\()",
    "expression_lang": r"\b(SpelExpressionParser|ExpressionParser|parseExpression|StandardEvaluationContext|Ognl|"
                       r"OgnlUtil|ValueStack|ELProcessor|ExpressionFactory|createValueExpression|MVEL|JexlEngine|JXPath)\b",
    "template": r"\b(Velocity|VelocityEngine|freemarker|Template\b|TemplateEngine|Mustache|Thymeleaf|evaluate\s*\()",
    "reflection": r"\b(Class\.forName|getMethod|getDeclaredMethod|\.invoke\s*\(|newInstance|URLClassLoader|loadClass|"
                  r"defineClass|setAccessible)\b",
    "deserialization": r"\b(ObjectInputStream|readObject|XMLDecoder|XStream|enableDefaultTyping|activateDefaultTyping|"
                       r"@JsonTypeInfo|Yaml\s*\(|new\s+Yaml|SnakeYAML|Hessian|Kryo|readUnshared|JSON\.parseObject|"
                       r"autoType)\b",
    "xml": r"\b(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|SAXReader|SAXBuilder|"
           r"XMLReader|Unmarshaller|SchemaFactory|setFeature)\b",
    "network": r"\b(new\s+URL\s*\(|openConnection|openStream|HttpClient|URLConnection|new\s+Socket\s*\()",
    "ldap_jndi": r"\b(InitialContext|InitialDirContext|DirContext|lookup\s*\(|LdapContext|search\s*\(.*Filter)",
    "sql": r"\b(createStatement|executeQuery|executeUpdate|prepareStatement|createQuery|createNativeQuery)\b|"
           r"\"\s*(SELECT|INSERT|UPDATE|DELETE)\s",
    "auth": r"\b(checkPermission|hasPermission|isAuthorized|@PreAuthorize|@RolesAllowed|isUserInRole|"
            r"Jenkins\.ADMINISTER|checkAccess|authenticate)\b",
}
PATTERN_FAMILIES = [re.compile(pattern) for pattern in SINK_SOURCE_PATTERNS.values()]
TEST_PATH = re.compile(r"(^|/)(src/test|test|tests|testing|it|examples?|samples?|demo)/|Test\w*\.java$|"
                       r"\w+Tests?\.java$|\w+IT\.java$", re.IGNORECASE)
MAX_FILE_BYTES = 150_000
FILES_BY_PATTERNS = 5
SHORTLIST_SIZE = 10
FINALIZER_THRESHOLD = 0.5

PROMPT_SHA256 = {  # the prompt files must stay byte for byte as they ran
    "strategist_system.txt": "7ae28fecb693d3274202e4de5ac14f16c1518eb52ea5ca6fb741fc42cc32382f",
    "strategist_instructions.txt": "6871b05b95f768f7f551ae4e4c413f1ba35971089b63d73ee24de70a48f69837",
    "finalizer_task.txt": "4529266aa11c0a799c262aec6067f4e286692729427703b4b25686e34511f41c",
}
FINALIZER_SYSTEM = "You are a security expert. Respond only with valid JSON."
NO_EXISTING_HYPOTHESES = "=== EXISTING HYPOTHESES (DO NOT DUPLICATE!) ===\nNone"


def read_prompt(name: str) -> str:
    """Return a prompt file of prompts/, after checking it is the text that ran."""
    data = (KIT_FOLDER / "prompts" / name).read_bytes()
    if hashlib.sha256(data).hexdigest() != PROMPT_SHA256[name]:
        raise SystemExit(f"prompts/{name} differs from the prompt that ran")
    return data.decode("utf-8")


def read_source(path: Path) -> str:
    return path.read_bytes().decode("utf-8", errors="replace")


# ==== the shortlist ===============================================================================

def pattern_counts(file: str, text: str) -> dict:
    """Return a file's lines, how many pattern families match it, and how many lines match each family, summed."""
    lines = text.splitlines()
    families = 0
    sink_lines = 0
    for pattern in PATTERN_FAMILIES:
        matching_lines = 0
        for line in lines:
            if pattern.search(line):
                matching_lines += 1
        if matching_lines > 0:
            families += 1
        sink_lines += matching_lines
    return {"file": file, "lines": len(lines), "families": families, "sink_lines": sink_lines}


def candidate_files(snapshot: Path) -> list[dict]:
    """Return the pattern counts of every .java file of the snapshot that is not a test and has at most 150 kB."""
    candidates = []
    for path in sorted(snapshot.rglob("*.java")):
        file = path.relative_to(snapshot).as_posix()
        if TEST_PATH.search(file) or not path.is_file() or path.stat().st_size > MAX_FILE_BYTES:
            continue
        candidates.append(pattern_counts(file, read_source(path)))
    return candidates


def most_patterns_first(candidate: dict) -> tuple:
    return (-candidate["families"], -candidate["sink_lines"], candidate["file"])


def largest_first(candidate: dict) -> tuple:
    return (-candidate["lines"], candidate["file"])


def choose_shortlist(candidates: list[dict]) -> list[str]:
    """Return the five files with the most pattern families, then the largest files, ten files in all."""
    shortlist = []
    for candidate in sorted(candidates, key=most_patterns_first)[:FILES_BY_PATTERNS]:
        shortlist.append(candidate["file"])
    for candidate in sorted(candidates, key=largest_first):
        if len(shortlist) == SHORTLIST_SIZE:
            break
        if candidate["file"] not in shortlist:
            shortlist.append(candidate["file"])
    return shortlist


# ==== the strategist ==============================================================================

def file_block(file: str, text: str) -> str:
    """Return a whole file the way the read_file action shows it: a header, then numbered lines."""
    lines = source_lines(text)
    shown = [cut_line(f"File {file} (lines 1-{len(lines)} of {len(lines)})")]
    for number, line in enumerate(lines, start=1):
        shown.append(cut_line(f"{number}: {line}"))
    return "\n".join(shown)


def strategist_prompt(case: dict, file: str, text: str) -> str:
    """Return the strategist's user prompt: the goal with the case's CWE, then the whole file as the code read."""
    goal = focused_goal(case)
    context = (f"=== INVESTIGATION GOAL ===\n{goal}\n\n"
               f"=== CODE READ FOR THIS INVESTIGATION ===\n{file_block(file, text)}\n\n"
               f"{NO_EXISTING_HYPOTHESES}\n")
    return (f"GLOBAL MISSION: {goal}\n\n"
            f"CONTEXT (includes === INVESTIGATION GOAL === and compressed history):\n{context}\n\n"
            + read_prompt("strategist_instructions.txt"))


def strategist_findings(reply: str) -> list[dict] | None:
    """Return the findings of a strategist reply, or None when the reply does not fit Hound's JSON schema."""
    try:
        data = json_reply(reply)
    except ValueError:
        return None
    if not isinstance(data, dict) or not isinstance(data.get("hypotheses", []), list):
        return None
    findings = data.get("hypotheses", [])
    for finding in findings:
        if not isinstance(finding, dict) or not isinstance(finding.get("title"), str):
            return None
    return findings


def confidence_value(value) -> float:
    """Return a finding's confidence as Hound's strategist converts it: numbers clipped to 0..1, else words."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return max(0.0, min(1.0, float(value)))
    text = str(value).lower()
    if "high" in text:
        return 0.9
    if "low" in text:
        return 0.4
    return 0.6


def hypothesis_from(finding: dict) -> dict:
    """Return a finding as Hound's strategist stores it (deep_think, JSON branch), plus its title and type."""
    node_ids = []
    for node in finding.get("node_ids") or []:
        if isinstance(node, str) and node.strip():
            node_ids.append(node)
    if not node_ids:
        signature = (finding.get("title") or "") + "|" + (finding.get("type") or "security_issue")
        node_ids = ["fallback_" + hashlib.md5(signature.encode()).hexdigest()[:10]]
    affected_code = []
    for code in finding.get("affected_code") or []:
        affected_code.append(str(code))
    details = (f"VULNERABILITY TYPE: {finding.get('type', 'security_issue')}\n"
               f"ROOT CAUSE: {finding.get('root_cause', '')}\n"
               f"ATTACK VECTOR: {finding.get('attack_vector', '')}\n"
               f"AFFECTED NODES: {', '.join(node_ids)}\n"
               f"AFFECTED CODE: {', '.join(affected_code)}\n"
               f"SEVERITY: {finding.get('severity', 'medium')}\n"
               f"REASONING: {finding.get('reasoning', '')}")
    return {"description": finding["title"], "details": details, "reasoning": finding.get("reasoning") or "",
            "title": finding["title"], "type": finding.get("type", "security_issue"),
            "severity": str(finding.get("severity") or "medium").lower(),
            "confidence": confidence_value(finding.get("confidence", "medium"))}


# ==== the finalizer ===============================================================================

def finalizer_prompt(hypothesis: dict, file: str, text: str) -> str:
    """Return Hound's final-review prompt (commands/finalize.py) for one hypothesis, with its file as source code."""
    return ("You are a security expert performing final review of a vulnerability hypothesis.\n\n"
            "=== HYPOTHESIS UNDER REVIEW ===\n"
            f"Title: {hypothesis['title']}\n"
            f"Type: {hypothesis['type']}\n"
            f"Severity: {hypothesis['severity']}\n"
            f"Confidence: {hypothesis['confidence']:.0%}\n"
            f"Description: {hypothesis['details']}\n\n"
            "=== SOURCE CODE ===\n"
            f"\n--- File: {file} ---\n{text}\n\n"
            + read_prompt("finalizer_task.txt"))


def finalizer_verdict(reply: str) -> dict:
    """Return the finalizer's verdict and confidence; an unreadable reply is "uncertain", as in Hound."""
    try:
        data = json_reply(reply)
    except ValueError:
        data = None
        first_object = re.search(r"\{.*\}", reply, re.DOTALL)
        if first_object:
            try:
                data = json.loads(first_object.group())
            except ValueError:
                data = None
    if not isinstance(data, dict):
        return {"verdict": "uncertain", "confidence": 0.5}
    confidence = data.get("confidence", 0.5)
    if not isinstance(confidence, (int, float)) or isinstance(confidence, bool):
        confidence = 0.5
    return {"verdict": str(data.get("verdict", "uncertain")), "confidence": float(confidence)}


# ==== one case ====================================================================================

def run_case(case: dict, snapshot: Path, ask) -> dict:
    """Return the case's record: the shortlist, every hypothesis with its file, status and verdict, and errors.

    `ask(system, user, profile=...)` sends one request and returns (reply text, usage), as run_hound.ask_model.
    """
    shortlist = choose_shortlist(candidate_files(snapshot))
    record = {"case_id": case["case_id"], "shortlist": shortlist, "hypotheses": [], "errors": []}
    for rank, file in enumerate(shortlist, start=1):
        text = read_source(snapshot / file)
        try:
            reply, _ = ask(read_prompt("strategist_system.txt"), strategist_prompt(case, file, text),
                           profile="strategist")
        except (PromptTooLarge, ValueError) as failure:  # ValueError: the reply was cut off
            record["errors"].append(f"s{rank}: {type(failure).__name__}")
            continue
        findings = strategist_findings(reply)
        if findings is None:
            record["errors"].append(f"s{rank}: parse_failure")
            continue
        for number, finding in enumerate(findings, start=1):
            hypothesis = hypothesis_from(finding)
            hypothesis.update(file=file, file_rank=rank, status="proposed")
            if hypothesis["confidence"] >= FINALIZER_THRESHOLD:
                try:
                    reply, _ = ask(FINALIZER_SYSTEM, finalizer_prompt(hypothesis, file, text), profile="finalize")
                except (PromptTooLarge, ValueError) as failure:
                    record["errors"].append(f"fs{rank}h{number}: {type(failure).__name__}")
                else:
                    hypothesis["verdict"] = finalizer_verdict(reply)
                    if hypothesis["verdict"]["verdict"] == "confirmed":
                        hypothesis["status"] = "confirmed"
            record["hypotheses"].append(hypothesis)
    return record


def rank_key(hypothesis: dict) -> tuple:
    return (-hypothesis["verdict"]["confidence"], -hypothesis["confidence"], hypothesis["file_rank"])


def confirmed_in_rank_order(record: dict) -> list[dict]:
    """Return the confirmed hypotheses by finalizer confidence, then strategist confidence, then file rank."""
    confirmed = []
    for hypothesis in record["hypotheses"]:
        if hypothesis["status"] == "confirmed":
            confirmed.append(hypothesis)
    return sorted(confirmed, key=rank_key)


def scored_fields(hypothesis: dict) -> dict:
    """Return what data/outputs keeps of a confirmed hypothesis: the fields the matcher reads, confidence, file."""
    kept = {}
    for field in ("title", "description", "details", "reasoning", "confidence", "file"):
        kept[field] = hypothesis[field]
    return kept


def prepared_snapshot(case: dict, cases_root: Path, fixed_code: bool) -> Path:
    """Prepare the case's filtered snapshot once and return it; the buggy commit's must be the study's."""
    if fixed_code:
        case_folder = cases_root / "fixed_code" / case["case_id"]
        prepare_snapshot(dict(case, buggy_commit=case["fix_commit"]), case_folder)
        return case_folder / "snapshot"
    case_folder = cases_root / case["case_id"]
    prepare_snapshot(case, case_folder)
    if snapshot_digest(case_folder / "snapshot", snapshot_files(case_folder)) != case["snapshot_sha256"]:
        raise RunStop(f"The snapshot of {case['case_id']} is not the study's (file contents differ)")
    return case_folder / "snapshot"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--cases", type=Path, required=True, help="data/new_cases.json or data/cwebench_cases.json")
    parser.add_argument("--results", type=Path, required=True, help="folder for one record per case")
    parser.add_argument("--cases-root", type=Path, default=Path("cases"), help="where snapshots are kept")
    parser.add_argument("--fixed-code", action="store_true",
                        help="analyse each case at its fix commit (step 4 control)")
    parser.add_argument("--case", help="run only this case id")
    parser.add_argument("--max-usd", type=float, default=10.0, help="hard cap on total spending (default 10)")
    arguments = parser.parse_args()
    spending = Spending(arguments.results / "spending.json", arguments.max_usd)
    outputs = {}
    for case in read_json(arguments.cases):
        if arguments.case and case["case_id"] != arguments.case:
            continue
        record_path = arguments.results / f"{case['case_id']}.json"
        if not record_path.exists():
            try:
                snapshot = prepared_snapshot(case, arguments.cases_root, arguments.fixed_code)
                ask = functools.partial(ask_model, calls_folder=arguments.results / "calls" / case["case_id"],
                                        spending=spending)
                save_json(record_path, run_case(case, snapshot, ask))
            except RunStop as stop:
                raise SystemExit(f"Stopped: {stop}") from stop
        record = read_json(record_path)
        outputs[case["case_id"]] = [scored_fields(hypothesis) for hypothesis in confirmed_in_rank_order(record)]
        print(f"{case['case_id']}: {len(record['hypotheses'])} hypotheses, {len(outputs[case['case_id']])} confirmed")
    save_json(arguments.results / "outputs.json", outputs)


if __name__ == "__main__":
    main()
