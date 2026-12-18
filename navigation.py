"""Step 1, navigation condition: three read-only scout actions (list_files, search_code, read_file), the
prompt section that tells the model about them, and the hook that attaches them to one Hound agent.

Hound's scout can only load code that has a node in its knowledge graph. These actions reach every
file of the case's filtered snapshot and nothing else: the only paths that exist are the snapshot's
relative paths, matched exactly, so `..`, absolute paths and case variants are "not found" without
touching the disk. A result has the shape of Hound's `load_nodes` result (status, summary,
nodes_display). A request the agent got wrong becomes an error result it can read.
Same behaviour as the frozen study (`hound_study.experiments.navigation.actions` and `.hook`).
"""
from pathlib import Path

LIST_LIMIT = 200
SEARCH_LIMIT = 50
READ_LIMIT = 200
# One minified line can weigh megabytes, and Hound keeps the last five history entries whole.
LINE_CHARACTERS = 300
RESULT_CHARACTERS = 20_000
TRUNCATED_MARK = "[truncated]"
ACTION_NAMES = ("list_files", "search_code", "read_file")
ROOT_PATHS = ("", ".", "/")
BINARY_PROBE_BYTES = 8192  # a NUL byte in the first 8 KiB marks a binary file, as in git
# Room for one header or footer line and the truncation mark, so a whole result fits RESULT_CHARACTERS.
SHOWN_LINES_CHARACTERS = RESULT_CHARACTERS - 2 * (LINE_CHARACTERS + 1)

# Hound's scout decision prompt is the only system prompt with this marker and this last action.
DECISION_PROMPT_MARKER = "AVAILABLE ACTIONS - USE EXACT PARAMETERS AS SHOWN:"
LAST_HOUND_ACTION = "6. complete"
# The model client appends this text and then the JSON Schema to structured requests; the section goes before it.
SCHEMA_TEXT_START = "\nReturn one JSON object matching this JSON Schema."
SCHEMA_INSTRUCTIONS = SCHEMA_TEXT_START + " Do not wrap it in Markdown. \n"

NAVIGATION_SECTION = """MORE AVAILABLE ACTIONS - READ-ONLY REPOSITORY NAVIGATION:
These three actions read the repository snapshot directly. They reach EVERY file of the snapshot, not only the code that has nodes in the graphs, and they never change anything. Send them in the same JSON format as the actions above (action, reasoning, parameters).
Always give full paths relative to the repository root, exactly as list_files and search_code print them (for example "src/main/java/com/example/UserService.java", never "/src/..." or "../...").
Code you read with these actions counts as loaded code for the deep_think prerequisites above, the same as nodes loaded with load_nodes: reading the lines that implement a function counts like loading its node.
HOW TO USE THEM WELL - each call takes one of your few investigation steps, like any other action:
- Find code with search_code first: search for a class, method, annotation, configuration key or keyword tied to the investigation. Each match shows the file's full path and its line number.
- Then read only the lines that matter with read_file, giving start_line and end_line around a match.
- Do NOT walk the folder tree one level at a time with list_files: Java code sits many folders deep (src/main/java/org/...), so walking down costs one step per level. Use list_files rarely, and only on a folder whose full path you already saw.
- Stop navigating once you have read the code that implements the investigated feature.

7. list_files — List the folders and files one level below a folder of the repository
   PARAMETERS: {"path": "folder/path/from/the/repository/root"}
   EXAMPLE: {"path": ""}
   EXAMPLE: {"path": "src/main/java/com/example"}
   OPTIONAL: path - omit it or send "" to list the repository root
   Shows up to 200 entries: folders end with "/", files show their size in bytes

8. search_code — Find the lines that contain a piece of text, in every file of the repository
   PARAMETERS: {"query": "literal text", "path": "optional/folder/or/file"}
   EXAMPLE: {"query": "UserService"}
   EXAMPLE: {"query": "parseRequest(", "path": "src/main/java"}
   REQUIRED: query (string); OPTIONAL: path - search only one folder or one file
   The query is plain text, not a regular expression; upper and lower case are ignored
   Shows up to 50 matching lines as path:line: text, plus the total number of matching lines

9. read_file — Read numbered lines of one file
   PARAMETERS: {"path": "file/path/from/the/repository/root", "start_line": 1, "end_line": 200}
   EXAMPLE: {"path": "src/main/java/com/example/UserService.java"}
   EXAMPLE: {"path": "src/main/java/com/example/UserService.java", "start_line": 180, "end_line": 260}
   REQUIRED: path (string); OPTIONAL: start_line and end_line (default: lines 1-200)
   Shows up to 200 lines per call and the file's total number of lines; read further with a later start_line

Every returned line is cut at 300 characters and every result at 20000 characters; a cut is marked [truncated]."""


class AgentMistake(Exception):
    """A request the agent got wrong (unknown path, bad parameter); it becomes an error result."""


class NavigationFault(BaseException):
    """A failure inside our navigation code; a BaseException so that Hound's `except Exception` cannot hide it."""


# ---- the prompt section and the hook ----------------------------------------------------------

def is_scout_decision_prompt(system: str) -> bool:
    """Tell whether a system prompt is the scout's decision prompt, the only one that lists Hound's actions."""
    return DECISION_PROMPT_MARKER in system and LAST_HOUND_ACTION in system


def add_navigation_section(system: str) -> str:
    """Return the system prompt with the navigation section before the schema text (else at the end), once."""
    if NAVIGATION_SECTION in system:
        return system
    before_schema, schema_start, schema_rest = system.partition(SCHEMA_TEXT_START)
    return before_schema + "\n\n" + NAVIGATION_SECTION + schema_start + schema_rest


class NavigationDispatcher:
    """Stands in for one agent's `_execute_action`: our actions answer their names, Hound answers the rest."""

    def __init__(self, hound_execute_action, actions):
        self.hound_execute_action = hound_execute_action
        self.actions = actions

    def __call__(self, decision) -> dict:
        if decision.action not in ACTION_NAMES:
            return self.hound_execute_action(decision)
        try:
            return self.actions.run(decision.action, decision.parameters or {})
        except Exception as error:
            raise NavigationFault(f"navigation action {decision.action} failed: {error!r}") from error


def attach_navigation_actions(agent, actions) -> None:
    """Make this agent instance answer the navigation actions; Hound's class stays untouched."""
    agent._execute_action = NavigationDispatcher(agent._execute_action, actions)


# ---- result text -----------------------------------------------------------------------------

def cut_line(line: str) -> str:
    """Return the line, or its start followed by the truncation mark when it is longer than LINE_CHARACTERS."""
    if len(line) <= LINE_CHARACTERS:
        return line
    kept_characters = LINE_CHARACTERS - len(TRUNCATED_MARK) - 1
    return line[:kept_characters] + " " + TRUNCATED_MARK


def lines_that_fit(lines: list[str]) -> list[str]:
    """Return the leading lines that fit, one per line, in SHOWN_LINES_CHARACTERS characters."""
    kept_lines = []
    used_characters = 0
    for line in lines:
        used_characters += len(line) + 1
        if used_characters > SHOWN_LINES_CHARACTERS:
            break
        kept_lines.append(line)
    return kept_lines


def truncation_mark(shown_lines: list[str], all_lines: list[str]) -> list[str]:
    """Return the truncation mark as a line when some lines did not fit, else nothing."""
    if len(shown_lines) < len(all_lines):
        return [TRUNCATED_MARK]
    return []


def success_result(summary: str, display_lines: list[str]) -> dict:
    """Return a successful result shaped like Hound's `load_nodes` result."""
    return {"status": "success", "summary": cut_line(summary), "nodes_display": "\n".join(display_lines)}


def error_result(message: str) -> dict:
    """Return the result of a request the agent got wrong."""
    return {"status": "error", "error": cut_line(message)}


# ---- parameters --------------------------------------------------------------------------------

def parameter_or_default(parameters: dict, name: str, default):
    """Return a parameter's value, or `default` when the agent left it out or sent null."""
    value = parameters.get(name)
    if value is None:
        return default
    return value


def require_text(value, name: str) -> str:
    """Return a parameter that must be a string; raise AgentMistake otherwise."""
    if value is None:
        raise AgentMistake(f"missing parameter '{name}'")
    if not isinstance(value, str):
        raise AgentMistake(f"parameter '{name}' must be a string, got {value!r}")
    return value


def require_query(query) -> str:
    """Return the text to search for; raise AgentMistake when it is missing or blank."""
    query = require_text(query, "query")
    if not query.strip():
        raise AgentMistake("parameter 'query' must contain some text to search for")
    return query


def whole_number(value, name: str) -> int:
    """Return a line number sent as an int or as a string of digits; raise AgentMistake otherwise."""
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            pass
    raise AgentMistake(f"parameter '{name}' must be a whole number such as 120, got {value!r}")


def requested_lines(start_line, end_line, total_lines: int) -> tuple[int, int]:
    """Return the first and last line to show: at most READ_LIMIT lines, never past the end of the file."""
    first_line = whole_number(start_line, "start_line")
    if first_line < 1:
        raise AgentMistake("parameter 'start_line' must be 1 or more")
    if first_line > total_lines:
        raise AgentMistake(f"start_line {first_line} is beyond the end of the file, which has {total_lines} lines")
    last_line = first_line + READ_LIMIT - 1
    if end_line is not None:
        last_line = min(last_line, whole_number(end_line, "end_line"))
    if last_line < first_line:
        raise AgentMistake(f"end_line must not be smaller than start_line ({first_line})")
    return first_line, min(last_line, total_lines)


def not_found_message(path: str) -> str:
    """Return the error for a path that names no file or folder of the snapshot."""
    return (f"{path!r} is not a file or folder of the repository; use a full path relative to "
            "the repository root, as list_files and search_code show it")


# ---- the snapshot --------------------------------------------------------------------------------

def folders_of(files: list[str]) -> set[str]:
    """Return every folder that holds a file, at any depth: 'a/b/c.java' gives 'a' and 'a/b'."""
    folders = set()
    for file in files:
        parts = file.split("/")
        for depth in range(1, len(parts)):
            folders.add("/".join(parts[:depth]))
    return folders


def folder_prefix(folder: str) -> str:
    """Return the text that every path below a folder starts with ('' for the repository root)."""
    if folder == "":
        return ""
    return folder + "/"


def read_text(file_path: Path) -> str | None:
    """Return a file's text decoded as UTF-8 with bad bytes replaced, or None when the file is binary."""
    content = file_path.read_bytes()
    if b"\0" in content[:BINARY_PROBE_BYTES]:
        return None
    return content.decode("utf-8", errors="replace")


def source_lines(text: str) -> list[str]:
    """Return a text's lines without their line endings, numbered the way grep numbers them."""
    lines = text.removesuffix("\n").split("\n")
    return [line.removesuffix("\r") for line in lines]


class NavigationActions:
    """The three read-only actions over one case's snapshot; `files` are its relative paths."""

    def __init__(self, snapshot_root: Path, files: list[str]):
        self.snapshot_root = snapshot_root
        self.files = sorted(files)
        self.file_set = set(self.files)
        self.folders = folders_of(self.files)
        self.texts = {}

    def run(self, action: str, parameters: dict) -> dict:
        """Return the result of the action the agent named; an unknown action name raises KeyError."""
        if action == "list_files":
            return self.list_files(parameter_or_default(parameters, "path", ""))
        if action == "search_code":
            return self.search_code(parameters.get("query"), parameter_or_default(parameters, "path", ""))
        if action == "read_file":
            start_line = parameter_or_default(parameters, "start_line", 1)
            return self.read_file(parameters.get("path"), start_line, parameters.get("end_line"))
        raise KeyError(action)

    def list_files(self, path: str) -> dict:
        """Return the folders, then the files with their sizes, one level below a folder."""
        try:
            folder = self.folder_named(path)
        except AgentMistake as mistake:
            return error_result(str(mistake))
        subfolders, files = self.children(folder)
        entry_lines = []
        for subfolder in subfolders[:LIST_LIMIT]:
            entry_lines.append(cut_line(subfolder + "/"))
        for file in files[:LIST_LIMIT - len(entry_lines)]:
            size = (self.snapshot_root / file).stat().st_size
            entry_lines.append(cut_line(f"{file} ({size} bytes)"))
        shown_lines = lines_that_fit(entry_lines)
        total_entries = len(subfolders) + len(files)
        footer = f"Showing {len(shown_lines)} of {total_entries} entries"
        display_lines = shown_lines + truncation_mark(shown_lines, entry_lines) + [footer]
        summary = f"Listed {len(shown_lines)} of {total_entries} entries in {folder or 'the repository root'}"
        return success_result(summary, display_lines)

    def search_code(self, query: str, path: str) -> dict:
        """Return the first lines containing `query` (literal, ignoring case) and how many lines contain it."""
        try:
            query = require_query(query)
            files = self.files_under(path)
        except AgentMistake as mistake:
            return error_result(str(mistake))
        lowered_query = query.lower()
        match_lines = []
        total_matches = 0
        for file in files:
            for line_number, line in self.lines_containing(lowered_query, file):
                total_matches += 1
                if len(match_lines) < SEARCH_LIMIT:
                    match_lines.append(cut_line(f"{file}:{line_number}: {line}"))
        shown_lines = lines_that_fit(match_lines)
        footer = f"Showing {len(shown_lines)} of {total_matches} matches"
        display_lines = shown_lines + truncation_mark(shown_lines, match_lines) + [footer]
        return success_result(f"Found {total_matches} lines containing {query!r}", display_lines)

    def read_file(self, path: str, start_line, end_line) -> dict:
        """Return numbered lines of one file (lines 1-200 by default) and its total number of lines."""
        try:
            lines = self.text_lines(path)
            first_line, last_line = requested_lines(start_line, end_line, len(lines))
        except AgentMistake as mistake:
            return error_result(str(mistake))
        numbered_lines = []
        for line_number in range(first_line, last_line + 1):
            numbered_lines.append(cut_line(f"{line_number}: {lines[line_number - 1]}"))
        shown_lines = lines_that_fit(numbered_lines)
        last_shown = first_line + len(shown_lines) - 1
        header = cut_line(f"File {path} (lines {first_line}-{last_shown} of {len(lines)})")
        display_lines = [header] + shown_lines + truncation_mark(shown_lines, numbered_lines)
        summary = f"Read lines {first_line}-{last_shown} of {path}, which has {len(lines)} lines"
        return success_result(summary, display_lines)

    def folder_named(self, path) -> str:
        """Return the folder `path` names ('' for the root); raise AgentMistake when it names none."""
        path = require_text(path, "path")
        if path in ROOT_PATHS:
            return ""
        folder = path.removesuffix("/")  # list_files shows folders with a final '/'
        if folder in self.folders:
            return folder
        if path in self.file_set:
            raise AgentMistake(f"{path!r} is a file; use read_file to read it")
        raise AgentMistake(not_found_message(path))

    def file_named(self, path) -> str:
        """Return `path` when it is exactly a file of the snapshot; raise AgentMistake otherwise."""
        path = require_text(path, "path")
        if path in self.file_set:
            return path
        if path in ROOT_PATHS or path.removesuffix("/") in self.folders:
            raise AgentMistake(f"{path!r} is a folder; use list_files to see what it holds")
        raise AgentMistake(not_found_message(path))

    def files_under(self, path) -> list[str]:
        """Return the files a search covers: one file, every file below a folder, or every file."""
        path = require_text(path, "path")
        if path in self.file_set:
            return [path]
        prefix = folder_prefix(self.folder_named(path))
        return [file for file in self.files if file.startswith(prefix)]

    def children(self, folder: str) -> tuple[list[str], list[str]]:
        """Return the subfolders and the files directly inside a folder, as sorted full paths."""
        prefix = folder_prefix(folder)
        subfolders = set()
        files = []
        for file in self.files:
            if not file.startswith(prefix):
                continue
            rest = file[len(prefix):]
            if "/" in rest:
                subfolders.add(prefix + rest.split("/")[0])
            else:
                files.append(file)
        return sorted(subfolders), files

    def file_text(self, file: str) -> str | None:
        """Return a snapshot file's text, or None when it is binary; each file is read once."""
        if file not in self.texts:
            self.texts[file] = read_text(self.snapshot_root / file)
        return self.texts[file]

    def text_lines(self, path) -> list[str]:
        """Return the lines of a text file of the snapshot; raise AgentMistake for anything else."""
        file = self.file_named(path)
        text = self.file_text(file)
        if text is None:
            raise AgentMistake(f"{file} is a binary file and cannot be read as text")
        return source_lines(text)

    def lines_containing(self, lowered_query: str, file: str) -> list[tuple[int, str]]:
        """Return (line number, line) for each line of a text file that contains the query, ignoring case."""
        text = self.file_text(file)
        if text is None or lowered_query not in text.lower():
            return []
        found_lines = []
        for line_number, line in enumerate(source_lines(text), start=1):
            if lowered_query in line.lower():
                found_lines.append((line_number, line))
        return found_lines
