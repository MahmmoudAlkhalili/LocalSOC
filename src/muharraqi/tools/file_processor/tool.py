"""Read a document and answer questions about it: PDFs, Word files, text.

The split of labour: text is extracted LOCALLY (pypdf, python-docx, plain
reads - the ``files`` extra), then a text model answers the question over it.
A short file with no question is simply read back - no model call at all.

Degradation is honest at every seam: a missing extractor names its install, a
missing key returns the beginning of the real text instead of a fake summary,
and an oversized file is truncated with the truncation said out loud.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.tools.api_pool import generate_text, has_any_key
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_MAX_PROMPT_CHARS = 16_000
_SHORT_ENOUGH_TO_READ = 1_200

_TEXT_SUFFIXES = {
    ".txt", ".md", ".rst", ".log", ".json", ".csv", ".tsv", ".xml", ".html",
    ".yaml", ".yml", ".toml", ".ini", ".py", ".js", ".ts", ".java", ".c",
    ".cpp", ".cs", ".go", ".rs", ".rb", ".php", ".sh", ".ps1", ".sql", ".bat",
}

_SEARCH_DIRS = ("Desktop", "Downloads", "Documents", "")


def _find_file(spoken: str) -> Path | None:
    """Resolve a spoken path: as given, then in the folders people mean."""
    path = Path(spoken).expanduser()
    if path.is_file():
        return path
    if path.is_absolute():
        return None
    home = Path.home()
    for folder in _SEARCH_DIRS:
        candidate = home / folder / spoken if folder else home / spoken
        if candidate.is_file():
            return candidate
    return None


def _extract_pdf(path: Path) -> str:
    """Text of every page. Injectable seam for tests."""
    from pypdf import PdfReader

    reader = PdfReader(str(path))
    return "\n".join((page.extract_text() or "") for page in reader.pages)


def _extract_docx(path: Path) -> str:
    """Text of every paragraph and table cell. Injectable seam for tests."""
    import docx

    document = docx.Document(str(path))
    pieces = [paragraph.text for paragraph in document.paragraphs]
    for table in document.tables:
        for row in table.rows:
            pieces.append(" | ".join(cell.text for cell in row.cells))
    return "\n".join(piece for piece in pieces if piece.strip())


def _extract_xlsx(path: Path) -> str:
    """Cell values, sheet by sheet, capped. Injectable seam for tests."""
    import openpyxl

    workbook = openpyxl.load_workbook(str(path), read_only=True, data_only=True)
    pieces: list[str] = []
    for sheet in workbook.worksheets:
        pieces.append(f"[sheet: {sheet.title}]")
        for count, row in enumerate(sheet.iter_rows(values_only=True)):
            if count >= 200:
                pieces.append("... (more rows not shown)")
                break
            cells = [str(cell) for cell in row if cell is not None]
            if cells:
                pieces.append(" | ".join(cells))
    return "\n".join(pieces)


def _extract(path: Path) -> tuple[str, str]:
    """(text, error). Exactly one of the two is non-empty."""
    suffix = path.suffix.lower()
    try:
        if suffix == ".pdf":
            return _extract_pdf(path), ""
        if suffix == ".docx":
            return _extract_docx(path), ""
        if suffix in (".xlsx", ".xlsm"):
            return _extract_xlsx(path), ""
        if suffix in _TEXT_SUFFIXES or not suffix:
            return path.read_text(encoding="utf-8", errors="replace"), ""
    except ImportError:
        return "", (
            f"Reading {suffix} files needs the document extras. "
            "Run: pip install -e .[files]"
        )
    except Exception as exc:  # noqa: BLE001 - one honest answer per failure
        return "", f"Could not read {path.name}: {exc}"
    return "", (
        f"I cannot read {suffix or 'extension-less'} files. I handle PDF, Word "
        "(docx), Excel (xlsx), and plain text or code files. For images and "
        "video use video_understand."
    )


_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "path": {
            "type": "STRING",
            "description": (
                "The document - a full path, or a file name found on the "
                "Desktop, Downloads, or Documents."
            ),
        },
        "question": {
            "type": "STRING",
            "description": "What to find out. Empty means 'summarize it'.",
        },
    },
    "required": ["path"],
}


@tool(
    name="file_processor",
    description=(
        "Read a document and answer about it: PDFs, Word (docx), Excel (xlsx), "
        "plain text, and code files. Use for 'read this PDF', 'summarize the "
        "report on my desktop', 'what does this file say about X'. Local files "
        "only; for images or video use video_understand."
    ),
    parameters=_SCHEMA,
    timeout_seconds=60.0,
)
def file_processor(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    spoken = str(arguments.get("path") or "").strip()
    if not spoken:
        return ToolResult.failure("Which file? I need a path or a file name.")
    question = str(arguments.get("question") or "").strip()

    path = _find_file(spoken)
    if path is None:
        return ToolResult.failure(
            f"I could not find {spoken!r} - not as given, nor on the Desktop, "
            "Downloads, or Documents."
        )

    text, error = _extract(path)
    if error:
        return ToolResult.failure(error)
    text = text.strip()
    if not text:
        return ToolResult.ok(f"{path.name} contains no readable text.")

    truncated = len(text) > _MAX_PROMPT_CHARS
    if truncated:
        text = text[:_MAX_PROMPT_CHARS]

    # A short file with no question is simply read back - no model, no key.
    if not question and len(text) <= _SHORT_ENOUGH_TO_READ:
        return ToolResult.ok(f"{path.name} says: {text}")

    if not has_any_key():
        return ToolResult.ok(
            f"I read {path.name}, but summarising needs an API key which is "
            f"not configured. It begins: {text[:600]}"
        )

    context.log(f"file_processor: reading {path.name}")
    ask = question or "Summarize this document in a few sentences."
    prompt = (
        f"The user asked about the file {path.name!r}: {ask}\n"
        "Answer briefly and concretely from the document content below. If the "
        "answer is not in it, say so.\n"
        f"--- DOCUMENT ---\n{text}"
    )
    answer, error = generate_text(prompt)
    if error:
        return ToolResult.failure(f"I read {path.name} but could not analyse it - {error}")
    note = " (I could only read the first part; the file is long.)" if truncated else ""
    return ToolResult.ok(answer + note)
