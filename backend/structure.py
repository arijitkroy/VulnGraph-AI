"""Language adapters and bounded declaration indexes. Offsets refer to UTF-8 bytes."""

from dataclasses import dataclass
from functools import lru_cache
from importlib import import_module
import hashlib
import os
import re

from tree_sitter import Language, Parser

LIMIT = max(1024, min(65536, int(os.getenv("CHUNK_BYTES", "8192"))))
SCHEMA = f"structure-3-{LIMIT}"


@dataclass(frozen=True)
class Adapter:
    language: str
    package: str
    entry: str = "language"

    @lru_cache(maxsize=16)
    def parser(self):
        module = import_module("tree_sitter_" + self.package)
        return Parser(Language(getattr(module, self.entry)()))


ADAPTERS = {}


def register(extensions, lang, package, entry="language"):
    for ext in extensions.split():
        ADAPTERS[ext] = Adapter(lang, package, entry)


register("py pyi", "Python", "python")
register("js jsx mjs cjs", "JavaScript", "javascript")
register("ts mts cts", "TypeScript", "typescript", "language_typescript")
register("tsx", "TypeScript", "typescript", "language_tsx")
register("java", "Java", "java")
register("c h", "C", "c")
register("cpp hpp cc cxx hxx", "C++", "cpp")
register("go", "Go", "go")
register("rs", "Rust", "rust")
register("php", "PHP", "php", "language_php")
register("cs", "C#", "c_sharp")

DECLARATIONS = set(
    """class_definition class_declaration class_specifier interface_declaration
    function_definition function_declaration function_item generator_function_declaration
    method_declaration method_definition constructor_declaration struct_item struct_specifier
    enum_item enum_declaration enum_specifier trait_item impl_item type_spec record_declaration
    abstract_class_declaration type_alias_declaration namespace_definition namespace_declaration
    local_function_statement""".split()
)
IMPORTS = {
    "import_statement",
    "import_from_statement",
    "import_declaration",
    "use_declaration",
    "using_directive",
    "namespace_use_declaration",
    "preproc_include",
}


def hash_bytes(data):
    return hashlib.sha256(data).hexdigest()


def label(node):
    name = node.child_by_field_name("name")
    if node.type == "impl_item":
        name = node.child_by_field_name("type")
    if node.type == "variable_declarator":
        value = node.child_by_field_name("value")
        if value is None or value.type not in ("arrow_function", "function_expression"):
            return None
    elif node.type not in DECLARATIONS:
        return None
    if name is None:
        cur = node.child_by_field_name("declarator")
        for _ in range(10):
            if cur is None:
                break
            if cur.type in ("identifier", "field_identifier", "qualified_identifier"):
                name = cur
                break
            cur = cur.child_by_field_name("declarator")
    if name is None or name.end_byte - name.start_byte > 240:
        return None
    text = name.text.decode("utf8", "replace")
    return text if re.fullmatch(r"[\w.$:~<>-]+", text) else None


def segments(data, start, end, first):
    """Prefer line boundaries and avoid splitting UTF-8 code points."""
    while start < end:
        stop = min(start + LIMIT, end)
        if stop < end:
            boundary = data.rfind(b"\n", start, stop)
            if boundary >= start:
                stop = boundary + 1
            else:
                while data[stop] & 192 == 128:
                    stop -= 1
        part = data[start:stop]
        lines = part.count(b"\n")
        yield start, stop, first, first + lines - int(part.endswith(b"\n")), hash_bytes(
            part
        )
        first += lines
        start = stop


def index_file(path, ext, data):
    tree = ADAPTERS[ext].parser().parse(data)
    root = tree.root_node
    chunks = []
    symbols = []
    imports = set()
    calls = []
    calls_truncated = False

    def emit(node, name, parent, kind):
        first_id = None
        for part, (start, end, line, last, content_hash) in enumerate(
            segments(data, node.start_byte, node.end_byte, node.start_point.row + 1)
        ):
            if len(chunks) >= 4000:
                raise OverflowError()
            key = hash_bytes(
                f"{path}\0{kind}\0{name}\0{start}\0{content_hash}".encode()
            )
            chunks.append(
                dict(
                    id=key,
                    parent=parent,
                    group=first_id or key,
                    part=part,
                    symbol=name,
                    type=kind,
                    start_byte=start,
                    end_byte=end,
                    start_line=line,
                    end_line=last,
                    content_hash=content_hash,
                    parse_error=node.has_error,
                )
            )
            first_id = first_id or key
        return first_id

    stack = [(root, None, 0)]
    while stack:
        node, parent, depth = stack.pop()
        if depth > 256:
            raise OverflowError()
        name = label(node)
        if node.type in {
            "call",
            "call_expression",
            "invocation_expression",
            "method_invocation",
            "function_call_expression",
            "member_call_expression",
        }:
            target = node.child_by_field_name("function") or node.child_by_field_name(
                "name"
            )
            if target is not None and target.end_byte - target.start_byte <= 160:
                spelling = target.text.decode("utf8", "replace")
                if re.fullmatch(r"[\w$]+(?:(?:\.|::|->)[\w$]+)*", spelling):
                    if len(calls) < 1000:
                        calls.append([parent, spelling, node.start_point.row + 1])
                    else:
                        calls_truncated = True
        if name:
            symbols.append(
                [
                    name,
                    node.start_point.row + 1,
                    node.end_point.row + int(node.end_point.column > 0),
                ]
            )
            parent = emit(node, name, parent, node.type)
        elif node.type in IMPORTS and node.end_byte - node.start_byte <= 256:
            text = node.text.decode("utf8", "replace").strip()
            if (
                re.fullmatch(r"""[\w\s.#*{},;:@/\\'"<>-]+""", text)
                and "://" not in text
            ):
                imports.add(text)
        if (
            depth == 1
            and not name
            and node.type not in ("comment", "line_comment", "block_comment")
        ):
            parent = emit(node, "<module>", parent, node.type)
        stack.extend(
            (child, parent, depth + 1) for child in reversed(node.named_children)
        )
    return dict(
        symbols=symbols,
        calls=calls,
        calls_truncated=calls_truncated,
        imports=sorted(imports),
        chunks=chunks,
        parse_error=root.has_error,
    )
