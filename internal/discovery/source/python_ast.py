"""Inspect Python syntax without importing or executing candidate code."""
import ast
import json
import re
import resource
import sys

HASHES = {
    "md5": "MD5", "sha1": "SHA-1", "sha224": "SHA-224",
    "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512",
}
MODULES = {
    "hashlib": "hashlib",
    "ssl": "TLS",
    "cryptography.hazmat.primitives.ciphers.aead": "cryptography",
}
CALLS = {
    **{("hashlib", name): algorithm for name, algorithm in HASHES.items()},
    ("ssl", "SSLContext"): "TLS",
    ("ssl", "create_default_context"): "TLS",
    ("cryptography.hazmat.primitives.ciphers.aead", "AESGCM"): "AES",
    ("cryptography.hazmat.primitives.ciphers.aead", "ChaCha20Poly1305"): "ChaCha20-Poly1305",
}


def inspect(tree):
    facts = []
    bindings = {}
    imported = set()
    module_statements = set(tree.body)
    ambiguous = set()

    def add(kind, algorithm, line, library=None):
        if len(facts) == 20000:
            raise ValueError("finding limit")
        fact = {"kind": kind, "line": line, "test": False}
        if library:
            fact["library"] = library
        else:
            fact["algorithm"] = algorithm
        facts.append(fact)

    def bind(name, module, member=None):
        if name in imported:
            ambiguous.add(name)
        imported.add(name)
        bindings[name] = module, member

    # Recognize module-level imports only. A binding elsewhere in the file
    # makes the imported name ambiguous, which suppresses call attribution.
    for node in tree.body:
        if isinstance(node, ast.Import):
            for item in node.names:
                if item.name in MODULES:
                    add("import", None, node.lineno, item.name)
                    if item.asname or "." not in item.name:
                        bind(item.asname or item.name, item.name)
                else:
                    ambiguous.add(item.asname or item.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            for item in node.names:
                name = item.asname or item.name
                if node.level == 0 and node.module in MODULES and (node.module, item.name) in CALLS:
                    add("import", CALLS[node.module, item.name], node.lineno)
                    bind(name, node.module, item.name)
                elif item.name == "*":
                    ambiguous.update(bindings)
                else:
                    ambiguous.add(name)

    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            ambiguous.add(node.id)
        elif isinstance(node, ast.arg):
            ambiguous.add(node.arg)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler)):
            ambiguous.add(node.name)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)):
            ambiguous.add(node.name)
        elif isinstance(node, ast.MatchMapping):
            ambiguous.add(node.rest)
        elif isinstance(node, (ast.Import, ast.ImportFrom)) and node not in module_statements:
            for item in node.names:
                if item.name == "*":
                    ambiguous.update(bindings)
                else:
                    ambiguous.add(item.asname or item.name.split(".")[0])

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        function = node.func
        if isinstance(function, ast.Name) and function.id not in ambiguous:
            module, member = bindings.get(function.id, (None, None))
        elif isinstance(function, ast.Attribute) and isinstance(function.value, ast.Name):
            name = function.value.id
            module, imported_member = bindings.get(name, (None, None))
            if name in ambiguous or imported_member is not None:
                continue
            member = function.attr
        else:
            continue
        algorithm = CALLS.get((module, member))
        if module == "hashlib" and member == "new" and node.args and isinstance(node.args[0], ast.Constant):
            value = node.args[0].value
            if isinstance(value, str):
                algorithm = HASHES.get(value.lower())
        if algorithm:
            add("static_call", algorithm, node.lineno)
    return facts


def inspect_manifest(data):
    import tomllib

    dependencies = tomllib.loads(data.decode("utf-8")).get("project", {}).get("dependencies", [])
    if not isinstance(dependencies, list) or not all(isinstance(item, str) for item in dependencies):
        raise ValueError("invalid dependencies")
    libraries = {"cryptography": "cryptography", "pycryptodome": "pycryptodome", "pynacl": "PyNaCl"}
    in_project = False
    declaration = 0
    for number, line in enumerate(data.decode("utf-8").splitlines(), 1):
        text = line.strip()
        if text.startswith("["):
            in_project = bool(re.fullmatch(r"\[project\]\s*(?:#.*)?", text))
        if in_project and re.match(r"^dependencies\s*=\s*\[", text):
            declaration = number
            break
    if not declaration:
        return []
    facts = []
    for requirement in dependencies:
        match = re.match(r"^([a-zA-Z0-9_-]+)(?=\s*(?:[\[=<>!~;]|$))", requirement.strip())
        allowed = libraries.get(match.group(1).lower()) if match else None
        if allowed:
            facts.append({"kind": "manifest", "library": allowed, "line": declaration, "test": False})
            if len(facts) == 20000:
                raise ValueError("finding limit")
    return facts


def main():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (2, 2))
    if sys.platform == "linux":
        resource.setrlimit(resource.RLIMIT_AS, (128 << 20, 128 << 20))
    data = sys.stdin.buffer.read((1 << 20) + 1)
    if len(data) > 1 << 20:
        return 1
    try:
        if sys.argv[1:] == ["manifest"]:
            findings = inspect_manifest(data)
        else:
            findings = inspect(ast.parse(data, filename="source.py"))
    except (SyntaxError, ValueError, AttributeError, RecursionError, MemoryError):
        return 1
    json.dump(findings, sys.stdout, separators=(",", ":"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
