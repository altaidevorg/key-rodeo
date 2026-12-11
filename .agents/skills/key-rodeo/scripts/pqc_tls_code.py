"""Recognize literal TLS settings in Python, Java, Go, and Kubernetes."""
import ast
import re


PYTHON_LEGACY = {"PROTOCOL_SSLv2", "PROTOCOL_SSLv3", "PROTOCOL_SSLv23", "PROTOCOL_TLSv1",
                 "PROTOCOL_TLSv1_1", "TLSVersion.SSLv3", "TLSVersion.TLSv1", "TLSVersion.TLSv1_1"}
LEGACY = re.compile(r"(?:SSLv[23]|TLSv?1(?:\.[01])?)", re.I)
JAVA_LITERAL = re.compile(r'(?:[A-Za-z][\w.-]*)(?:\s*,\s*[A-Za-z][\w.-]*)*')
GO_JAVA_TOKEN = re.compile(
    r'//[^\n]*|/\*[\s\S]*?(?:\*/|$)|"""[\s\S]*?(?:"""|$)|'
    r'`[^`]*`|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'')
GO_VERSION = re.compile(r"\b(?:MinVersion|MaxVersion)\s*[:=]\s*tls\s*\.\s*VersionTLS1[01]\b")
GO_CURVES = re.compile(r"\bCurvePreferences\s*[:=]\s*\[\s*\]\s*tls\s*\.\s*CurveID\s*\{([^{}]*)\}")
JAVA_PROTOCOLS = re.compile(r"\b(?:SSLContext\s*\.\s*getInstance|setEnabledProtocols)\s*\(([^()]*)\)")
JAVA_GROUPS = re.compile(
    r'\bsetNamedGroups\s*\(([^()]*)\)|\bSystem\s*\.\s*setProperty\s*\('
    r'\s*"jdk\.tls\.namedGroups"\s*,\s*"([^"]+)"\s*\)')
QUOTED = re.compile(r'"([^"]+)"')
K8S_KIND = re.compile(r"""^kind:[ \t]*['"]?ConfigMap['"]?(?:[ \t]+#.*)?[ \t]*$""")
K8S_PROTOCOLS = re.compile(r"""^([ \t]+)(?:ssl-protocols|'ssl-protocols'|"ssl-protocols"):[ \t]*([^\n#]+)""")


def python_settings(tree):
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "ssl":
                    aliases[alias.asname or alias.name] = ""
        elif isinstance(node, ast.ImportFrom) and node.module == "ssl" and not node.level:
            aliases.update((alias.asname or alias.name, alias.name) for alias in node.names)

    def ssl_name(node):
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name) and node.id in aliases:
            return ".".join(part for part in (aliases[node.id], *reversed(parts)) if part)
        return None

    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and ssl_name(node.func) == "SSLContext":
            protocol = next((item.value for item in node.keywords if item.arg == "protocol"),
                            node.args[0] if node.args else None)
            if ssl_name(protocol) in PYTHON_LEGACY:
                yield node.lineno, None
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if (ssl_name(node.value) in PYTHON_LEGACY
                    and any(isinstance(target, ast.Attribute) and target.attr in
                            {"minimum_version", "maximum_version"} for target in targets)):
                yield node.lineno, None
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
              and node.func.attr == "set_ecdh_curve"):
            curve = next((item.value for item in node.keywords if item.arg == "curve_name"),
                         node.args[0] if node.args else None)
            if isinstance(curve, ast.Constant) and isinstance(curve.value, str):
                yield node.lineno, [curve.value]


def code_settings(content, suffix, tree=None):
    if suffix == ".py":
        if tree is not None:
            yield from python_settings(tree)
        return
    if suffix not in {".go", ".java"}:
        return

    def mask(match):
        token = match[0]
        if suffix == ".java" and token.startswith('"') and JAVA_LITERAL.fullmatch(token[1:-1]):
            return token
        return re.sub(r"[^\r\n]", " ", token)

    code = GO_JAVA_TOKEN.sub(mask, content)
    if suffix == ".go":
        for match in GO_VERSION.finditer(code):
            yield 1 + code.count("\n", 0, match.start()), None
        for match in GO_CURVES.finditer(code):
            groups = [part.strip() for part in match[1].split(",") if part.strip()]
            constants = [re.fullmatch(r"tls\s*\.\s*([A-Za-z]\w*)", part) for part in groups]
            if constants and all(constants):
                yield 1 + code.count("\n", 0, match.start()), [item[1] for item in constants]
    else:
        for match in JAVA_PROTOCOLS.finditer(code):
            literals = QUOTED.findall(match[1])
            if match[0].startswith("SSLContext"):
                literals = literals[:1]
            if any(LEGACY.fullmatch(item) for item in literals):
                yield 1 + code.count("\n", 0, match.start()), None
        for match in JAVA_GROUPS.finditer(code):
            groups = QUOTED.findall(match[1]) if match[1] is not None else match[2].split(",")
            if groups:
                yield 1 + code.count("\n", 0, match.start()), [item.strip() for item in groups]


def configmap_legacy_tls(lines):
    # Track document and mapping boundaries without treating arbitrary YAML scalars as keys.
    document = []
    for number, line in enumerate([*lines, "---"], 1):
        if not re.fullmatch(r"---(?:[ \t]+#.*)?[ \t]*", line):
            document.append((number, line))
            continue
        if any(K8S_KIND.fullmatch(value) for _, value in document):
            in_data, child_indent = False, None
            for position, value in document:
                if not value.strip() or value.lstrip().startswith("#"):
                    continue
                if not value[0].isspace():
                    in_data = bool(re.match(r"^data:[ \t]*(?:#.*)?$", value))
                    child_indent = None
                elif in_data:
                    indent = len(value) - len(value.lstrip())
                    if child_indent is None:
                        child_indent = indent
                    match = K8S_PROTOCOLS.match(value)
                    if indent == child_indent and match and any(
                        LEGACY.fullmatch(token) for token in match[2].strip().strip("'\"").split()
                    ):
                        yield position
        document.clear()
