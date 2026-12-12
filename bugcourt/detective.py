"""
The Detective: reads Python source with tree-sitter (no LLM) and opens a case file
for every route that *might* be vulnerable. It is allowed to be paranoid: the court
decides later which suspects are actually guilty.
"""
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

import tree_sitter_python as tspython
from tree_sitter import Language, Node, Parser

PY = Language(tspython.language())
PARSER = Parser(PY)

HTTP_METHODS = {"get", "post", "put", "patch", "delete"}
AUTH_HINTS = ("user", "auth", "token", "login", "session")  # names that suggest an auth dependency
OWNER_HINTS = ("user_id", "owner_id", "user[", "owner")       # SQL text that suggests ownership scoping
SQL_SINKS = {"execute", "executemany", "text", "raw"}


def txt(node: Node) -> str:
    return node.text.decode()


@dataclass
class Route:
    method: str
    path: str
    func_name: str
    line: int
    path_params: list[str]
    query_params: list[str]
    auth_deps: list[str]
    source: str
    calls: list[str] = field(default_factory=list)
    sinks: list[dict] = field(default_factory=list)


@dataclass
class Case:
    case_id: str
    charge: str            # IDOR | SQLI | MISSING_AUTH
    route: str             # e.g. "GET /orders/{order_id}"
    file: str
    line: int
    evidence: str          # why the detective is suspicious
    code: str              # route source + helper functions it calls
    path_params: list[str]
    query_params: list[str]


# ---------- tree walking helpers ----------

def walk(node: Node):
    yield node
    for child in node.children:
        yield from walk(child)


def is_dynamic_string(node: Node) -> bool:
    """f-string with {interpolation}, "a" + b, "..." % x, or "...".format(x)"""
    if node.type == "string":
        return any(c.type == "interpolation" for c in node.children)
    if node.type == "binary_operator":
        return any(c.type == "string" for c in node.children) and any(c.type in {"+", "%"} for c in node.children)
    if node.type == "call":
        fn = node.child_by_field_name("function")
        return fn is not None and fn.type == "attribute" and txt(fn).endswith(".format")
    return False


def parse_params(params: Node) -> tuple[list[str], list[str]]:
    """returns (plain param names, Depends(...) target names)"""
    plain, deps = [], []
    for p in params.named_children:
        name_node = p.child_by_field_name("name") or (p if p.type == "identifier" else p.named_children[0])
        name = txt(name_node)
        default = p.child_by_field_name("value")
        if default is not None and default.type == "call" and txt(default).startswith("Depends("):
            args = default.child_by_field_name("arguments")
            deps.append(txt(args.named_children[0]) if args and args.named_children else "?")
        else:
            plain.append(name)
    return plain, deps


def find_sinks(func: Node) -> list[dict]:
    sinks = []
    for n in walk(func):
        if n.type != "call":
            continue
        fn = n.child_by_field_name("function")
        name = txt(fn).split(".")[-1] if fn is not None else ""
        if name not in SQL_SINKS:
            continue
        args = n.child_by_field_name("arguments")
        first = args.named_children[0] if args and args.named_children else None
        if first is None:
            continue
        sinks.append({
            "line": n.start_point[0] + 1,
            "sql": txt(first),
            "dynamic": is_dynamic_string(first),
            "has_bound_params": len(args.named_children) > 1,
        })
    return sinks


def called_names(func: Node) -> list[str]:
    names = []
    for n in walk(func):
        if n.type == "call":
            fn = n.child_by_field_name("function")
            if fn is not None and fn.type == "identifier":
                names.append(txt(fn))
    return names


# ---------- main entry points ----------

def scan_file(path: str | Path) -> tuple[list[Route], dict[str, Node]]:
    src = Path(path).read_bytes()
    tree = PARSER.parse(src)
    helpers: dict[str, Node] = {}
    routes: list[Route] = []

    for node in tree.root_node.children:
        if node.type == "function_definition":
            helpers[txt(node.child_by_field_name("name"))] = node
        if node.type != "decorated_definition":
            continue
        func = node.child_by_field_name("definition")
        for dec in node.children:
            if dec.type != "decorator":
                continue
            call = dec.named_children[0]
            if call.type != "call":
                continue
            fn = call.child_by_field_name("function")
            if fn is None or fn.type != "attribute":
                continue
            method = txt(fn.child_by_field_name("attribute"))
            if method not in HTTP_METHODS:
                continue
            args = call.child_by_field_name("arguments")
            path_str = txt(args.named_children[0]).strip("\"'")
            path_params = re.findall(r"{(\w+)}", path_str)
            plain, deps = parse_params(func.child_by_field_name("parameters"))
            routes.append(Route(
                method=method.upper(),
                path=path_str,
                func_name=txt(func.child_by_field_name("name")),
                line=node.start_point[0] + 1,
                path_params=path_params,
                query_params=[p for p in plain if p not in path_params],
                auth_deps=[d for d in deps if any(h in d.lower() for h in AUTH_HINTS)],
                source=txt(node),
                calls=called_names(func),
                sinks=find_sinks(func),
            ))
    return routes, helpers


def reachable_sinks(route: Route, helpers: dict[str, Node], depth: int = 2) -> tuple[list[dict], list[str]]:
    """sinks in the route itself + sinks inside helper functions it calls (lightweight reachability)."""
    sinks, helper_src, seen = list(route.sinks), [], set()
    frontier = [c for c in route.calls if c in helpers]
    for _ in range(depth):
        nxt = []
        for name in frontier:
            if name in seen:
                continue
            seen.add(name)
            h = helpers[name]
            helper_src.append(txt(h))
            sinks += [{**s, "via": name} for s in find_sinks(h)]
            nxt += [c for c in called_names(h) if c in helpers]
        frontier = nxt
    return sinks, helper_src


def investigate(path: str | Path) -> list[Case]:
    routes, helpers = scan_file(path)
    any_auth = any(r.auth_deps for r in routes)
    cases: list[Case] = []

    for r in routes:
        key = f"{r.method} {r.path}"
        sinks, helper_src = reachable_sinks(r, helpers)
        code = "\n\n".join([r.source, *helper_src])

        def open_case(charge: str, evidence: str):
            cases.append(Case(
                case_id=f"case-{len(cases) + 1:02d}", charge=charge, route=key, file=str(path),
                line=r.line, evidence=evidence, code=code,
                path_params=r.path_params, query_params=r.query_params,
            ))

        # SQL injection: a dynamic string reaches a SQL sink
        for s in sinks:
            if s["dynamic"]:
                via = f" (via {s['via']}())" if "via" in s else ""
                open_case("SQLI", f"line {s['line']}{via}: query built with string formatting: {s['sql'][:80]}")
                break

        # IDOR: an *_id path param reaches SQL that never mentions an owner/user column
        id_params = [p for p in r.path_params if p.endswith("id")]
        if id_params and sinks:
            unscoped = [s for s in sinks if not any(h in s["sql"].lower() for h in OWNER_HINTS)]
            if len(unscoped) == len(sinks):
                via = sorted({s.get("via", r.func_name) for s in sinks})
                open_case("IDOR", f"path param {id_params} used in queries with no owner filter (in {', '.join(via)})")

        # Missing auth: other routes use an auth dependency, this one does not
        if any_auth and not r.auth_deps:
            open_case("MISSING_AUTH", "route has no auth dependency while other routes do")

    return cases


if __name__ == "__main__":
    import json
    import sys

    for c in investigate(sys.argv[1] if len(sys.argv) > 1 else "victim_app/app.py"):
        d = asdict(c)
        d.pop("code")
        print(json.dumps(d))
