#!/usr/bin/env python3
"""Check publishable paths, Python syntax and local documentation links.

Checks the current working tree's tracked/exposed files, not Git history.
Does not import project scripts or execute UI/Evals/deployment operations.
"""
import ast
from html.parser import HTMLParser
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]


def exposed_files():
    raw = subprocess.check_output(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"], cwd=ROOT
    )
    return sorted({p.decode("utf-8") for p in raw.split(b"\0") if p})


def private_path(name):
    parts = Path(name).parts
    return (parts[0] in {"data", "logs", "backups", "private-artifacts", "artifacts", "bin", "dist"}
            or name.startswith(("docs/reports/", "docs/screenshots/"))
            or (Path(name).name.startswith(".env") and name != ".env.example")
            or Path(name).suffix in {".key", ".pem", ".dump"}
            or (name.startswith("evals/") and name.endswith((".yaml", ".yml"))
                and name != "evals/mr-range.yaml"))


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.targets = []

    def handle_starttag(self, tag, attrs):
        for key, value in attrs:
            if key in {"href", "src"} and value:
                self.targets.append(value)


def document_links(text, markdown):
    if markdown:
        text = re.sub(r"(?ms)^\s*(```|~~~).*?^\s*\1\s*$", "", text)
    parser = Links()
    parser.feed(text)
    targets = parser.targets
    if markdown:
        targets.extend(re.findall(r"!?\[[^\]\n]*\]\(([^)\n]+)\)", text))
        targets.extend(re.findall(r"(?m)^\s*\[[^\]\n]+\]:\s*(\S+)", text))
    return targets


def check_link(source, target):
    target = target.strip()
    if target.startswith("<") and ">" in target:
        target = target[1:target.index(">")]
    else:
        target = target.split(' "', 1)[0].split(" '", 1)[0]
    url = urlsplit(target)
    if url.scheme or url.netloc or not url.path or url.path.startswith("/"):
        return None
    dest = (source.parent / unquote(url.path)).resolve()
    if not dest.is_relative_to(ROOT):
        return "local link escapes repository"
    if not dest.exists():
        return "missing local link"
    if private_path(dest.relative_to(ROOT).as_posix()):
        return "local link points to private runtime/archive material"
    return None


def main():
    errors = []
    python_count = doc_count = link_count = 0
    for name in exposed_files():
        path = ROOT / name
        # A removed tracked path is absent from the proposed current tree.
        if not path.exists():
            continue
        if private_path(name):
            errors.append(f"{name}: private artifact exposed to Git")
            continue
        if path.suffix == ".py":
            python_count += 1
            try:
                ast.parse(path.read_text(encoding="utf-8"), filename=name)
            except (SyntaxError, UnicodeError) as error:
                errors.append(f"{name}: {error}")
        if path.suffix == ".md" or (name.startswith("docs/") and path.suffix == ".html"):
            doc_count += 1
            for target in document_links(path.read_text(encoding="utf-8"), path.suffix == ".md"):
                link_count += 1
                error = check_link(path, target)
                if error:
                    errors.append(f"{name}: {error}: {target}")
    if not python_count or not doc_count:
        errors.append("no Python sources or documents were checked")
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"Repository hygiene passed: {python_count} Python files, {doc_count} documents, {link_count} links; history not assessed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
