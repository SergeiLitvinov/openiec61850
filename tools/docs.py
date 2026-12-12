#!/usr/bin/env python3
"""Build the handbook and Rust API without third-party Python dependencies."""
from __future__ import annotations

import argparse
import hashlib
import html
import html.parser
import http.server
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.parse
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
STAGE = ROOT / 'target/docs-src'
SITE = ROOT / 'target/site'
VERSION = '0.5.4'
TOOL_DIR = ROOT / 'toolchains/mdbook' / VERSION
MDBOOK = TOOL_DIR / ('mdbook.exe' if os.name == 'nt' else 'mdbook')
# SHA-256 digests published by rust-lang/mdBook for this exact release.
RELEASES = {
    ('Windows', 'x86_64'): ('x86_64-pc-windows-msvc.zip', '8a6b2421aa522de06d746871d2b8fff9c8d71773467e310a4516d2566e7f2de4'),
    ('Linux', 'x86_64'): ('x86_64-unknown-linux-musl.tar.gz', '5222beabd3e37dc5be0d18ff99b79058469354db5c220153a1b92db5ba12be89'),
    ('Linux', 'aarch64'): ('aarch64-unknown-linux-musl.tar.gz', '753e5c5c363ee8a56972344dcf91466f005a51db84a7aeffe427ae3ef83d6d44'),
    ('Darwin', 'x86_64'): ('x86_64-apple-darwin.tar.gz', 'a47d7bf0d5d670cff9ee6cce95537cbeb62dc10704d9e7131ffbd13e2b59a5de'),
    ('Darwin', 'aarch64'): ('aarch64-apple-darwin.tar.gz', '03e8a6d8b13a2971e0b3280affd03b388373c1485e26f73407c3a76b0b1838df'),
}
RAW_SUFFIXES = {'.txt', '.hex', '.json', '.png', '.svg', '.jpg', '.css', '.rs', '.toml', '.icd', '.xml', '.cid', '.scd', '.sql', '.c', '.h', '.ps1', '.py', '.yml'}


def run(*args: str, env: dict[str, str] | None = None) -> None:
    subprocess.run(args, cwd=ROOT, env=env, check=True)


def install() -> None:
    if MDBOOK.exists():
        check_tool()
        return
    machine = platform.machine().lower()
    machine = {'amd64': 'x86_64', 'arm64': 'aarch64'}.get(machine, machine)
    release = RELEASES.get((platform.system(), machine))
    if release is None:
        raise ValueError('No pinned binary for this platform; see docs/DEVELOPMENT.md.')
    suffix, expected = release
    url = f'https://github.com/rust-lang/mdBook/releases/download/v{VERSION}/mdbook-v{VERSION}-{suffix}'
    print(f'Downloading mdBook {VERSION} from rust-lang/mdBook...', flush=True)
    with urllib.request.urlopen(url, timeout=60) as response:
        data = response.read()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError('mdBook archive SHA-256 mismatch; installation stopped.')
    # Extract only the executable, never archive-supplied paths.
    if suffix.endswith('.zip'):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            binary = archive.read('mdbook.exe')
    else:
        with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
            member = archive.extractfile('mdbook')
            if member is None:
                raise ValueError('mdBook executable absent from release archive.')
            binary = member.read()
    TOOL_DIR.mkdir(parents=True, exist_ok=True)
    MDBOOK.write_bytes(binary)
    MDBOOK.chmod(0o755)
    check_tool()


def check_tool() -> None:
    if not MDBOOK.is_file():
        raise ValueError('Run: python tools/docs.py install')
    actual = subprocess.check_output([str(MDBOOK), '--version'], text=True).strip()
    if actual != f'mdbook v{VERSION}':
        raise ValueError(f'Expected mdbook v{VERSION}; found {actual}')


def clear_generated(path: Path) -> None:
    # Only these two disposable directories can be removed, including on Windows.
    if path not in (STAGE, SITE) or path.is_symlink() or path.resolve() != path:
        raise ValueError(f'Unsafe generated directory: {path}')
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True)


def maintained_markdown(path: Path) -> bool:
    """Exclude generated build trees without hiding maintained source guides."""
    parts = path.relative_to(ROOT).parts
    if 'target' in parts or '__pycache__' in parts:
        return False
    if parts[:2] == ('bindings', 'python'):
        return not any(part == 'build' or part.endswith('.egg-info') for part in parts[2:])
    if parts[:2] == ('bindings', 'dotnet'):
        return not any(part in {'bin', 'obj'} for part in parts[2:])
    return True


def stage() -> int:
    summary = (ROOT / 'docs/SUMMARY.md').read_text(encoding='utf-8-sig')
    chapters = re.findall(r'\]\(([^)]+\.md)\)', summary)
    if len(chapters) != len(set(chapters)):
        raise ValueError('Duplicate chapter in docs/SUMMARY.md')
    discovered = {p.relative_to(ROOT).as_posix() for p in ROOT.glob('*.md')}
    for directory in ('docs', 'crates', 'fuzz', 'release-notes', 'bindings', 'drivers', 'examples', 'tests'):
        discovered.update(p.relative_to(ROOT).as_posix() for p in (ROOT / directory).rglob('*.md')
                          if maintained_markdown(p))
    discovered.discard('docs/SUMMARY.md')
    missing = discovered - set(chapters)
    if missing:
        raise ValueError('Add documentation to docs/SUMMARY.md: ' + ', '.join(sorted(missing)))
    clear_generated(STAGE)
    (STAGE / 'SUMMARY.md').write_text(summary, encoding='utf-8')
    for chapter in chapters:
        source = (ROOT / chapter).resolve()
        if not source.is_relative_to(ROOT) or chapter not in discovered:
            raise ValueError(f'Invalid chapter: {chapter}')
        destination = STAGE / chapter
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)
    # Keep published evidence URLs working while source lives with interoperability tests.
    # These aliases exist only in generated output, never as duplicate source trees.
    assets = (
        ('docs', 'docs'),
        ('tests/interop/evidence', 'tests/interop/evidence'),
        ('tests/interop/evidence', 'docs/interop'),
        ('examples/c', 'crates/openiec61850-ffi/examples'),
    )
    for source_directory, destination_directory in assets:
        asset_root = ROOT / source_directory
        for source in asset_root.rglob('*'):
            if source.is_file() and source.suffix in RAW_SUFFIXES:
                if not source.resolve().is_relative_to(asset_root.resolve()):
                    raise ValueError(f'External documentation asset: {source}')
                destination = STAGE / destination_directory / source.relative_to(asset_root)
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, destination)
    return len(chapters)


class Page(html.parser.HTMLParser):
    def __init__(self, text: str):
        super().__init__(convert_charrefs=True)
        self.ids: set[str] = set()
        self.links: list[str] = []
        self.optional_scripts: set[str] = set()
        self.redirect: str | None = None
        self.feed(text)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if tag == 'meta' and (attributes.get('http-equiv') or '').lower() == 'refresh':
            match = re.search(r'url\s*=\s*(.+)', attributes.get('content') or '', re.IGNORECASE)
            if match:
                self.redirect = match[1].strip()
                self.links.append(self.redirect)
        # rustdoc requests implementor indexes even for traits with no impls.
        # Those async indexes are optional; ordinary scripts remain mandatory.
        source = attributes.get('src', '') or ''
        if tag == 'script' and 'async' in attributes and '/trait.impl/' in source:
            self.optional_scripts.add(source)
        for key, value in attrs:
            if value is None:
                continue
            if key == 'id' or (tag == 'a' and key == 'name'):
                self.ids.add(urllib.parse.unquote(value))
            if key in ('href', 'src'):
                self.links.append(value)


class LinkResolver:
    """Cache filesystem facts for one immutable-site validation pass, never across runs."""
    def __init__(self, site: Path):
        self.root = site.resolve()
        self.targets: dict[Path, Path] = {}
        self.files: dict[Path, bool] = {}
        self.copy_attempts: set[Path] = set()

    def resolve(self, page: Path, link: str) -> tuple[Path, str] | None:
        url = urllib.parse.urlsplit(link)
        if url.scheme or url.netloc:
            return None
        path = urllib.parse.unquote(url.path)
        if path.startswith('/') or '\\' in path:
            raise ValueError(f'Non-portable link: {link}')
        candidate = page.parent / path if path else page
        if candidate not in self.targets:
            target = candidate.resolve()
            if not target.is_relative_to(self.root):
                raise ValueError(f'Link escapes site: {link}')
            if target.is_dir():
                target = (target / 'index.html').resolve()
                if not target.is_relative_to(self.root):
                    raise ValueError(f'Link escapes site: {link}')
            self.targets[candidate] = target
        return self.targets[candidate], urllib.parse.unquote(url.fragment)

    def is_file(self, target: Path, *, include_source: bool = False) -> bool:
        if target not in self.files:
            self.files[target] = target.is_file()
        if not self.files[target] and include_source and target not in self.copy_attempts:
            self.copy_attempts.add(target)
            copy_source_link(target)
            self.files[target] = target.is_file()
        return self.files[target]


def resolve_link(site: Path, page: Path, link: str) -> tuple[Path, str] | None:
    return LinkResolver(site).resolve(page, link)


def copy_source_link(target: Path) -> None:
    relative = target.relative_to(SITE)
    source = (ROOT / relative).resolve()
    if (relative.as_posix() in {'LICENSE-MIT', 'LICENSE-APACHE'}
            and source.parent == ROOT and source.is_file()):
        shutil.copyfile(source, target)
        return
    if (relative.parts[0] in {'crates', 'tools', 'docs', 'fuzz', 'release-notes', 'bindings', 'drivers', 'examples', 'tests'}
            and source.is_relative_to(ROOT / relative.parts[0])
            and source.is_file() and source.suffix in RAW_SUFFIXES):
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)


def check(site: Path = SITE, *, include_source: bool = False) -> None:
    site = site.resolve()
    if not (site / 'index.html').is_file():
        raise ValueError('No built site; run: python tools/docs.py build')
    resolver = LinkResolver(site)
    pages: dict[Path, Page] = {}
    for path in site.rglob('*.html'):
        target = path.resolve()
        if not target.is_relative_to(site):
            raise ValueError(f'HTML page escapes site: {path.relative_to(site)}')
        pages[target] = Page(path.read_text(encoding='utf-8'))
    errors: list[str] = []
    links = 0
    for path, page in pages.items():
        for link in page.links:
            links += 1
            try:
                resolved = resolver.resolve(path, link)
                if resolved is None:
                    continue
                target, fragment = resolved
                if not resolver.is_file(target, include_source=include_source):
                    if path.is_relative_to(site / 'api') and link in page.optional_scripts:
                        continue
                    raise ValueError(f'Missing target: {link}')
                # Re-export pages redirect to canonical rustdoc items and retain
                # the fragment. Validate against the destination, detecting loops.
                visited: set[Path] = set()
                while target in pages and pages[target].redirect:
                    if target in visited:
                        raise ValueError(f'Redirect cycle: {link}')
                    visited.add(target)
                    redirect = resolver.resolve(target, pages[target].redirect)
                    if redirect is None:
                        break
                    target, next_fragment = redirect
                    fragment = next_fragment or fragment
                    if not resolver.is_file(target):
                        raise ValueError(f'Missing redirect target: {link}')
                # rustdoc source ranges name two existing line anchors.
                if fragment and target in pages and fragment not in pages[target].ids:
                    bounds = re.fullmatch(r'(\d+)-(\d+)', fragment)
                    if (target.is_relative_to(site / 'api/src') and bounds
                            and int(bounds[1]) <= int(bounds[2])
                            and all(line in pages[target].ids for line in bounds.groups())):
                        continue
                    raise ValueError(f'Missing anchor: {link}')
            except ValueError as error:
                errors.append(f'{path.relative_to(site)}: {error}')
    if errors:
        raise ValueError('\n'.join(errors[:60]) + f'\n{len(errors)} broken links')
    print(f'Checked {len(pages)} HTML pages and {links} links.', flush=True)


class RustdocLinks(html.parser.HTMLParser):
    """Patch URL attributes without reserializing HTML or touching source text."""
    def __init__(self, text: str):
        super().__init__(convert_charrefs=False)
        self.lines = [0] + [m.end() for m in re.finditer('\n', text)]
        self.edits = []
        self.attributes = re.compile(
            r"""\b(?:href|src|data-root-path|data-static-root-path)\s*=\s*(["'])(.*?)\1""")
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        raw = self.get_starttag_text()
        line, column = self.getpos()
        offset = self.lines[line - 1] + column
        for match in self.attributes.finditer(raw):
            value = match[2]
            if value.startswith('../') and '\\' in value:
                self.edits.append((offset + match.start(2), offset + match.end(2),
                                   value.replace('\\', '/')))

    handle_startendtag = handle_starttag


def normalize_rustdoc_roots(api: Path) -> None:
    """Repair Windows rustdoc separators in generated URLs and head root paths.

    Keep source text and unrelated attributes byte-for-byte; the
    ordinary link checker still rejects malformed links outside this narrow fix.
    Head strings include rustdoc's inline font-loader URLs and root-path metadata.
    """
    parent_prefix = re.compile('(?<=["\'])(?:\\.\\.[\\\\/])+')
    for page in api.rglob('*.html'):
        text = page.read_bytes().decode('utf-8')
        if '\\' not in text:
            continue
        head, separator, body = text.partition('</head>')
        if not separator or '<meta name="generator" content="rustdoc">' not in head:
            continue
        normalized = parent_prefix.sub(lambda match: match[0].replace('\\', '/'), head)
        normalized += separator + body
        if '\\' in normalized:
            # Edits follow document order. Copy each span once, even on large
            # source pages with hundreds of Windows paths.
            parts = []
            cursor = 0
            for start, end, value in RustdocLinks(normalized).edits:
                parts.extend((normalized[cursor:start], value))
                cursor = end
            if parts:
                parts.append(normalized[cursor:])
                normalized = ''.join(parts)
        if normalized != text:
            page.write_bytes(normalized.encode('utf-8'))


def add_chapter_navigation(site: Path) -> None:
    """Link to actual mdBook heading IDs, avoiding a second maintained contents list."""
    for page in site.rglob('*.html'):
        if page.name == 'print.html':
            continue
        source = page.read_text(encoding='utf-8')
        main = re.search(r'<main>(.*?)</main>', source, re.S)
        if main is None:
            continue
        headings = re.findall(r'<h2 id="([^"]+)">(.*?)</h2>', main[1], re.S)
        if len(headings) < 6 or 'class="doc-hero"' in main[1]:
            continue
        links = []
        for anchor, label in headings:
            label = html.unescape(re.sub(r'<[^>]+>', '', label))
            links.append(f'<li><a href="#{html.escape(html.unescape(anchor), quote=True)}">'
                         f'{html.escape(label)}</a></li>')
        navigation = ('<details class="doc-contents"><summary>On this page</summary>'
                      '<nav aria-label="On this page"><ul>' + ''.join(links) +
                      '</ul></nav></details>')
        content = re.sub(r'(</h1>)', lambda match: match[1] + navigation,
                         main[1], count=1)
        page.write_text(source[:main.start(1)] + content + source[main.end(1):],
                        encoding='utf-8')


def install_languages(site: Path) -> None:
    """Share one set of anchors and examples across both reading languages."""
    folder = ROOT / 'docs/ru'
    reviewed = json.loads((folder / 'reviewed.json').read_text(encoding='utf-8'))
    for kind in ('book', 'api'):
        entries = json.loads((folder / f'{kind}.json').read_text(encoding='utf-8'))
        entries.update(reviewed)
        for key, value in entries.items():
            slots = r'⟦\d+⟧'
            if sorted(re.findall(slots, key)) != sorted(re.findall(slots, value)):
                raise ValueError(f'Broken Russian inline references: {key[:80]}')
            if key not in reviewed:
                before = re.findall(r'\d+', re.sub(slots, '', key))
                after = re.findall(r'\d+', re.sub(slots, '', value))
                if before != after:
                    raise ValueError(f'Unreviewed numeric change: {key[:80]}')
        payload = json.dumps(entries, ensure_ascii=False, separators=(',', ':'))
        if kind == 'book':
            headings = []
            for page in site.rglob('*.html'):
                if page.name in ('print.html', 'README.ru.html') or page.is_relative_to(site / 'api'):
                    continue
                content = page.read_text(encoding='utf-8')
                for anchor, body in re.findall(r'<h[1-4] id="([^"]+)">(.*?)</h[1-4]>', content, re.S):
                    name = html.unescape(re.sub(r'<[^>]+>', '', body))
                    href = page.relative_to(site).as_posix() + '#' + html.unescape(anchor)
                    headings.append((name, href))
            payload += ';window.iecSections=' + json.dumps(sorted(headings), ensure_ascii=False)
        (site / f'ru-{kind}.js').write_text('window.iecRussian=' + payload + ';', encoding='utf-8')
    shutil.copyfile(ROOT / 'docs/theme/language.js', site / 'language.js')
    for page in site.rglob('*.html'):
        if page.is_relative_to(site / 'api/src'):
            continue
        source = page.read_bytes()
        if b'<main' not in source or b'</head>' not in source:
            continue
        prefix = '../' * (len(page.relative_to(site).parts) - 1)
        tag = f'<script defer src="{prefix}language.js"></script>'.encode()
        page.write_bytes(source.replace(b'</head>', tag + b'</head>', 1))


def build(skip_api: bool) -> None:
    check_tool()
    count = stage()
    api_source = ROOT / 'target/doc'
    stamp = api_source / '.docs-complete'
    if skip_api:
        if not stamp.is_file():
            raise ValueError('--skip-api requires a previous successful full documentation build.')
    else:
        stamp.unlink(missing_ok=True)
        env = dict(os.environ)
        env['RUSTDOCFLAGS'] = env.get('RUSTDOCFLAGS', '') + ' -D warnings'
        env['CARGO_TARGET_DIR'] = str(ROOT / 'target')
        run('cargo', 'clean', '--doc', env=env)
        run('cargo', 'doc', '--locked', '--workspace', '--all-features', '--no-deps', env=env)
        stamp.write_text('API built successfully; rebuild after changing Rust code.\n', encoding='utf-8')
    clear_generated(SITE)
    run(str(MDBOOK), 'build', str(ROOT))
    add_chapter_navigation(SITE)
    shutil.copytree(api_source, SITE / 'api', ignore=shutil.ignore_patterns('.docs-complete'))
    normalize_rustdoc_roots(SITE / 'api')
    # mdBook copies the first nested chapter to the root without rebasing links.
    # Keep its canonical nested page and make the entry point a portable redirect.
    for destination, target in ((SITE / 'index.html', 'docs/index.html'),
                                (SITE / 'api/index.html', '../docs/API.html')):
        destination.write_text(
            '<!doctype html><html lang="en"><meta charset="utf-8">'
            '<title>open-libiec61850 documentation</title>'
            f'<meta http-equiv="refresh" content="0; url={target}">'
            f'<a href="{target}">Open documentation</a></html>', encoding='utf-8')
    install_languages(SITE)
    (SITE / '.nojekyll').touch()
    check(include_source=True)
    print(f'Built {count} handbook chapters plus Rust API: {SITE}', flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('install', help='Install checksum-verified mdBook into toolchains/mdbook/')
    builder = commands.add_parser('build', help='Build and validate handbook plus rustdoc')
    builder.add_argument('--skip-api', action='store_true', help='Reuse the previous API build for Markdown edits')
    commands.add_parser('check', help='Check links in the existing site')
    server = commands.add_parser('serve', help='Serve the built site on loopback; rebuild separately after edits')
    server.add_argument('--port', type=int, default=8000)
    args = parser.parse_args()
    if args.command == 'install':
        install()
    elif args.command == 'build':
        build(args.skip_api)
    elif args.command == 'check':
        check()
    else:
        if not (SITE / 'index.html').is_file():
            raise ValueError('Build documentation before serving it.')
        handler = lambda *a, **kw: http.server.SimpleHTTPRequestHandler(*a, directory=str(SITE), **kw)
        with http.server.ThreadingHTTPServer(('127.0.0.1', args.port), handler) as httpd:
            print(f'Documentation: http://127.0.0.1:{args.port} (Ctrl+C to stop)', flush=True)
            try:
                httpd.serve_forever()
            except KeyboardInterrupt:
                pass


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
