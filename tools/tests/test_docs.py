"""Regression checks for portable links and fail-closed documentation validation."""
import contextlib
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('documentation', Path(__file__).parents[1] / 'docs.py')
DOCS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DOCS)


class SiteLinks(unittest.TestCase):
    def test_locale_assets_and_inline_references(self):
        self.write('docs/ru/reviewed.json', '{"Read ⟦0⟧":"Прочитать ⟦0⟧"}')
        self.write('docs/ru/book.json', '{"Read ⟦0⟧":"Чтение ⟦0⟧"}')
        self.write('docs/ru/api.json', '{}')
        self.write('docs/theme/language.js', '// test')
        content = '<head></head><main><h1 id="read">Read</h1></main>'
        self.write('site/docs/example.html', content)
        self.write('site/api/src/file.html', content)
        with patch.object(DOCS, 'ROOT', self.site):
            site = self.site / 'site'
            DOCS.install_languages(site)
            self.assertIn('../language.js', (site / 'docs/example.html').read_text())
            self.assertEqual(content, (site / 'api/src/file.html').read_text())
            catalog = (site / 'ru-book.js').read_text(encoding='utf-8')
            self.assertIn('Прочитать ⟦0⟧', catalog)
            self.assertIn('docs/example.html#read', catalog)
            self.write('docs/ru/reviewed.json', '{"Read ⟦0⟧":"Прочитать"}')
            with self.assertRaisesRegex(ValueError, 'inline references'):
                DOCS.install_languages(site)

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.site = Path(self.temporary.name).resolve()

    def write(self, name, text):
        path = self.site / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')
        return path

    def check(self):
        with contextlib.redirect_stdout(io.StringIO()):
            DOCS.check(self.site)

    def test_nested_book_to_api_link_and_encoded_fragment(self):
        self.write('index.html', '<a href="docs/guide.html">Guide</a>')
        self.write('docs/guide.html', '<a href="../api/crate/index.html#some%20item">API</a>')
        self.write('api/crate/index.html', '<h1 id="some item">API</h1>')
        self.check()

    def test_missing_page_fails(self):
        self.write('index.html', '<a href="missing.html">Missing</a>')
        with self.assertRaisesRegex(ValueError, 'Missing target'):
            self.check()

    def test_many_fragments_resolve_and_stat_the_target_once(self):
        self.write('index.html', ''.join(f'<a href="target.html#item{i}">Item</a>' for i in range(500)))
        target = self.write('target.html', ''.join(f'<h2 id="item{i}">Item</h2>' for i in range(500)))
        resolves, stats = [], []
        original_resolve, original_is_file = Path.resolve, Path.is_file

        def resolve(path, *args, **kwargs):
            resolves.append(path)
            return original_resolve(path, *args, **kwargs)

        def is_file(path):
            stats.append(path)
            return original_is_file(path)

        with patch.object(Path, 'resolve', resolve), patch.object(Path, 'is_file', is_file):
            self.check()
        # One canonicalization while loading pages and one for the distinct link path.
        self.assertEqual(resolves.count(target), 2)
        self.assertEqual(stats.count(target), 1)
        self.write('index.html', '<a href="target.html#missing">Invalid</a>')
        with self.assertRaisesRegex(ValueError, 'Missing anchor'):
            self.check()

    def test_cache_does_not_hide_deleted_target_on_next_run(self):
        self.write('index.html', '<img src="asset.svg">')
        asset = self.write('asset.svg', '<svg/>')
        self.check()
        asset.unlink()
        with self.assertRaisesRegex(ValueError, 'Missing target'):
            self.check()

    def test_source_copy_updates_file_cache_without_repeated_copy(self):
        self.write('index.html', '<a href="code.rs">Source</a>' * 20)
        target = self.site / 'code.rs'

        def copy(path):
            self.assertEqual(path, target)
            target.write_text('// original fixture', encoding='utf-8')

        with patch.object(DOCS, 'copy_source_link', side_effect=copy) as copier:
            with contextlib.redirect_stdout(io.StringIO()):
                DOCS.check(self.site, include_source=True)
        self.assertEqual(copier.call_count, 1)
        self.check()

    def test_directory_index_symlink_resolution_cannot_escape_site(self):
        published = self.site / 'published'
        page = self.write('published/index.html', '<a href="guide/">Guide</a>')
        index = self.write('published/guide/index.html', 'Guide')
        outside = self.write('outside.html', 'Outside')
        original = Path.resolve

        def resolve(path, *args, **kwargs):
            return outside if path == index else original(path, *args, **kwargs)

        # Simulate a symlink without requiring Windows symlink privileges.
        with patch.object(Path, 'resolve', resolve):
            with self.assertRaisesRegex(ValueError, 'Link escapes site'):
                DOCS.LinkResolver(published).resolve(page, 'guide/')
            with self.assertRaisesRegex(ValueError, 'HTML page escapes site'):
                DOCS.check(published)

    def test_missing_api_fragment_from_handbook_fails(self):
        self.write('index.html', '<a href="api/crate/index.html#removed">API</a>')
        self.write('api/crate/index.html', '<h1 id="present">API</h1>')
        with self.assertRaisesRegex(ValueError, 'Missing anchor'):
            self.check()

    def test_external_urls_are_not_fetched(self):
        self.write('index.html', '<a href="https://invalid.example/missing">Web</a><img src="data:image/png;base64,AA==">')
        self.check()

    def test_escape_and_absolute_paths_fail(self):
        for link in ('../outside.html', '%2e%2e/outside.html', '/index.html', 'folder%5cfile.html'):
            with self.subTest(link=link):
                self.write('index.html', f'<a href="{link}">Bad</a>')
                with self.assertRaises(ValueError):
                    self.check()

    def test_directory_links_and_named_anchors(self):
        self.write('index.html', '<a href="guide/#section">Guide</a>')
        self.write('guide/index.html', '<a name="section"></a>')
        self.check()

    def test_missing_asset_fails(self):
        self.write('index.html', '<img src="missing.svg">')
        with self.assertRaisesRegex(ValueError, 'Missing target'):
            self.check()

    def test_percent_encoded_rustdoc_identifier(self):
        self.write('index.html', '<a href="api/item.html#impl-From%3CT%3E">Impl</a>')
        self.write('api/item.html', '<h2 id="impl-From%3CT%3E">Impl</h2>')
        self.check()

    def test_rustdoc_source_range_checks_both_endpoints(self):
        self.write('index.html', '<a href="api/src/crate/lib.rs.html#10-12">Source</a>')
        self.write('api/src/crate/lib.rs.html', '<a id="10"></a><a id="12"></a>')
        self.check()
        self.write('index.html', '<a href="api/src/crate/lib.rs.html#10-999">Source</a>')
        with self.assertRaisesRegex(ValueError, 'Missing anchor'):
            self.check()

    def test_rustdoc_reexport_redirect_retains_fragment(self):
        self.write('index.html', '<a href="api/reexport.html#method.read">Read</a>')
        self.write('api/reexport.html', '<meta http-equiv="refresh" content="0;URL=item.html">')
        self.write('api/item.html', '<h2 id="method.read">Read</h2>')
        self.check()

    def test_redirect_cycle_fails(self):
        self.write('index.html', '<meta http-equiv="refresh" content="0;URL=index.html">')
        with self.assertRaisesRegex(ValueError, 'Redirect cycle'):
            self.check()

    def test_only_rustdoc_async_implementor_indexes_are_optional(self):
        self.write('index.html', '<a href="api/trait.html">Trait</a>')
        self.write('api/trait.html', '<script src="../trait.impl/trait.js" async></script>')
        self.check()
        self.write('api/trait.html', '<script src="missing.js" async></script>')
        with self.assertRaisesRegex(ValueError, 'Missing target'):
            self.check()

    def test_windows_rustdoc_roots_preserve_source_and_descriptions(self):
        root = '../..\\../'
        head = ('<head><meta name="generator" content="rustdoc">'
                '<meta name="description" content="source\\path">'
                f'<link href="{root}static.files/main.css">'
                f'<meta data-root-path="{root}" data-static-root-path="{root}static.files/">'
                f'<script>const font = "<link href=\'{root}font.woff2\'>";</script></head>')
        body = '<body><code>let path = "../..\\../";</code></body>'
        body += '<a href="../../../src/crate/nested' + chr(92) + 'file.rs.html#4-18">source</a>'
        expected_body = body.replace('nested' + chr(92) + 'file.rs', 'nested/file.rs')
        page = self.write('api/src/deep.html', head + body)
        ordinary = self.write('ordinary.html', head.replace('content="rustdoc"', 'content="other"'))
        before = ordinary.read_text(encoding='utf-8')
        DOCS.normalize_rustdoc_roots(self.site)
        fixed = page.read_text(encoding='utf-8')
        self.assertIn('href="../../../static.files/main.css"', fixed)
        self.assertIn('data-root-path="../../../"', fixed)
        self.assertIn('data-static-root-path="../../../static.files/"', fixed)
        self.assertIn("href='../../../font.woff2'", fixed)
        self.assertIn('content="source\\path"', fixed)
        self.assertTrue(fixed.endswith(expected_body))
        self.assertEqual(ordinary.read_text(encoding='utf-8'), before)

    def test_rustdoc_multiple_links_and_clean_page_fast_path(self):
        head = '<head><meta name="generator" content="rustdoc"></head>'
        body = '<a href="../one\\a">A</a>\n<img src="../two\\b"><a href="../three\\c">C</a>'
        page = self.write('api/page.html', head + body)
        expected = page.read_bytes().replace(b'\\', b'/')
        DOCS.normalize_rustdoc_roots(self.site)
        self.assertEqual(page.read_bytes(), expected)
        with patch.object(DOCS, 'RustdocLinks', side_effect=AssertionError):
            DOCS.normalize_rustdoc_roots(self.site)

    def test_cleanup_rejects_arbitrary_directory(self):
        sentinel = self.write('keep.txt', 'preserve')
        with self.assertRaisesRegex(ValueError, 'Unsafe generated directory'):
            DOCS.clear_generated(self.site)
        self.assertEqual(sentinel.read_text(), 'preserve')

    def test_generated_binding_guides_are_not_source_chapters(self):
        for name in ('bindings/python/build/lib/README.md',
                     'bindings/python/package.egg-info/README.md',
                     'bindings/dotnet/obj/README.md',
                     'bindings/dotnet/Smoke/bin/README.md',
                     'crates/example/target/README.md'):
            with self.subTest(name=name):
                self.assertFalse(DOCS.maintained_markdown(DOCS.ROOT / name))
        for name in ('bindings/README.md', 'bindings/python/README.md',
                     'crates/example/build/README.md'):
            self.assertTrue(DOCS.maintained_markdown(DOCS.ROOT / name))

    def test_relocated_evidence_keeps_original_bytes_and_published_alias(self):
        root = self.site / 'source'
        self.write('source/docs/SUMMARY.md', '[Home](docs/index.md)')
        self.write('source/docs/index.md', '# Home')
        evidence = self.write('source/tests/interop/evidence/run/vector.hex', '')
        payload = b'01 02\r\n00 ff\r\n'
        evidence.write_bytes(payload)
        example = self.write('source/examples/c/client.c', 'int main(void) { return 0; }')
        stage = root / 'target/docs-src'
        with patch.object(DOCS, 'ROOT', root), patch.object(DOCS, 'STAGE', stage):
            self.assertEqual(DOCS.stage(), 1)
        for name in ('tests/interop/evidence/run/vector.hex', 'docs/interop/run/vector.hex'):
            self.assertEqual((stage / name).read_bytes(), payload)
        self.assertEqual((stage / 'crates/openiec61850-ffi/examples/client.c').read_bytes(),
                         example.read_bytes())
        self.assertEqual(evidence.read_bytes(), payload)

    def test_examples_and_test_guides_require_summary_entries(self):
        root = self.site / 'source'
        self.write('source/docs/SUMMARY.md', '[Home](docs/index.md)')
        self.write('source/docs/index.md', '# Home')
        self.write('source/examples/README.md', '# Examples')
        self.write('source/tests/README.md', '# Tests')
        with patch.object(DOCS, 'ROOT', root):
            with self.assertRaisesRegex(ValueError, 'examples/README.md, tests/README.md'):
                DOCS.stage()

    def test_only_project_license_files_are_copied_from_root(self):
        self.write('source/LICENSE-MIT', 'project license')
        self.write('source/private.zip', 'external input')
        self.write('source/.standards/LICENSE-MIT', 'external license')
        self.write('site/index.html', 'site')
        with patch.object(DOCS, 'ROOT', self.site / 'source'), \
                patch.object(DOCS, 'SITE', self.site / 'site'):
            for name in ('LICENSE-MIT', 'private.zip', '.standards/LICENSE-MIT'):
                DOCS.copy_source_link(DOCS.SITE / name)
        self.assertEqual((self.site / 'site/LICENSE-MIT').read_text(), 'project license')
        self.assertFalse((self.site / 'site/private.zip').exists())
        self.assertFalse((self.site / 'site/.standards/LICENSE-MIT').exists())


if __name__ == '__main__':
    unittest.main()
