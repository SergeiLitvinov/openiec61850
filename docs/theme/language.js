/* Walk prose only. Placeholders move existing inline nodes without changing links or code. */
function handbookText(root, visit) {
    if (!root || root.matches("pre, code, kbd, samp, script, style, svg, math, [data-language]")) return;
    let group = [];
    function flush() {
        const inline = [];
        const raw = group.map(n => n.nodeType === 3 ? n.textContent : "⟦" + (inline.push(n) - 1) + "⟧").join("");
        const key = raw.replace(/\s+/g, " ").trim();
        if (/[A-Za-z]{2}/.test(key)) {
            const translated = visit(key);
            if (translated && translated !== key) {
                const parts = (raw.match(/^\s*/)[0] + translated + raw.match(/\s*$/)[0]).split(/⟦(\d+)⟧/);
                const slots = parts.filter((_, i) => i % 2).map(Number);
                if (slots.length === inline.length && inline.every((_, i) => slots.includes(i))) {
                    const marker = root.ownerDocument.createComment("");
                    root.insertBefore(marker, group[0]);
                    group.forEach(n => n.remove());
                    parts.forEach((part, i) => root.insertBefore(i % 2 ? inline[Number(part)] :
                        root.ownerDocument.createTextNode(part), marker));
                    marker.remove();
                }
            }
        }
        group = [];
    }
    for (const n of Array.from(root.childNodes)) {
        if (n.nodeType === 3) group.push(n);
        else if (n.nodeType === 1) {
            if (/^(A|CODE|STRONG|EM|B|I|KBD|SPAN|SUP|SUB|SAMP)$/.test(n.tagName)) group.push(n);
            else flush();
            handbookText(n, visit);
        } else flush();
    }
    flush();
}
function proseRoots(doc, api) {
    return api ? [...doc.querySelectorAll(".docblock, .docblock-short, .desc, dd")].filter(
        n => !n.parentElement.closest(".docblock, .docblock-short, .desc, dd")) :
        [...doc.querySelectorAll("main")];
}
if (typeof module !== "undefined") module.exports = {handbookText, proseRoots};

if (typeof window !== "undefined" && document.currentScript) {
    const base = new URL(".", document.currentScript.src);
    window.addEventListener("DOMContentLoaded", () => {
        const current = new URL(location.href);
        const api = !!document.querySelector('meta[name="generator"][content="rustdoc"]');
        const main = document.querySelector("main");
        if (!main) return;
        const overview = ["README.html", "README.ru.html"].find(
            name => new URL(name, base).pathname === current.pathname);
        let saved;
        try { saved = localStorage.getItem("iec-lang"); } catch {}
        const ru = (current.searchParams.get("lang") ||
            (overview === "README.ru.html" ? "ru" : saved)) === "ru";
        const lang = ru ? "ru" : "en";
        try { localStorage.setItem("iec-lang", lang); } catch {}
        const pathFor = code => new URL(code === "ru" ? "README.ru.html" : "README.html", base).pathname;
        const pairs = [["what-you-can-build","возможности"],["scope-of-001","предварительный-выпуск-001"],
            ["start","первый-обмен"],["documentation","документация"],["license-and-contributions","лицензия"]];
        function destination(code) {
            const url = new URL(location.href);
            if (overview) {
                url.pathname = pathFor(code);
                const pair = pairs.find(p => p.includes(decodeURIComponent(url.hash.slice(1))));
                if (pair) url.hash = pair[code === "ru" ? 1 : 0];
            }
            url.searchParams.set("lang", code);
            return url;
        }
        if (overview && current.pathname !== pathFor(lang)) {
            location.replace(destination(lang));
            return;
        }
        const nav = document.createElement("nav");
        nav.dataset.language = lang;
        nav.setAttribute("aria-label", "Language / Язык");
        nav.style.cssText = "display:flex;gap:4px;align-items:center;justify-content:flex-end;flex-wrap:wrap;margin:10px 0;font:600 14px system-ui";
        for (const code of ["en","ru"]) {
            const a = document.createElement("a");
            a.href = destination(code);
            a.addEventListener("click", () => { a.href = destination(code); });
            a.lang = code;
            a.title = code === "ru" ? "Русский" : "English";
            a.textContent = code.toUpperCase();
            a.style.cssText = "padding:6px 12px;border:1px solid #57999c;border-radius:9px;text-decoration:none";
            if (code === lang) {
                a.setAttribute("aria-current","true");
                a.style.background = "#102c42";
                a.style.color = "#72ead4";
            }
            nav.append(a);
        }
        main.prepend(nav);
        if (overview) {
            for (const link of main.querySelectorAll('a[href]')) {
                const path = new URL(link.href).pathname;
                if (path === pathFor(ru ? "en" : "ru")) link.href = destination(ru ? "en" : "ru");
            }
        }
        if (!ru) return;
        // Select the catalogue locally. No text is sent to a translation service.
        const script = document.createElement("script");
        script.src = new URL(api ? "ru-api.js" : "ru-book.js", base);
        const label = document.createElement("small");
        nav.prepend(label);
        label.textContent = "Загрузка перевода…";
        script.onerror = () => { label.textContent = "Перевод недоступен"; };
        script.onload = () => {
            const table = window.iecRussian;
            const lookup = key => Object.hasOwn(table,key) ? table[key] : null;
            if (!overview) {
                const roots = proseRoots(document,api);
                const originals = new Map();
                for (const root of roots) {
                    for (const block of [root,...root.querySelectorAll("p, li, td, dd")]) {
                        if (block.matches("p, li, td, dd") && !block.querySelector("p, li, td, dd, pre"))
                            originals.set(block,block.textContent);
                    }
                    handbookText(root,lookup);
                }
                const compare = document.createElement("button");
                compare.type = "button";
                compare.textContent = "RU + EN";
                compare.title = "Показать оригинал рядом с переводом";
                compare.style.cssText = "background:transparent;color:inherit;border:1px solid #57999c;border-radius:9px;padding:6px 12px;cursor:pointer";
                compare.setAttribute("aria-pressed","false");
                const copies = [];
                compare.onclick = () => {
                    const show = compare.getAttribute("aria-pressed") !== "true";
                    compare.setAttribute("aria-pressed",String(show));
                    compare.textContent = show ? "Скрыть EN" : "RU + EN";
                    if (!show) {
                        copies.splice(0).forEach(n => n.remove());
                        return;
                    }
                    for (const [block,text] of originals) {
                        if (text === block.textContent) continue;
                        const original = document.createElement("span");
                        original.lang = "en";
                        original.style.cssText = "display:block;border-left:2px solid #57999c;padding-left:.8em;margin-top:.4em;font-size:.92em";
                        original.textContent = text;
                        block.append(original);
                        copies.push(original);
                    }
                };
                nav.append(compare);
            }
            handbookText(document.querySelector("mdbook-sidebar-scrollbox"), key => {
                const prefix = "⟦0⟧ ";
                if (!key.startsWith(prefix)) return lookup(key);
                const title = key.slice(prefix.length);
                return prefix + (lookup(title) || title);
            });
            document.documentElement.lang = "ru";
            const home = current.pathname === new URL("docs/index.html",base).pathname;
            label.textContent = overview || home ? "" : "Автоперевод · оригинал EN";
            if (home) document.querySelector(".doc-logo").alt = "Синусоида переменного тока и цифровой импульс в контуре микросхемы";
            const search = document.querySelector("#mdbook-searchbar");
            if (search) search.placeholder = "Поиск по английскому оригиналу";
            if (!api) {
                const box = document.createElement("details");
                box.className = "section-picker";
                const title = document.createElement("summary");
                title.textContent = "Найти раздел";
                const input = document.createElement("input");
                input.type = "search";
                input.placeholder = "Например, отчёты или MMS";
                input.setAttribute("aria-label","Поиск разделов");
                const list = document.createElement("ul");
                list.setAttribute("aria-live","polite");
                const fold = s => s.toLowerCase().replaceAll("ё","е");
                input.addEventListener("input", () => {
                    list.replaceChildren();
                    const q = fold(input.value.trim());
                    if (!q) return;
                    for (const [en, href] of window.iecSections) {
                        const name = lookup(en) || en;
                        if (!fold(en+" "+name).includes(q)) continue;
                        const item = document.createElement("li"), link = document.createElement("a");
                        link.href = new URL(href, base);
                        link.textContent = name + " · " + href.split("#")[0].replace(".html","");
                        item.append(link);
                        list.append(item);
                        if (list.children.length === 12) break;
                    }
                    if (!list.children.length) list.textContent = "Раздел не найден";
                });
                box.append(title, input, list);
                nav.before(box);
            }
            if (location.hash) document.getElementById(decodeURIComponent(location.hash.slice(1)))?.scrollIntoView();
        };
        document.head.append(script);
    });
}
