const reduced = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches;

function themeToggle() {
  const root = document.documentElement;
  document.querySelectorAll<HTMLButtonElement>('[data-theme-toggle]').forEach((btn) => {
    const sync = () => {
      const next = root.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      btn.setAttribute('aria-label', `Switch to ${next} theme`);
    };
    sync();
    btn.addEventListener('click', () => {
      const next = root.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      root.setAttribute('data-theme', next);
      try {
        localStorage.setItem('theme', next);
      } catch {
        /* storage blocked: keep the choice for this page only */
      }
      sync();
    });
  });
}

function tabs() {
  document.querySelectorAll<HTMLElement>('[data-tabs]').forEach((box) => {
    const list = box.querySelector<HTMLElement>('[role="tablist"]');
    if (!list) return;
    const tabEls = Array.from(list.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
    const select = (tab: HTMLButtonElement, focus = false) => {
      tabEls.forEach((t) => {
        const on = t === tab;
        t.setAttribute('aria-selected', String(on));
        t.tabIndex = on ? 0 : -1;
        const panel = document.getElementById(t.getAttribute('aria-controls') || '');
        if (panel) panel.hidden = !on;
      });
      if (focus) tab.focus();
    };
    tabEls.forEach((t, i) => {
      t.addEventListener('click', () => select(t));
      t.addEventListener('keydown', (e) => {
        let j = -1;
        if (e.key === 'ArrowRight') j = (i + 1) % tabEls.length;
        else if (e.key === 'ArrowLeft') j = (i - 1 + tabEls.length) % tabEls.length;
        else if (e.key === 'Home') j = 0;
        else if (e.key === 'End') j = tabEls.length - 1;
        if (j >= 0) {
          e.preventDefault();
          select(tabEls[j], true);
        }
      });
    });
  });
}

function copyButtons() {
  document.querySelectorAll<HTMLButtonElement>('[data-copy]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const text = btn.dataset.copy || '';
      const lbl = btn.querySelector('.lbl');
      let ok = false;
      try {
        await navigator.clipboard.writeText(text);
        ok = true;
      } catch {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        try {
          ok = document.execCommand('copy');
        } catch {
          ok = false;
        }
        ta.remove();
      }
      if (lbl) {
        lbl.textContent = ok ? 'Copied' : 'Press Ctrl+C';
        window.setTimeout(() => (lbl.textContent = 'Copy'), 1800);
      }
    });
  });
}

function terminal() {
  const term = document.querySelector<HTMLElement>('[data-term]');
  if (!term) return;
  const lines = Array.from(term.querySelectorAll<HTMLElement>('.tl'));
  const texts = lines.map((l) => l.querySelector<HTMLElement>('.tx')?.textContent ?? '');
  const replay = term.querySelector<HTMLButtonElement>('[data-replay]');
  let run = 0;

  const showAll = () => {
    run++;
    term.classList.remove('is-anim');
    lines.forEach((l, i) => {
      const tx = l.querySelector<HTMLElement>('.tx');
      if (tx) tx.textContent = texts[i];
      l.classList.add('on');
    });
  };

  const sleep = (ms: number) => new Promise((r) => window.setTimeout(r, ms));

  const play = async () => {
    if (reduced()) return showAll();
    const id = ++run;
    term.classList.add('is-anim');
    lines.forEach((l) => l.classList.remove('on'));
    for (let i = 0; i < lines.length; i++) {
      if (id !== run) return;
      const l = lines[i];
      const tx = l.querySelector<HTMLElement>('.tx');
      const kind = l.dataset.k;
      l.classList.add('on');
      if (kind === 'cmd' && tx) {
        const full = texts[i];
        tx.textContent = '';
        await sleep(380);
        for (let c = 1; c <= full.length; c++) {
          if (id !== run) return;
          tx.textContent = full.slice(0, c);
          await sleep(full.length > 60 ? 11 : 22);
        }
        await sleep(260);
      } else {
        await sleep(kind === 'note' ? 420 : 160);
      }
    }
    if (id === run) term.classList.remove('is-anim');
  };

  replay?.addEventListener('click', () => {
    play();
  });

  if (reduced()) return showAll();
  term.classList.add('is-anim');
  const io = new IntersectionObserver(
    (entries) => {
      if (entries.some((e) => e.isIntersecting)) {
        io.disconnect();
        play();
      }
    },
    { threshold: 0.25 },
  );
  io.observe(term);
}

function reveal() {
  const els = document.querySelectorAll<HTMLElement>('.reveal');
  if (reduced() || !('IntersectionObserver' in window)) {
    els.forEach((e) => e.classList.add('in'));
    return;
  }
  const io = new IntersectionObserver(
    (entries) => {
      entries.forEach((e) => {
        if (e.isIntersecting) {
          e.target.classList.add('in');
          io.unobserve(e.target);
        }
      });
    },
    { rootMargin: '0px 0px -8% 0px', threshold: 0.05 },
  );
  els.forEach((e) => io.observe(e));
}

export function init() {
  themeToggle();
  tabs();
  copyButtons();
  terminal();
  reveal();
  menu();
  search();
  docsCode();
}

function menu() {
  const btn = document.querySelector<HTMLButtonElement>('[data-menu-toggle]');
  const panel = document.getElementById('mobile-menu');
  if (!btn || !panel) return;
  const set = (open: boolean) => {
    btn.setAttribute('aria-expanded', String(open));
    btn.setAttribute('aria-label', open ? 'Close menu' : 'Open menu');
    panel.hidden = !open;
  };
  btn.addEventListener('click', () => set(btn.getAttribute('aria-expanded') !== 'true'));
  panel.addEventListener('click', (e) => {
    if ((e.target as HTMLElement).closest('a')) set(false);
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && !panel.hidden) {
      set(false);
      btn.focus();
    }
  });
}

interface PagefindResult {
  data: () => Promise<{ url: string; excerpt: string; meta: { title?: string } }>;
}
interface Pagefind {
  search: (q: string) => Promise<{ results: PagefindResult[] }>;
  init?: () => Promise<void>;
}

function search() {
  const dlg = document.querySelector<HTMLDialogElement>('[data-search]');
  const input = document.querySelector<HTMLInputElement>('[data-search-input]');
  const list = document.querySelector<HTMLUListElement>('[data-search-results]');
  const status = document.querySelector<HTMLElement>('[data-search-status]');
  if (!dlg || !input || !list || !status) return;
  let pf: Pagefind | null = null;
  let seq = 0;
  const load = async () => {
    if (pf) return pf;
    const path = '/pagefind/pagefind.js';
    pf = (await import(/* @vite-ignore */ path)) as Pagefind;
    await pf.init?.();
    return pf;
  };
  const open = () => {
    if (dlg.open) return;
    dlg.showModal();
    input.select();
    load().catch(() => {
      status.textContent = 'Search is not available right now. The docs pages are listed in the sidebar.';
    });
  };
  const run = async () => {
    const q = input.value.trim();
    const id = ++seq;
    if (!q) {
      list.replaceChildren();
      status.textContent = 'Type to search every docs page.';
      return;
    }
    try {
      const lib = await load();
      const res = await lib.search(q);
      const items = await Promise.all(res.results.slice(0, 8).map((r) => r.data()));
      if (id !== seq) return;
      list.replaceChildren(
        ...items.map((d) => {
          const li = document.createElement('li');
          const a = document.createElement('a');
          a.href = d.url.replace(/\.html(?=$|#)/, '').replace(/\/index$/, '');
          const t = document.createElement('span');
          t.className = 't';
          t.textContent = (d.meta.title || a.pathname).replace(/ \| KryptCode docs$/, '');
          const x = document.createElement('span');
          x.className = 'x';
          // Pagefind escapes page text and only adds <mark> around matches.
          x.innerHTML = d.excerpt;
          a.append(t, x);
          li.append(a);
          return li;
        }),
      );
      status.textContent = items.length ? `${res.results.length} result${res.results.length === 1 ? '' : 's'}` : 'No results. Try another word.';
    } catch {
      if (id === seq) status.textContent = 'Search is not available right now. The docs pages are listed in the sidebar.';
    }
  };
  let timer = 0;
  input.addEventListener('input', () => {
    window.clearTimeout(timer);
    timer = window.setTimeout(run, 120);
  });
  input.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown') {
      const first = list.querySelector<HTMLAnchorElement>('a');
      if (first) {
        e.preventDefault();
        first.focus();
      }
    }
  });
  list.addEventListener('keydown', (e) => {
    const links = Array.from(list.querySelectorAll<HTMLAnchorElement>('a'));
    const i = links.indexOf(document.activeElement as HTMLAnchorElement);
    if (i < 0) return;
    if (e.key === 'ArrowDown' && i < links.length - 1) {
      e.preventDefault();
      links[i + 1].focus();
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      (i === 0 ? input : links[i - 1]).focus();
    }
  });
  document.querySelectorAll('[data-search-open]').forEach((b) => b.addEventListener('click', open));
  document.querySelectorAll('[data-search-close]').forEach((b) => b.addEventListener('click', () => dlg.close()));
  dlg.addEventListener('click', (e) => {
    if (e.target === dlg) dlg.close();
  });
  document.addEventListener('keydown', (e) => {
    const typing = (e.target as HTMLElement).closest('input, textarea, [contenteditable="true"]');
    if ((e.key === 'k' && (e.metaKey || e.ctrlKey)) || (e.key === '/' && !typing)) {
      e.preventDefault();
      open();
    }
  });
}

async function copyText(text: string) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

function docsCode() {
  document.querySelectorAll<HTMLPreElement>('.prose pre').forEach((pre) => {
    const wrap = document.createElement('div');
    wrap.className = 'pre-wrap';
    pre.replaceWith(wrap);
    wrap.append(pre);
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'copy-btn';
    btn.setAttribute('aria-label', 'Copy code');
    btn.textContent = 'Copy';
    btn.addEventListener('click', async () => {
      const ok = await copyText(pre.innerText.replace(/\n$/, ''));
      btn.textContent = ok ? 'Copied' : 'Press Ctrl+C';
      window.setTimeout(() => (btn.textContent = 'Copy'), 1800);
    });
    wrap.append(btn);
  });
  document.querySelectorAll<HTMLButtonElement>('[data-copy-page]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const lbl = btn.querySelector('.lbl');
      let ok = false;
      try {
        const res = await fetch(btn.dataset.copyPage || '');
        ok = res.ok && (await copyText(await res.text()));
      } catch {
        ok = false;
      }
      if (lbl) {
        lbl.textContent = ok ? 'Copied' : 'Copy failed';
        window.setTimeout(() => (lbl.textContent = 'Copy page'), 1800);
      }
    });
  });
}
