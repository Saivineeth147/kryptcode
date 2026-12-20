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
}
