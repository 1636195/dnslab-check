(() => {
  const all = selector => [...document.querySelectorAll(selector)];
  const id = key => document.getElementById(key);
  const health = id('health');
  const mode = health.dataset.mode;
  const titles = {home:'Estado de la red', events:'Incidencias', history:'Historial'};
  const args = new URLSearchParams(location.hash.slice(1));
  const read = (key, values) => values.includes(args.get(key)) ? args.get(key) : values[0];
  let view = read('v', Object.keys(titles));
  let days = read('d', ['1','7','30']);
  let proto = read('p', ['UDP','TCP']);
  let dark = args.has('t') ? args.get('t') === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
  const save = () => {
    const open = all('details[open]').map(e => e.id).join(',');
    const hash = new URLSearchParams({v:view, d:days, p:proto, t:dark?'dark':'light', open});
    try { history.replaceState(null, '', '#'+hash); }
    catch { location.hash = hash.toString(); }
  };
  function render() {
    document.body.classList.toggle('dark',dark);
    id('theme').textContent = dark ? '☀ Claro' : '☾ Oscuro';
    id('title').textContent = titles[view];
    id('range').hidden = view === 'events';
    id('protocol').hidden = view !== 'home';
    all('[data-page]').forEach(e => e.hidden = e.dataset.page !== view);
    all('[data-days]').forEach(e => e.hidden = e.dataset.days !== days);
    all('[data-proto]').forEach(e => e.hidden = e.dataset.proto !== proto);
    for(const [selector, field, value] of [['[data-view]','view',view],['[data-days-choice]','daysChoice',days],['[data-p]','p',proto]]) {
      all(selector).forEach(e => e.setAttribute('aria-pressed',String(e.dataset[field]===value)));
    }
  }
  all('details').forEach(e => {
    e.open = (args.get('open') || '').split(',').includes(e.id);
    e.addEventListener('toggle',save);
  });
  all('button').forEach(b => b.addEventListener('click', () => {
    const d = b.dataset;
    if (d.example) {
      const note = id(d.example);
      note.hidden = false;
      note.closest('details').open = true;
      note.scrollIntoView({block:'center'});
      return;
    }
    if (d.diagnose) {
      const box = id(d.diagnose);
      box.open = true;
      box.querySelector('summary').focus();
      box.scrollIntoView({block:'center'});
      return;
    }
    if (d.view) { view = d.view; window.scrollTo(0,0); }
    if (d.daysChoice) days = d.daysChoice;
    if (d.p) proto = d.p;
    if (b.id === 'theme') dark = !dark;
    render();
    if (d.view) id("title").focus({preventScroll:true});
    save();
  }));
  render();
  if (mode === 'live') {
    const age = id('age');
    const original = age.textContent;
    function tick() {
      const seconds = Math.floor(Date.now()/1000 - Number(age.dataset.last));
      age.textContent = seconds >= 0 && seconds < 3600 ?
        'Última prueba hace ' + (seconds<60 ? seconds+' s' : Math.floor(seconds/60)+' min') : original;
    }
    tick();
    setInterval(tick,1000);
    setTimeout(() => location.reload(),60000);
  }
})();
