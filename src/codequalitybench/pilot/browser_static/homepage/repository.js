const carousel = document.querySelector('[data-carousel]');
if (carousel?.querySelector('.slide-controls')) {
  const slides = carousel.querySelectorAll('.study-slide');
  const insights = document.querySelector('.study-insights');
  const panels = [slides, insights?.querySelectorAll('.study-insight')].filter(Boolean);
  const toggle = carousel.querySelector('[data-toggle]');
  const motion = matchMedia('(prefers-reduced-motion: reduce)');
  let current = 0;
  let timer;
  let paused = motion.matches;
  let hovering = false;
  const move = (step) => {
    const next = (current + step + slides.length) % slides.length;
    for (const group of panels) {
      group[current].inert = true;
      group[current].setAttribute('aria-hidden', 'true');
      group[next].inert = false;
      group[next].removeAttribute('aria-hidden');
    }
    current = next;
  };
  const schedule = () => {
    clearInterval(timer);
    toggle.textContent = paused ? '▶' : 'Ⅱ';
    toggle.setAttribute('aria-label', paused ? 'Start rotation' : 'Pause rotation');
    carousel.querySelector('.study-slides').setAttribute('aria-live', paused ? 'polite' : 'off');
    insights?.setAttribute('aria-live', paused ? 'polite' : 'off');
    if (!paused && !hovering && !document.hidden) timer = setInterval(() => move(1), 10000);
  };
  const stop = () => { paused = true; schedule(); };
  carousel.querySelector('.slide-controls').hidden = false;
  carousel.querySelector('[data-prev]').onclick = () => { stop(); move(-1); };
  carousel.querySelector('[data-next]').onclick = () => { stop(); move(1); };
  toggle.onclick = () => { paused = !paused; schedule(); };
  carousel.addEventListener('focusin', e => {
    if (e.target !== toggle || toggle.matches(':focus-visible')) stop();
  });
  insights?.addEventListener('focusin', stop);
  for (const region of [carousel, insights].filter(Boolean)) {
    region.addEventListener('mouseenter', () => { hovering = true; schedule(); });
    region.addEventListener('mouseleave', () => { hovering = false; schedule(); });
  }
  carousel.addEventListener('click', e => {
    if (e.target.closest('table') && !window.getSelection().toString()) {
      slides[current].querySelector('.slide-title').click();
    }
  });
  motion.addEventListener('change', stop);
  document.addEventListener('visibilitychange', schedule);
  schedule();
}

const plot = document.querySelector('#cost-plot');
if (plot) {
  let pinnedSeries = null;
  const seriesFor = (target) => {
    const control = target instanceof Element
      ? target.closest('.plot-hit, .plot-key button, .plot-lines polyline') : null;
    if (!control || !plot.contains(control)) return null;
    const owner = control.closest('.plot-point') || control;
    return [...owner.classList].find(name => /^series-\d+$/.test(name));
  };
  const select = (series) => {
    plot.classList.toggle('has-selection', series !== null);
    for (const item of plot.querySelectorAll('.plot-point, .plot-lines polyline, .plot-key button')) {
      const selected = series !== null && item.classList.contains(series);
      item.classList.toggle('series-selected', selected);
      item.classList.toggle('series-dimmed', series !== null && !selected);
      if (item.matches('button')) {
        item.setAttribute('aria-pressed', String(pinnedSeries !== null && item.classList.contains(pinnedSeries)));
      }
    }
  };
  const activate = (target) => {
    pinnedSeries = seriesFor(target);
    select(pinnedSeries);
  };
  document.addEventListener('click', event => activate(event.target));
  plot.addEventListener('pointerover', event => {
    if (event.pointerType !== 'touch') select(seriesFor(event.target) ?? pinnedSeries);
  });
  plot.addEventListener('pointerout', event => {
    if (event.pointerType !== 'touch') select(seriesFor(event.relatedTarget) ?? pinnedSeries);
  });
  plot.addEventListener('focusin', event => select(seriesFor(event.target) ?? pinnedSeries));
  plot.addEventListener('focusout', event => select(seriesFor(event.relatedTarget) ?? pinnedSeries));
  plot.addEventListener('click', event => {
    if (!event.target.matches('.plot-mode')) return;
    const headerHeight = document.querySelector('.site-header').getBoundingClientRect().height;
    plot.style.setProperty('--plot-scroll-offset', `${headerHeight + 12}px`);
    plot.querySelector('.plot-tabs').scrollIntoView({
      block: 'start',
      behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'instant' : 'smooth',
    });
  });
  plot.addEventListener('keydown', event => {
    if (event.key === 'Escape') {
      pinnedSeries = null;
      select(null);
    }
    if (event.target.matches('.plot-hit') && ['Enter', ' '].includes(event.key)) {
      event.preventDefault();
      activate(event.target);
    }
  });
}

// Hero scoreboard: Escape hides the detail card that hover or focus opened,
// until the pointer or focus moves to another row.
const scores = document.querySelector('.scores');
if (scores) {
  const restore = () => scores.classList.remove('is-dismissed');
  document.addEventListener('keydown', event => {
    if (event.key === 'Escape') scores.classList.add('is-dismissed');
  });
  scores.addEventListener('mouseover', event => {
    if (event.target.closest('tr') !== event.relatedTarget?.closest?.('tr')) restore();
  });
  scores.addEventListener('mouseleave', restore);
  scores.addEventListener('focusin', restore);
}
