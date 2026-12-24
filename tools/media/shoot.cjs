/* Takes every picture in docs/img from the real project. Run it after a change:

     python3 site/build.py
     cd tools/media && npm install && npx playwright install chromium && npm run shoot

   Needs ffmpeg for the recordings. Pictures are never edited, only cropped. */
const { chromium } = require('playwright');
const { execFileSync } = require('child_process');
const fs = require('fs'), os = require('os'), path = require('path');
const ROOT = path.resolve(__dirname, '../..'), IMG = path.join(ROOT, 'docs/img');
const report = n => 'file://' + path.join(ROOT, 'out/site/reports', n, 'report.html');
const SITE = 'file://' + path.join(ROOT, 'out/site/index.html');
const SIZES = [['', 900, 15], ['-mobile', 390, 12]];           // GitHub shows a README about 830 pixels wide, phones about 350
const THEMES = {
  light: { background: '#fcfdfb', foreground: '#12281f', cursor: '#12281f' },
  dark: { background: '#0c1813', foreground: '#e3eee6', cursor: '#e3eee6' },
};
const only = process.argv.slice(2), wanted = n => !only.length || only.includes(n);

async function open(browser, url, width, theme, height = 900) {
  const page = await browser.newPage({ viewport: { width, height }, deviceScaleFactor: 2, colorScheme: theme });
  await page.goto(url); await page.evaluate(() => document.fonts.ready); return page;
}
/* Crop from the top of one element to the bottom of another. */
async function crop(page, from, to, file, pad = [0, 0]) {
  const box = await page.evaluate(([a, b]) => { const r = s => document.querySelector(s).getBoundingClientRect(); return [r(a).top + scrollY, r(b).bottom + scrollY]; }, [from, to]);
  const y = Math.max(0, Math.floor(box[0] - pad[0])), w = page.viewportSize().width;
  await page.screenshot({ path: path.join(IMG, file), fullPage: true, clip: { x: 0, y, width: w, height: Math.ceil(box[1] + pad[1]) - y } });
}
const recorded = {};
const record = (cols, rows, cmds) => recorded[[cols, rows, cmds]] ??= JSON.parse(execFileSync('python3', [path.join(__dirname, 'terminal.py'), cols, rows, ...cmds], { cwd: ROOT, maxBuffer: 1e8 }));
async function terminal(browser, width, size, theme, height) {
  const page = await open(browser, 'file://' + path.join(__dirname, 'terminal.html'), width, theme, height);
  const dims = await page.evaluate(async ([size, colors, w, h]) => {
    document.body.style.setProperty('--bg', colors.background); await document.fonts.load(size + 'px Mono');
    const probe = document.createElement('span'); probe.style.cssText = `font:${size}px Mono;position:absolute`; probe.textContent = 'x'.repeat(100); document.body.append(probe);
    const cols = Math.floor((w - 34) / (probe.getBoundingClientRect().width / 100)); probe.remove();
    const rows = Math.floor((h - 36) / Math.ceil(size * 1.45));
    window.term = new Terminal({ cols, rows, fontSize: size, fontFamily: 'Mono', lineHeight: 1.2, theme: colors, scrollback: 0, convertEol: false }); term.open(document.getElementById('t')); return { cols, rows };
  }, [size, THEMES[theme], width, height]);
  return { page, ...dims, write: text => page.evaluate(t => new Promise(r => term.write(t, r)), text) };
}

async function stills(browser, suffix, width, size, theme) {
  const name = n => `${n}${suffix}-${theme}.png`;
  if (wanted('verdict')) { const p = await open(browser, report('01-ssh-bruteforce'), width, theme); await crop(p, '.note', '.chart', name('verdict')); await p.close(); }
  if (wanted('finding')) {
    const p = await open(browser, report('01-ssh-bruteforce') + '#F02', width, theme);
    await p.evaluate(() => { document.getElementById('F01').open = false; history.replaceState(null, '', ' '); });
    await crop(p, '#F02', '#F02', name('finding'), [14, 0]); await p.close();
  }
  if (wanted('next-steps')) { const p = await open(browser, report('04-systemd-service'), width, theme); await crop(p, 'section:nth-of-type(3) h2', 'section:nth-of-type(3) .cols', name('next-steps'), [24, 24]); await p.close(); }
  if (wanted('timeline')) {
    const p = await open(browser, report('04-systemd-service'), width, theme);
    await p.fill('#find', '203.0.113.74'); await crop(p, 'section:nth-of-type(5) h2', '.tl', name('timeline'), [24, 20]); await p.close();
  }
  if (wanted('collector')) {
    const height = 540, t = await terminal(browser, width, size, theme, height);
    for (const [, text] of record(t.cols, t.rows, ['cd collector', 'clear', "bash hosttrace-collect.sh --explain | grep -EA 8 '# (net_tcp|log_files)$'"])) await t.write(text);
    if (!(await t.page.evaluate(() => term.buffer.active.getLine(0).translateToString())).startsWith('$')) throw new Error('collector: the output does not fit, make the picture taller');
    await t.page.screenshot({ path: path.join(IMG, name('collector')) }); await t.page.close();
  }
  if (wanted('how-it-works')) {
    const p = await open(browser, SITE, width, theme);
    await p.addStyleTag({ content: '.flow{margin:0!important}' });
    await crop(p, '.flow', '.flow', name('how-it-works'), [16, 16]); await p.close();
  }
}

/* The main flow: type the command, open the report, open a finding, search the timeline. */
async function demo(browser, suffix, width, size, theme) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hosttrace-')), height = width > 600 ? 560 : 640, frames = [];
  const shot = async (page, seconds) => { const f = path.join(dir, `${frames.length}.png`); await page.screenshot({ path: f }); frames.push([f, seconds]); };
  const t = await terminal(browser, width, size, theme, height);
  const log = record(t.cols, t.rows, ['cd evidence/01-ssh-bruteforce', 'export PYTHONPATH=../..', 'clear', 'python3 -m hosttrace analyse suspect.tar.gz --clean clean.tar.gz -o /tmp/app01']);
  let begun = false, pending = 0;
  for (let i = 0; i < log.length; i++) {
    await t.write(log[i][1]);
    if (!begun) { begun = log[i][1].includes('\x1b[2J') || log[i][1].includes('\x1b[H'); if (begun) await shot(t.page, 0.6); continue; }
    if (++pending % 3 === 0 || i === log.length - 1) await shot(t.page, i === log.length - 1 ? 3 : 0.09);
  }
  await t.page.close();
  const p = await open(browser, 'file:///tmp/app01/report.html', width, theme, height);
  await p.addStyleTag({ content: 'html{scroll-behavior:auto!important}' });
  await shot(p, 2.2);
  await p.locator('.chart').scrollIntoViewIfNeeded(); await p.evaluate(() => document.querySelector('.chart').scrollIntoView()); await shot(p, 2);
  await p.click('a.tag[href="#F02"]'); await p.waitForTimeout(150); await shot(p, 3);
  await p.evaluate(() => document.getElementById('find').closest('section').scrollIntoView());
  for (const ch of ['', '203', '203.0', '203.0.113', '203.0.113.27']) { await p.fill('#find', ch); await shot(p, ch.length > 9 ? 3 : ch ? 0.15 : 1.4); }
  await p.close();
  const list = path.join(dir, 'list.txt');
  fs.writeFileSync(list, frames.map(([f, s]) => `file '${f}'\nduration ${s}\n`).join('') + `file '${frames.at(-1)[0]}'\n`);
  execFileSync('ffmpeg', ['-y', '-loglevel', 'error', '-f', 'concat', '-safe', '0', '-i', list, '-vf', 'split[a][b];[a]palettegen=max_colors=64:stats_mode=full[p];[b][p]paletteuse=dither=none:diff_mode=rectangle', '-fps_mode', 'vfr', path.join(IMG, `demo${suffix}-${theme}.gif`)]);
  fs.rmSync(dir, { recursive: true });
}

async function social(browser) {
  const site = await open(browser, SITE, 1280, 'light');
  const rows = await site.evaluate(() => ['app01', 'crm01', 'shop01'].map(n => [...document.querySelectorAll('.server')].find(s => s.querySelector('.host').textContent === n).outerHTML).join(''));
  await site.close();
  const p = await browser.newPage({ viewport: { width: 1280, height: 640 }, colorScheme: 'light' });
  await p.goto('file://' + path.join(__dirname, 'social.html'));
  await p.evaluate(r => { document.getElementById('roll').innerHTML = r + '<p class="last">Drawn from real evidence of simulated attacks in a lab</p>'; return document.fonts.ready; }, rows);
  await p.screenshot({ path: path.join(IMG, 'social-preview.png') }); await p.close();
}

(async () => {
  fs.mkdirSync(IMG, { recursive: true });
  const browser = await chromium.launch(), jobs = [];
  for (const theme of Object.keys(THEMES)) for (const [suffix, width, size] of SIZES) {
    jobs.push(stills(browser, suffix, width, size, theme));
  }
  await Promise.all(jobs);
  if (wanted('social')) await social(browser);
  if (wanted('demo')) for (const [suffix, width, size] of SIZES) await Promise.all(Object.keys(THEMES).map(theme => demo(browser, suffix, width, size, theme)));
  await browser.close();
})().catch(e => { console.error(e); process.exit(1); });
