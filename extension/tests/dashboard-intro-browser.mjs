import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const {chromium} = await import(process.env.EXTSECURE_PLAYWRIGHT_MODULE || 'playwright');
const source = await fs.readFile(path.join(root, 'console.html'), 'utf8');
const intro = source.match(/<section id="dashboard-intro"[\s\S]*?<\/section>/)[0];
const server = http.createServer(async (request, response) => {
  try {
    if (request.url.startsWith('/fixture')) {
      const off = request.url.includes('off');
      response.setHeader('Content-Type', 'text/html');
      response.end('<!doctype html><link rel="stylesheet" href="/dashboard-intro.css">' +
        (off ? '<script>globalThis.chrome={storage:{local:{get:async()=>({preferences:{animations:false}})}}}</script>' : '') +
        '<script defer src="/dashboard-intro.js"></script>' + intro + '<div id="app">Loading workspace</div>');
      return;
    }
    const filename = path.join(root, decodeURIComponent(request.url.split('?')[0]));
    if (!filename.startsWith(root + path.sep)) throw new Error('Invalid path');
    const types = {'.js':'text/javascript','.css':'text/css','.html':'text/html','.png':'image/png','.svg':'image/svg+xml'};
    response.setHeader('Content-Type', types[path.extname(filename)] || 'application/octet-stream');
    response.end(await fs.readFile(filename));
  } catch {
    response.writeHead(404);
    response.end();
  }
});
await new Promise(resolve => server.listen(8911, '127.0.0.1', resolve));
let browser;
try {
  browser = await chromium.launch({channel:'chrome', headless:true,args:['--disable-background-timer-throttling','--disable-renderer-backgrounding','--disable-backgrounding-occluded-windows']});
  const page = await browser.newPage({viewport:{width:1440,height:960}});
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  const url = 'http://127.0.0.1:8911';
  await page.goto(url + '/console.html');
  await page.locator('#dashboard-intro.intro-moving').waitFor({state:'visible'});
  assert.equal(await page.locator('#app').evaluate(node => node.inert), true);
  const output = path.join(root, '..', '.private', 'dashboard-intro-review');
  await fs.mkdir(output, {recursive:true});
  await page.waitForTimeout(2200); // Capture the settled phase of the five-second entrance.
  await page.locator('#dashboard-intro img').evaluate(async node => { await node.decode(); });
  assert(Number(await page.locator('#dashboard-intro img').evaluate(node => getComputedStyle(node).opacity)) > .8);
  await page.screenshot({path:path.join(output,'opening.png')});
  assert.equal(await page.locator('#dashboard-intro').isVisible(), true);
  await page.locator('#dashboard-intro').waitFor({state:'hidden'});
  const elapsed = await page.locator('#dashboard-intro').evaluate(node => performance.now() - Number(node.dataset.introStarted));
  assert(elapsed >= 4900 && elapsed < 6500, 'The opening sequence lasts five seconds');
  await page.locator('form[data-form="login"]').waitFor({state:'visible'});
  assert.equal(await page.locator('#app').evaluate(node => node.inert), false);
  await page.screenshot({path:path.join(output,'workspace.png')});

  await page.goto(url + '/fixture?off');
  await page.locator('#dashboard-intro').waitFor({state:'hidden'});
  assert.equal(await page.locator('#app').evaluate(node => node.inert), false);
  await page.emulateMedia({reducedMotion:'reduce'});
  await page.goto(url + '/fixture');
  await page.locator('#dashboard-intro').waitFor({state:'hidden'});
  await page.emulateMedia({reducedMotion:'no-preference'});

  await page.goto(url + '/fixture');
  await page.locator('#intro-skip').click();
  assert.equal(await page.locator('#app').evaluate(node => node.inert), false);

  await page.goto(url + '/fixture');
  await page.locator('#dashboard-intro').waitFor({state:'hidden',timeout:6500});
  assert.equal(await page.locator('#app').evaluate(node => node.inert), false);

  await page.goto(url + '/fixture');
  await page.emulateMedia({reducedMotion:'reduce'});
  await page.locator('#dashboard-intro').waitFor({state:'hidden'});
  await page.emulateMedia({reducedMotion:'no-preference'});
  await page.route('**/icons/extsecure-logo.png', route => route.abort());
  await page.goto(url + '/fixture');
  await page.locator('#dashboard-intro').waitFor({state:'hidden'});
  assert.equal(await page.locator('#app').evaluate(node => node.inert), false);
  assert.deepEqual(errors, []);
  console.log('Passed: console entrance and reveal, saved preference, reduced motion, skip, timeout, live motion change, missing image.');
} finally {
  await browser?.close();
  await new Promise(resolve => server.close(resolve));
}
