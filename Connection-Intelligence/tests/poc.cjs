// npm install --no-save playwright, or set NODE_PATH to an existing installation.
const { chromium } = require('playwright');
const assert = require('node:assert/strict');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const fs = require('node:fs/promises');
(async () => {
 const browser = await chromium.launch({channel: 'chrome', headless: true});
 try {
 const context = await browser.newContext({offline: true, acceptDownloads: true});
 const page = await context.newPage();
 const requests = [], errors = [];
 page.on('request', r => { if (/^https?:/.test(r.url())) requests.push(r.url()); });
 page.on('pageerror', e => errors.push(e.message));
 await page.goto(pathToFileURL(path.resolve(__dirname, '../connection_intelligence.html')).href);
 assert(await page.locator('#collect').isDisabled());
 assert(await page.locator('#export').isDisabled());
 await page.evaluate(() => document.querySelector('#collect').dispatchEvent(new Event('click')));
 assert.equal(await page.locator('#output').textContent(), 'Aguardando autorização.');
 await page.locator('#consent').check();
 for (const scenario of ['direct', 'vpn', 'mobile', 'crawler']) {
  await page.selectOption('#scenario', scenario);
  assert(await page.locator('#export').isDisabled());
  await page.click('#collect');
  const data = JSON.parse(await page.locator('#output').textContent());
  assert.equal(data.simulated_network.scenario, scenario);
  assert.equal(data.simulated_network.simulated, true);
  assert.equal(data.simulated_network.geolocation.simulated, true);
  assert(Number.isInteger(data.simulated_network.asn));
  assert.equal(data.security.remote_transmission, false);
  assert.equal(data.security.real_ip_collection, false);
  assert.equal(data.security.location_tracking, false);
  assert.equal(data.browser_metadata.user_agent, await page.evaluate(() => navigator.userAgent));
  assert.equal(data.browser_metadata.language, await page.evaluate(() => navigator.language));
  assert.equal(data.browser_metadata.timezone, await page.evaluate(() => Intl.DateTimeFormat().resolvedOptions().timeZone));
  assert.equal(data.browser_metadata.screen_width, await page.evaluate(() => screen.width));
  assert.equal(data.browser_metadata.screen_height, await page.evaluate(() => screen.height));
  assert.equal(new Date(data.timestamp).toISOString(), data.timestamp);
 }
 const downloadPromise = page.waitForEvent('download');
 await page.click('#export');
 const download = await downloadPromise;
 assert.equal(download.suggestedFilename(), 'connection_evidence.json');
 assert.deepEqual(JSON.parse(await fs.readFile(await download.path(), 'utf8')), JSON.parse(await page.locator('#output').textContent()));
 await page.locator('#consent').uncheck();
 assert(await page.locator('#export').isDisabled());
 assert.equal(await page.evaluate(() => report), null);
 await page.evaluate(() => document.querySelector('#export').dispatchEvent(new Event('click')));
 assert.equal(await page.evaluate(() => document.querySelectorAll('a').length), 0);
 await page.locator('#consent').check();
 await page.evaluate(() => {
  const option = new Option('hostile', '__proto__');
  document.querySelector('#scenario').add(option);
  document.querySelector('#scenario').value = '__proto__';
 });
 await page.click('#collect');
 assert.equal(await page.locator('#output').textContent(), 'Cenário inválido.');
 await page.selectOption('#scenario', 'direct');
 await page.evaluate(() => Object.defineProperty(navigator, 'userAgent', {value: '<img src=x onerror="window.injected=true">'}));
 await page.click('#collect');
 assert.equal(await page.locator('#output img').count(), 0);
 assert.equal(await page.evaluate(() => window.injected), undefined);
 // Test CSP with network available so offline mode cannot mask policy failures.
 await context.setOffline(false);
 assert.equal(await page.evaluate(async () => {
  try { await fetch('https://example.com'); return 'allowed'; } catch { return 'blocked'; }
 }), 'blocked');
 assert.equal(await page.evaluate(() => localStorage.length), 0);
 assert.equal(await page.evaluate(() => sessionStorage.length), 0);
 await page.reload();
 assert(await page.locator('#collect').isDisabled());
 for (const width of [320, 390, 768, 1440]) {
  await page.setViewportSize({width, height: 900});
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
 }
 assert.deepEqual(requests, []);
 assert.deepEqual(errors, []);
 console.log('PASS: offline, 4 cenários, metadados, exportação, consentimento/revogação, entrada inválida, XSS, CSP online, armazenamento vazio, reload e 4 larguras; zero requisições HTTP e erros JS.');
 } finally { await browser.close(); }
})().catch(e => {console.error(e); process.exitCode = 1;});
