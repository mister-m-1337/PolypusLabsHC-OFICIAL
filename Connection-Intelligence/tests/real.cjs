const {chromium} = require('playwright');
const assert = require('node:assert/strict');
const {spawn} = require('node:child_process');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
(async()=>{
 const temp=await fs.mkdtemp(path.join(os.tmpdir(),'ci-qa-'));
 const port=await new Promise(resolve=>{const s=net.createServer();s.listen(0,'127.0.0.1',()=>{const p=s.address().port;s.close(()=>resolve(p));});});
 const origin='http://127.0.0.1:'+port;
 const token='qa-only-token-for-temporary-tests-0123456789';
 const server=spawn('python3',['-u',path.resolve(__dirname,'../pfi-lab/app.py')],{env:{...process.env,CI_PORT:String(port),CI_BIND:'127.0.0.1',CI_ORIGIN:origin,CI_DB:path.join(temp,'test.sqlite3'),CI_ADMIN_TOKEN:token,CI_ENABLE_IP_LOOKUP:'0',CI_TRUSTED_PROXIES:''},stdio:['ignore','pipe','pipe']});
 let browser;
 try {
  await new Promise((resolve,reject)=>{server.stdout.once('data',resolve);server.once('exit',c=>reject(Error('Server exit '+c)));setTimeout(()=>reject(Error('startup timeout')),5000).unref();});
  browser=await chromium.launch({channel:'chrome',headless:true});
  const context=await browser.newContext({acceptDownloads:true});
  const page=await context.newPage(); const errors=[], external=[];
  context.on('page', p=>{p.on('pageerror',e=>errors.push(e.message));});
  page.on('pageerror',e=>errors.push(e.message));
  context.on('request',r=>{if(!r.url().startsWith(origin))external.push(r.url());});
  await page.goto(origin);
  await page.locator('#token').fill(token); await page.locator('#login button').click();
  await page.locator('#operator').waitFor({state:'visible'});
  await page.locator('#create button').click();
  await page.locator('#generated').waitFor({state:'visible'});
  const link=await page.locator('#link').inputValue();
  const participant=await context.newPage(); await participant.goto(link);
  await participant.locator('#test-description').filter({hasText:'Pendente'}).waitFor();
  assert(await participant.locator('#complete').isDisabled());
  assert(await participant.locator('#external').isDisabled());
  await participant.evaluate(()=>document.querySelector('#complete').dispatchEvent(new Event('click')));
  assert.equal(await participant.locator('#evidence').textContent(),'');
  await participant.evaluate(()=>Object.defineProperty(navigator,'userAgent',{value:'<img src=x onerror="window.injected=true">'}));
  await participant.locator('#consent').check(); await participant.click('#complete');
  await participant.locator('#test-description').filter({hasText:'Concluída'}).waitFor();
  const row=JSON.parse(await participant.locator('#evidence').textContent());
  assert.equal(row.network.ip,'127.0.0.1');
  assert.equal(row.synthetic,false);
  assert.equal(await participant.locator('#evidence img').count(),0);
  assert.equal(await participant.evaluate(()=>window.injected),undefined);
  assert.equal(row.browser_metadata.user_agent,await participant.evaluate(()=>navigator.userAgent));
  const dp=participant.waitForEvent('download'); await participant.click('#participant-export');
  assert.deepEqual(JSON.parse(await fs.readFile(await (await dp).path(),'utf8')).evidence,row);
  await page.click('#refresh'); await page.locator('#completed').filter({hasText:'1'}).waitFor();
  for(const width of [320,390,768,1440]){
   await participant.setViewportSize({width,height:900});
   assert(await participant.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'participant overflow '+width);
   await page.setViewportSize({width,height:900});
   assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'admin overflow '+width);
  }
  await participant.click('#revoke');
  await participant.locator('#test-description').filter({hasText:'Revogada'}).waitFor();
  assert.equal(await participant.locator('#evidence').textContent(),'');
  assert(await participant.locator('#participant-export').isDisabled());
  await page.click('#refresh'); await page.locator('#history').filter({hasText:'Revogada'}).waitFor(); assert.equal(await page.locator('#history').getByRole('button',{name:'Exportar',exact:true}).count(),0);
  const result=await context.request.get(origin+'/api/sessions'); assert.equal(result.status(),401);
  assert.deepEqual(errors,[]); assert.deepEqual(external,[]);
  console.log('PASS Chrome real: autenticação, criação, participante, consentimento, IP/socket/metadados, download JSON, painel, revogação, API sem token negada e 4 larguras; zero tráfego externo e erros JS.');
 } finally {
  if(browser)await browser.close();
  server.kill('SIGTERM'); await new Promise(resolve=>server.exitCode!==null?resolve():server.once('exit',resolve));
  await fs.rm(temp,{recursive:true,force:true});
 }
})().catch(e=>{console.error(e);process.exitCode=1;});
