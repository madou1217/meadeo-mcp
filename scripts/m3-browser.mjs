// Local, disposable issuer only. No OAuth URL in argv, output, or a browser history file kept after close.
import { chromium } from 'playwright-core';
import { constants as fs, closeSync, fstatSync, openSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';

function check(ok) { if (!ok) throw Error('Local browser policy refused'); }
function only(params, key) { const v = params.getAll(key); check(v.length === 1 && v[0]); return v[0]; }
function privateConfig() {
  const path = process.env.M3_BROWSER_INPUT;
  const fd = openSync(path, fs.O_RDONLY | fs.O_NOFOLLOW | fs.O_NONBLOCK);
  try {
    const st = fstatSync(fd);
    check(st.isFile() && st.uid === process.getuid() && (st.mode & 0o7777) === 0o600 && st.nlink === 1 && st.size <= 8192);
    unlinkSync(path);
    return JSON.parse(readFileSync(fd, 'utf8'));
  } finally { closeSync(fd); }
}

async function sandbox(browser, ctx, stage) {
  stage('cdp-session');
  const session = await browser.newBrowserCDPSession();
  stage('command-line');
  const {arguments: flags} = await session.send('Browser.getBrowserCommandLine');
  stage('sandbox-flags');
  check(!flags.some(f => /^--(?:no-sandbox|no-zygote-sandbox|single-process|in-process-gpu|disable-.*sandbox)(?:=|$)/.test(f)));
  let probe, diagnostic;
  try {
    if (process.platform === 'linux') {
      // The built-in WebUI renders its status with script. Never enable it in the login context.
      const target = 'chrome://sandbox/';
      stage('linux-status-page');
      diagnostic = await browser.newContext({offline:true, javaScriptEnabled:true, serviceWorkers:'block', acceptDownloads:false});
      probe = await diagnostic.newPage();
      let unexpected = false;
      diagnostic.on('page', () => { unexpected = true; });
      probe.on('framenavigated', f => { if (f !== probe.mainFrame() || f.url() !== target) unexpected = true; });
      await diagnostic.route('**/*', async route => {
        const req = route.request(), url = new URL(req.url());
        if (req.method() === 'GET' && url.protocol === 'chrome:' && req.frame() === probe.mainFrame() &&
            (req.isNavigationRequest() ? url.href === target : ['sandbox','resources'].includes(url.hostname))) return route.continue();
        unexpected = true;
        return route.abort();
      });
      await probe.goto(target, {timeout:7500});
      const status = await probe.locator('body').innerText({timeout:5000});
      stage('linux-status-fields');
      check(!unexpected && probe.url() === target && diagnostic.pages().length === 1 && probe.frames().length === 1 &&
        ['You are adequately sandboxed.', 'PID namespaces\tYes', 'Network namespaces\tYes', 'Seccomp-BPF sandbox\tYes'].every(s => status.includes(s)));
    } else if (process.platform === 'darwin') {
      stage('probe-page');
      probe = await ctx.newPage();
      stage('renderer-inventory');
      const {processInfo} = await session.send('SystemInfo.getProcessInfo');
      const pids = processInfo.filter(p => p.type.toLowerCase() === 'renderer').map(p => p.id);
      stage('renderer-identity');
      check(pids.length > 0 && pids.every(p => Number.isSafeInteger(p) && p > 1));
      // Query only renderer PIDs returned by our own browser, not processes of a user profile.
      stage('os-sandbox-check');
      execFileSync('python3', ['-I', '-c', `import ctypes,sys
lib=ctypes.CDLL('/usr/lib/libsandbox.1.dylib',use_errno=True)
for pid in sys.argv[1:]:
 if lib.sandbox_check(int(pid),None,0)!=1: raise SystemExit(1)`, ...pids.map(String)], {stdio:'ignore', timeout:3000});
    } else check(false);
  } finally {
    try { if (diagnostic) await diagnostic.close(); else if (probe) await probe.close(); }
    finally { await session.detach(); }
  }
}

async function run() {
  check(process.argv.length === 2 && process.getuid() !== 0);
  const cfg = privateConfig();
  const {authorization, listener} = JSON.parse(readFileSync(0, 'utf8'));
  check(listener.host === '127.0.0.1' && listener.path === '/callback' && Number.isInteger(listener.port) && listener.port > 0 && listener.port <= 65535);
  const redirect = new URL(`http://${listener.host}:${listener.port}${listener.path}`);
  const issuer = new URL(cfg.issuer);
  check(cfg.issuer === issuer.origin && issuer.protocol === 'http:' && issuer.hostname === '127.0.0.1' && issuer.port && redirect.origin !== issuer.origin);
  const start = new URL(authorization);
  check(start.origin === issuer.origin && !start.username && !start.password && !start.hash && only(start.searchParams, 'redirect_uri') === redirect.href &&
    only(start.searchParams,'code_challenge_method') === 'S256' && only(start.searchParams,'response_type') === 'code');
  const state = only(start.searchParams, 'state');
  let action = 'sandbox', browser, callbackSeen = false, callbackError, callbackHadCode;
  // Only constant stage labels, not CDP errors, arguments, or page contents.
  let sandboxStage = 'launch';
  const responses = [];
  function record(fields) {writeFileSync(cfg.record, JSON.stringify(fields), {mode:0o600,flag:'wx'});}
  try {
    browser = await chromium.launch({executablePath:cfg.chrome, chromiumSandbox:true, headless:true, timeout:18000,
      args:['--enable-automation','--disable-background-networking','--disable-component-update','--no-proxy-server','--disable-breakpad']});
    sandboxStage = 'context';
    const ctx = await browser.newContext({javaScriptEnabled:false, serviceWorkers:'block', acceptDownloads:false});
    await sandbox(browser, ctx, label => { sandboxStage = label; });
    sandboxStage = 'page-setup';
    const page = await ctx.newPage();
    page.setDefaultTimeout(8000);
    // Block subframes, secondary targets and subresources at the context boundary. Redirects can
    // bypass Playwright routing; CDP Fetch pauses every hop for the one permitted main frame.
    await ctx.route('**/*', async route => {
      try { const r=route.request(); if (r.isNavigationRequest() && r.frame() === page.mainFrame()) return await route.continue(); } catch {}
      await route.abort();
    });
    const cdp = await ctx.newCDPSession(page);
    const {frameTree} = await cdp.send('Page.getFrameTree');
    let formTarget, acceptedFirst = false;
    cdp.on('Fetch.requestPaused', async e => {
      try {
        const u=new URL(e.request.url), method=e.request.method;
        check(e.resourceType==='Document' && e.frameId===frameTree.frame.id && !u.username && !u.password && !u.hash);
        if (!acceptedFirst) {check(method==='GET' && u.href===start.href); acceptedFirst=true;}
        if (u.origin === issuer.origin) {
          check(!callbackSeen && (method==='GET' || (method==='POST' && u.href===formTarget && /^\/interaction\/[\w-]+$/.test(u.pathname))));
          if (method==='POST') formTarget=undefined;
        } else {
          check(!callbackSeen && method==='GET' && u.origin===redirect.origin && u.pathname===redirect.pathname && only(u.searchParams,'state')===state);
          callbackSeen=true; callbackHadCode=u.searchParams.has('code');
          const err=u.searchParams.get('error'); if (['invalid_target','access_denied','invalid_scope'].includes(err)) callbackError=err;
        }
        const headers = callbackSeen ? Object.entries(e.request.headers).filter(([name]) => !/^(?:cookie|authorization|referer|proxy-authorization)$/i.test(name)).map(([name,value])=>({name,value})) : undefined;
        await cdp.send('Fetch.continueRequest',{requestId:e.requestId,headers});
      } catch { await cdp.send('Fetch.failRequest',{requestId:e.requestId,errorReason:'BlockedByClient'}).catch(()=>{}); }
    });
    await cdp.send('Fetch.enable',{patterns:[{urlPattern:'*',requestStage:'Request'}]});
    page.on('response', r=>{const u=new URL(r.url()); if (responses.length<24 && u.origin===issuer.origin && /^\/interaction\/[\w-]+$/.test(u.pathname)) responses.push(['interaction',r.status()]);});
    const arm = async () => {
      const u=new URL(page.url());
      check(u.origin===issuer.origin && /^\/interaction\/[\w-]+$/.test(u.pathname) && !u.search && !u.hash);
      const forms=page.locator('form'); check(await forms.count()===1 && await forms.evaluate(f=>f.method==='post' && f.action===location.href && !f.target));
      formTarget=u.href;
    };
    action='authorize'; await page.goto(start.href);
    action='login'; await arm(); await page.getByLabel('Username').fill(cfg.username); await page.getByLabel('Password').fill(cfg.password);
    await page.getByRole('button',{name:'Sign in'}).click();
    action='consent'; await arm(); await page.getByRole('button',{name:'Allow'}).click();
    action='callback'; await page.waitForURL(u=>u.origin===redirect.origin && u.pathname===redirect.pathname);
    check(callbackSeen && callbackHadCode && !callbackError);
    record({at:new Date().toISOString(), responseType:'code',pkce:'S256',resource:only(start.searchParams,'resource'),browser:browser.version(),sandbox:true});
  } catch {
    record({failed:action,sandboxStage:action === 'sandbox' ? sandboxStage : undefined,responses,callbackError,callbackHadCode}); process.exitCode=1;
  } finally { if (browser) await browser.close(); }
}
run().catch(()=>{ process.exitCode=1; });
