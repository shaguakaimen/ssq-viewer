import { decryptPayload, passwordMaterial } from './crypto.mjs';

const remoteBase = 'https://raw.githubusercontent.com/shaguakaimen/ssq-viewer/main/';
export async function latestEncrypted(fetcher = fetch, currentVersion = null) {
  let lastError;
  for (const base of [remoteBase, new URL('./', import.meta.url).href]) {
    try {
      const options = {cache:'no-store',credentials:'omit',referrerPolicy:'no-referrer',signal:AbortSignal.timeout(6000)};
      const versionResponse = await fetcher(`${base}version.json?check=${Date.now()}`, options);
      if (!versionResponse.ok) throw new Error('Version unavailable');
      const version = await versionResponse.json();
      if (!/^[a-f0-9]{64}$/.test(version.version)) throw new Error('Invalid encrypted version');
      if (version.version === currentVersion) return {version:version.version,publishedAt:version.published_at};
      const response = await fetcher(`${base}payload.json?version=${version.version}`, options);
      if (!response.ok) throw new Error('Encrypted data unavailable');
      const text = await response.text();
      const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
      const hash = [...new Uint8Array(digest)].map(x=>x.toString(16).padStart(2,'0')).join('');
      if (hash !== version.version) throw new Error('Publication still synchronizing');
      return {envelope:JSON.parse(text),version:version.version,publishedAt:version.published_at};
    } catch(error) { lastError = error; }
  }
  throw lastError || new Error('No encrypted content available');
}

export function canReplace(current, next) {
  return !current || (next.latest.date >= current.latest.date
    && Date.parse(next.updated_at) >= Date.parse(current.updated_at));
}

export function dashboardDocument(html, data, channel) {
  const safeData = JSON.stringify(data).replaceAll('<', '\\u003c');
  const dataTag = `<script>window.SSQ_DATA = ${safeData};</script>`;
  const embedded = html.replace(/<script\s+src="data\.js"[^>]*>\s*<\/script>/, () => dataTag)
    .replace(/<form method="post" action="\/logout">[\s\S]*?<\/form>/, '<button class="logout" type="button" id="private-logout">退出登录</button>');
  if (embedded === html || !embedded.includes('id="private-logout"')) throw new Error('Dashboard template cannot be embedded');
  const policy = '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; script-src \'unsafe-inline\'; style-src \'unsafe-inline\'; img-src data:; connect-src \'none\'; form-action \'none\'; base-uri \'none\'">';
  const bridge = `<script>(()=>{const channel=${JSON.stringify(channel)};
    const send=()=>parent.postMessage({type:'ssq-height',channel,height:document.documentElement.scrollHeight},'*');
    document.getElementById('private-logout').addEventListener('click',()=>parent.postMessage({type:'ssq-lock',channel},'*'));
    new ResizeObserver(send).observe(document.body);send();})();</script>`;
  return embedded.replace('<head>', '<head>' + policy).replace('</body>', bridge + '</body>');
}

function initialize() {
  const entry = document.getElementById('entry'), dashboard = document.getElementById('dashboard');
  const form = document.getElementById('unlock-form'), password = document.getElementById('password');
  const button = document.getElementById('unlock'), status = document.getElementById('status');
  const livebar = document.getElementById('livebar'), liveStatus = document.getElementById('live-status');
  let activeFrame = null, activeChannel = null, material = null, activeVersion = null, activeData = null, checking = false, generation = 0;
  function lock() {
    activeFrame?.remove();
    activeFrame = null; activeChannel = null; material = null; activeVersion = null; activeData = null; generation++;
    livebar.hidden = true;
    dashboard.replaceChildren(); dashboard.hidden = true; entry.hidden = false;
    password.value = ''; status.textContent = ''; button.disabled = false; button.textContent = '解锁看板';
  }
  window.addEventListener('message', event => {
    if (event.source !== activeFrame?.contentWindow || event.data?.channel !== activeChannel) return;
    if (event.data.type === 'ssq-lock') lock();
    if (event.data.type === 'ssq-height' && Number.isFinite(event.data.height)) {
      activeFrame.style.height = `${Math.min(Math.max(event.data.height + 8, 500), 100_000)}px`;
    }
  });
  window.addEventListener('pagehide', lock);
  window.addEventListener('pageshow', event => { if (event.persisted) lock(); });
  function show(value, encrypted) {
    const channel = crypto.randomUUID();
    const frame = document.createElement('iframe');
    frame.title = '私人号码看板内容'; frame.setAttribute('sandbox','allow-scripts allow-popups');
    frame.referrerPolicy = 'no-referrer'; frame.srcdoc = dashboardDocument(value.html,value.data,channel);
    activeFrame?.remove(); activeFrame = frame; activeChannel = channel;
    activeData = value.data; activeVersion = encrypted.version;
    dashboard.replaceChildren(frame); entry.hidden = true; dashboard.hidden = false; livebar.hidden = false;
  }
  async function checkUpdates() {
    if (!material || checking || document.hidden) return;
    checking = true;
    const ticket = generation, key = material;
    try {
      const encrypted = await latestEncrypted(fetch,activeVersion);
      if (ticket !== generation) return;
      if (encrypted.version !== activeVersion) {
        let value;
        try { value = await decryptPayload(encrypted.envelope,key); }
        catch { if(ticket===generation){lock(); status.textContent='内容密码可能已更换，请重新输入共用密码。';} return; }
        if (ticket !== generation) return;
        if (canReplace(activeData,value.data)) show(value,encrypted);
      }
      liveStatus.textContent = `自动检查每30秒一次｜最近检查 ${new Date().toLocaleTimeString('zh-CN',{timeZone:'Asia/Shanghai'})}（北京时间）`;
    } catch { if(ticket===generation) liveStatus.textContent='暂未连通更新源，保留当前内容；30秒后自动重试。'; }
    finally { checking = false; }
  }
  document.getElementById('check-now').addEventListener('click',checkUpdates);
  setInterval(checkUpdates,30000);
  document.addEventListener('visibilitychange',()=>{if(!document.hidden) checkUpdates();});
  window.addEventListener('online',checkUpdates);
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (!crypto?.subtle) { status.textContent = '请使用支持HTTPS的现代浏览器打开此页面。'; return; }
    button.disabled = true; button.textContent = '正在解锁…'; status.textContent = '';
    let encrypted;
    try {
      encrypted = await latestEncrypted();
    } catch {
      status.textContent = '加密数据暂时无法加载，请刷新后重试。';
      button.disabled = false; button.textContent = '解锁看板'; return;
    }
    try {
      const key = await passwordMaterial(password.value);
      password.value = '';
      const value = await decryptPayload(encrypted.envelope, key);
      material = key;
      show(value,encrypted);
      liveStatus.textContent='已解锁，正在每30秒检查新内容；密码派生材料只保留在当前标签页内存。';
    } catch {
      status.textContent = '密码不正确，或加密文件已损坏。请确认密码后重试。';
    } finally { button.disabled = false; button.textContent = '解锁看板'; }
  });
}
if (typeof document !== 'undefined') initialize();
