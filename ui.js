const el = id => document.getElementById(id);
let current;
function row(id, key, value) {
  const item = document.createElement('div');
  item.className = 'row';
  for (const [tag, text] of [['b', key], ['span', value]]) {
    const node = document.createElement(tag);
    node.textContent = text;
    item.append(node);
  }
  el(id).append(item);
}
let request = 0;
async function review(path, label, options) {
  const seq = ++request;
  const panel = document.querySelector('article');
  panel.hidden = el('snapshot').disabled = el('export').disabled = el('print').disabled = true;
  current = null;
  el('status').textContent = 'Reading message…';
  try {
    const res = await fetch(path, options);
    const r = await res.json();
    if (seq !== request) return;
    if (!res.ok) throw Error(r.error || 'Request failed');
    current = r;
    r.reviewedAt = new Date().toISOString();
    el('arc').setAttribute('stroke-dasharray', r.score+' 100');
    el('arc').setAttribute('class', r.priority);
    el('steps').replaceChildren();
    for (const action of r.actions) {
      const step = document.createElement('li');
      step.textContent = action;
      el('steps').append(step);
    }
    el('vt').hidden = !r.files.length;
    el('checks').replaceChildren();
    for (const file of r.files) addLookup(file);
    el('status').textContent = [label, r.reviewedAt, ...r.warnings].join(' • ');
    el('score').textContent = r.score + '/100';
    el('score').className = el('priority').className = r.priority;
    el('priority').textContent = 'TRIAGE  /  ' + r.priority.toUpperCase();
    el('subject').textContent = r.headers.Subject || '(No subject)';
    el('from').textContent = r.headers.From;
    for (const id of ['rules','headers','auth','ioc']) el(id).replaceChildren();
    for (const f of r.findings) row('rules','+'+f.points,f.rule+'\n'+f.evidence);
    if (!r.findings.length) row('rules','0','No scoring rules matched.');
    for (const [k,v] of Object.entries(r.auth)) row('auth',k.toUpperCase(),v);
    for (const [k,v] of Object.entries(r.headers)) if (v) row('headers',k,v);
    for (const url of r.urls) row('ioc','URL',url.replace(/^http/i,'hxxp').replaceAll('.','[.]'));
    for (const ip of r.ips) row('ioc','IPv4',ip);
    for (const f of r.files) row('ioc','Attachment',f.name+' · '+f.mime+' · '+f.size+' bytes\nSHA-256 '+f.sha256);
    if (!el('ioc').childElementCount) row('ioc','—','None extracted');
    el('hash').textContent = 'Message SHA-256   '+r.sha256;
    panel.hidden = el('snapshot').disabled = el('export').disabled = el('print').disabled = false;
  } catch (err) {
    if (seq === request) el('status').textContent = err.message;
  }
}
el('choose').onclick = () => el('file').click();
el('file').onchange = event => {
  const file = event.target.files[0];
  if (!file) return;
  event.target.value = '';
  review('/analyze', 'LOCAL FILE / '+file.name, {method:'POST',body:file,headers:{'Content-Type':'application/octet-stream'}});
};
for (const name of ['meeting','invoice']) el(name).onclick = () => review('/'+name,'SAMPLE / '+name+'.eml');
el('print').onclick = () => window.print();
el('export').onclick = () => {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([JSON.stringify(current,null,2)],{type:'application/json'}));
  a.download = 'case-'+current.sha256.slice(0,12)+'.json';
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href),1000);
};
function addLookup(file) {
  const button = document.createElement('button');
  const result = document.createElement('p');
  button.textContent = 'Check hash · '+file.name;
  el('checks').append(button, result);
  button.onclick = async () => {
    if (!confirm('Send this attachment hash to VirusTotal?\n'+file.sha256)) return;
    button.disabled = true;
    result.textContent = 'Checking…';
    try {
      const res = await fetch('/reputation', {method:'POST', body:file.sha256,
        headers:{'Content-Type':'application/octet-stream'}});
      const stats = await res.json();
      if (!res.ok) throw Error(stats.error || 'Lookup failed');
      file.virusTotal = {...stats, checkedAt:new Date().toISOString()};
      result.textContent = file.name+' — '+stats.malicious+' malicious · '+stats.suspicious+
        ' suspicious · '+stats.undetected+' undetected';
    } catch (error) {
      result.textContent = error.message;
    } finally {
      button.disabled = false;
    }
  };
}
el('theme').onclick = () => {
  const dark = document.body.classList.toggle('dark');
  el('theme').textContent = dark ? 'Light mode' : 'Dark mode';
};
el('invoice').click();

async function saveSnapshot() {
  const report = current;
  if (!report) return;
  const card = document.querySelector('article').cloneNode(true);
  const wrapper = document.createElement('div');
  wrapper.className = document.body.className;
  const css = document.createElement('style');
  css.textContent = Array.from(document.styleSheets[0].cssRules, rule => rule.cssText)
    .join('\n').replaceAll('body.dark', '.dark') +
    ' .capture{padding:24px;font:15px/1.55 system-ui;background:#f3f5f7;color:#172f43;overflow-wrap:anywhere}.capture.dark{background:#0c1722;color:white}';
  wrapper.classList.add('capture');
  const heading = document.createElement('strong');
  heading.textContent = 'PhishLens 1.2   /   '+el('status').textContent;
  card.querySelector('#vt').remove();
  wrapper.append(css, heading, card);
  const width = Math.ceil(document.querySelector('article').offsetWidth)+48;
  const height = Math.ceil(document.querySelector('article').offsetHeight)+145;
  if (height > 8000) throw Error('Use Print / PDF for longer cases.');
  const xml = new XMLSerializer().serializeToString(wrapper);
  const svg = '<svg xmlns="http://www.w3.org/2000/svg" width="'+width+'" height="'+height+
    '"><foreignObject width="100%" height="100%">'+xml+'</foreignObject></svg>';
  const img = new Image();
  img.src = 'data:image/svg+xml;charset=utf-8,'+encodeURIComponent(svg);
  await img.decode();
  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  canvas.getContext('2d').drawImage(img,0,0);
  const link = document.createElement('a');
  link.href = canvas.toDataURL('image/png');
  link.download = 'phishlens-'+report.sha256.slice(0,12)+'.png';
  link.click();
}
el('snapshot').onclick = () => saveSnapshot().catch(() =>
  alert('Screenshot unavailable for this report. Use Print / PDF.'));
