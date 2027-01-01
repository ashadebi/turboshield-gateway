
let chartCat=null;let chartTrend=null;let threatPage=0;let threatTotalRows=0;
const nav=document.getElementById('nav');
const titles={dash:'Dashboard',analytics:'Analitik Trafik',waf:'WAF & Security',engines:'Security Engines',threats:'Threat Log',ratelimit:'Rate Limiting',botprotect:'Bot Protection',aliases:'Aliases & ACL',proxy:'Proxy & Routing',streams:'Streams',ai:'AI & Automation',integ:'Integrasi & Monitoring'};
nav.addEventListener('click',e=>{const a=e.target.closest('a');if(!a)return;
  document.querySelectorAll('.nav a').forEach(x=>x.classList.remove('active'));a.classList.add('active');
  const p=a.dataset.p;document.querySelectorAll('.page').forEach(x=>x.classList.remove('active'));
  document.getElementById('p-'+p).classList.add('active');document.getElementById('ptitle').textContent=titles[p];
  renderHelp(p);
  if(p==='waf')loadWaf();if(p==='engines')loadEngines();if(p==='threats')loadThreats();if(p==='proxy')loadHosts();if(p==='streams')loadStreams();if(p==='ai')loadAI();if(p==='integ')loadIntegrations();if(p==='ratelimit')loadRateLimits();if(p==='botprotect')loadBotProtect();if(p==='aliases')loadAliases();if(p==='analytics')loadAnalytics();
});
function tr(id,en){return (typeof curLang!=='undefined'&&curLang==='en')?en:id;}
function badge(c){const m={sqli:'SQL Injection',xss:'XSS',rce:'RCE',lfi:'LFI/Traversal',anomaly:'Anomaly'};
  const cls=['sqli','xss','rce','lfi','anomaly'].includes(c)?c:'def';return `<span class="badge ${cls}">${esc(m[c]||c)}</span>`;}

let CSRF='';
// P0.3: escape HTML — semua nilai dari server/log WAJIB lewat esc() sebelum masuk innerHTML.
function esc(v){return String(v===null||v===undefined?'':v).replace(/[&<>"'\/]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#x27;','/':'&#x2F;'}[c]));}
// P0.3: token CSRF terikat sesi (diambil dari /api/csrf setelah login).
async function loadCsrf(){try{const r=await fetch('/api/csrf');if(r.ok){const j=await r.json();CSRF=j.csrf_token||'';}}catch(e){}}
async function post(url,body){
  if(!CSRF)await loadCsrf();
  let r=await fetch(url,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded','X-CSRF-Token':CSRF},body:body||new URLSearchParams()});
  if(r.status===403){await loadCsrf();
    r=await fetch(url,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded','X-CSRF-Token':CSRF},body:body||new URLSearchParams()});}
  return r;
}
function fmtNum(n){return Number(n||0).toLocaleString((typeof curLang!=='undefined'&&curLang==='en')?'en-US':'id-ID');}
function fmtBytes(n){n=Number(n||0);if(n<1024)return n+' B';if(n<1048576)return (n/1024).toFixed(1)+' KB';if(n<1073741824)return (n/1048576).toFixed(1)+' MB';return (n/1073741824).toFixed(2)+' GB';}
function fmtWIB(t){
  if(!t)return '-';
  const d=new Date(t);
  if(isNaN(d))return String(t).slice(0,25);
  return d.toLocaleString((typeof curLang!=='undefined'&&curLang==='en')?'en-US':'id-ID',{timeZone:'Asia/Jakarta',day:'2-digit',month:'short',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false})+' WIB';
}
const SEV_LABEL={kritis:'🔴 Kritis',tinggi:'🟠 Tinggi',sedang:'🟡 Sedang',rendah:'⚪ Rendah'};
function sevBadge(sev){const k=['kritis','tinggi','sedang','rendah'].includes(sev)?sev:'rendah';
  return `<span class="badge ${k}">${esc(SEV_LABEL[k])}</span>`;}
function statusPill(st){const s=String(st||'-');const cls=s==='403'?'off':(s.startsWith('2')?'det':'');
  return `<span class="pill ${cls}">${esc(s)}</span>`;}
function renderTopList(elId,obj,clickable){
  const el=document.getElementById(elId);if(!el)return;
  const entries=Object.entries(obj||{});
  if(!entries.length){el.innerHTML='<p data-ts-style="color:var(--mut);font-size:13px;margin:0">Belum ada data.</p>';return;}
  const max=Math.max(...entries.map(e=>e[1]),1);
  el.innerHTML=entries.map(([k,v])=>`<div class="row ${clickable?'clickable':''}" ${clickable?`data-ip="${esc(k)}" title="Filter Threat Log untuk IP ini"`:''}><span class="lbl mono" title="${esc(k)}">${esc(k)}</span><span class="bar"><i data-ts-style="width:${Math.round(v/max*100)}%"></i></span><span class="val">${fmtNum(v)}×</span></div>`).join('');
  if(clickable)el.querySelectorAll('[data-ip]').forEach(d=>d.addEventListener('click',()=>filterByIp(d.dataset.ip)));
}
function filterByIp(ip){
  document.querySelector('.nav a[data-p="threats"]').click();
  document.getElementById('th-ip').value=ip;threatPage=0;loadThreats();
}
async function loadOverview(){
  try{
    const r=await fetch('/api/overview');if(r.status===401){location.href='/';return;}
    const j=await r.json();
    document.getElementById('admin-email').textContent=j.admin_email;
    const h=j.health;
    document.getElementById('s-cpu').textContent=h.cpu_percent+'%';
    document.getElementById('b-cpu').style.width=h.cpu_percent+'%';
    document.getElementById('s-mem').textContent=h.mem_percent+'%';
    document.getElementById('s-mem-sub').textContent=h.mem_used_gb+' / '+h.mem_total_gb+' GB';
    document.getElementById('s-disk').textContent=h.disk_percent+'%';
    document.getElementById('s-disk-sub').textContent=h.disk_free_gb+' GB bebas';
    document.getElementById('s-threat').textContent=fmtNum(j.threat_total);
    const _np=document.getElementById('nav-threat-pill');if(_np){_np.textContent=fmtNum(j.threat_total);_np.style.display=j.threat_total?'':'none';}
    const sub=document.getElementById('s-threat-sub');
    if(sub&&j.threat_24h!==undefined){
      const delta=j.threat_24h-(j.threat_prev_24h||0);
      sub.textContent=fmtNum(j.threat_24h)+' serangan 24 jam terakhir ('+(delta>=0?'+':'')+fmtNum(delta)+' vs kemarin) · '+fmtNum(j.unique_ips_24h||0)+' IP unik';
    }
    renderTopList('top-ips',j.top_ips,true);
    renderTopList('top-uris',j.top_uris,false);
    renderTopList('top-hosts',j.top_hosts,false);
    // health table
    const ht=document.getElementById('health-tbl');
    ht.innerHTML=`
      <tr><td>🖥️ CPU</td><td class="mono">${h.cpu_percent}%</td></tr>
      <tr><td>🧠 Memori</td><td class="mono">${h.mem_used_gb} / ${h.mem_total_gb} GB (${h.mem_percent}%)</td></tr>
      <tr><td>💾 Disk</td><td class="mono">${h.disk_free_gb} / ${h.disk_total_gb} GB bebas</td></tr>
      <tr><td>🌡️ Suhu CPU</td><td class="mono">${h.temp_c!==null?h.temp_c+' °C':'N/A (VPS)'}</td></tr>
      <tr><td>🛡️ WAF</td><td class="mono">${esc(j.waf.state)} / ${esc(j.waf.health)}</td></tr>
      <tr><td>⏱️ Boot</td><td class="mono">${esc(h.boot)}</td></tr>`;
    // recent
    const rt=document.getElementById('recent-tbl');
    if(!j.recent.length){rt.innerHTML='<tr><td colspan="7" data-ts-style="color:var(--mut)">Belum ada serangan tercatat. 🎉</td></tr>';}
    else{rt.innerHTML=j.recent.map(t=>`<tr><td class="mono" title="${esc(t.time||'')}">${esc(fmtWIB(t.time))}</td><td class="mono">${esc(t.ip)}</td><td class="hide-mobile">${esc(t.method)}</td><td class="mono" title="${esc((t.host?t.host+' ':'')+(t.uri||''))}">${esc(t.host?t.host+' ':'')}${esc((t.uri||'').slice(0,60))} ${t.count>1?'<span class="pill">×'+fmtNum(t.count)+'</span>':''}</td><td>${t.categories.map(badge).join(' ')}</td><td>${sevBadge(t.severity)}</td><td>${statusPill(t.status)}</td></tr>`).join('');}
    // chart kategori: bar horizontal terurut, label ramah, warna severity
    const CAT_LABEL={sqli:'SQL Injection',xss:'XSS',rce:'RCE',lfi:'LFI/Traversal',anomaly:'Anomaly'};
    const CAT_COLOR={rce:'#d92d20',sqli:'#e8590c',xss:'#d9a400',lfi:'#2b7de0',anomaly:'#5d7280'};
    const catEntries=Object.entries(j.threat_by_cat||{}).sort((a,b)=>b[1]-a[1]);
    const labels=catEntries.map(e=>CAT_LABEL[e[0]]||e[0]);
    const data=catEntries.map(e=>e[1]);
    const canvas=document.getElementById('chart-cat');
    const empty=document.getElementById('chart-cat-empty');
    if(empty) empty.style.display = labels.length ? 'none' : 'flex';
    if(chartCat){try{chartCat.destroy();}catch(_e){} chartCat=null;}
    if(typeof Chart === 'undefined'){
      if(empty){empty.style.display='flex';empty.textContent='Chart library gagal dimuat';}
    } else if(labels.length){
      chartCat=new Chart(canvas,{type:'bar',
        data:{labels:labels,datasets:[{data:data,
          backgroundColor:catEntries.map(e=>CAT_COLOR[e[0]]||'#0e9f8a'),borderRadius:6}]},
        options:{indexAxis:'y',responsive:true,
          plugins:{legend:{display:false},
            tooltip:{callbacks:{label:(c)=>' '+fmtNum(c.parsed.x)+' serangan'}}},
          scales:{x:{ticks:{precision:0}},y:{grid:{display:false}}}}});
    }
    // tren 24 jam
    const trend=j.trend_24h||[];
    const tCanvas=document.getElementById('chart-trend');
    const tEmpty=document.getElementById('chart-trend-empty');
    const trendTotal=trend.reduce((a,b)=>a+(b.count||0),0);
    if(tEmpty)tEmpty.style.display=trendTotal?'none':'flex';
    if(chartTrend){try{chartTrend.destroy();}catch(_e){} chartTrend=null;}
    if(typeof Chart!=='undefined'&&trendTotal&&tCanvas){
      chartTrend=new Chart(tCanvas,{type:'line',
        data:{labels:trend.map(b=>b.hour_wib),datasets:[{data:trend.map(b=>b.count),
          borderColor:'#0e9f8a',borderWidth:2.6,fill:true,tension:.35,pointRadius:0,pointHoverRadius:4,pointBackgroundColor:'#fff',pointBorderColor:'#0e9f8a',
          backgroundColor:(c)=>{const{ctx,chartArea}=c.chart;if(!chartArea)return 'rgba(14,159,138,.25)';const g=ctx.createLinearGradient(0,chartArea.top,0,chartArea.bottom);g.addColorStop(0,'rgba(14,159,138,.38)');g.addColorStop(1,'rgba(14,159,138,.02)');return g;}}]},
        options:{responsive:true,plugins:{legend:{display:false},
          tooltip:{callbacks:{label:(c)=>' '+fmtNum(c.parsed.y)+' serangan'}}},
          scales:{y:{ticks:{precision:0},beginAtZero:true},x:{grid:{display:false},ticks:{maxTicksLimit:8}}}}});
    }
  }catch(e){console.error(e);}
}
let wafLive=null,wafDefaults=null;
function wafFill(j){
  setPill(j.engine_mode);setToggle(j.engine_mode);
  document.getElementById('waf-pl').value=String(j.paranoia_level||1);
  document.getElementById('waf-audit').value=j.audit_engine||'RelevantOnly';
  document.getElementById('thr').value=j.inbound_threshold;
  document.getElementById('waf-thr-out').value=j.outbound_threshold;
  document.getElementById('waf-reqbody').value=(j.request_body_limit/1048576).toFixed(2).replace(/\.?0+$/,'');
  document.getElementById('waf-respbody').value=(j.response_body_limit/1048576).toFixed(2).replace(/\.?0+$/,'');
  document.getElementById('waf-methods').value=(j.allowed_methods||[]).join(', ');
  document.getElementById('waf-versions').value=(j.allowed_http_versions||[]).join(', ');
  document.getElementById('waf-ctypes').value=(j.allowed_content_types||[]).join(', ');
  document.getElementById('waf-maxargs').value=j.max_num_args||0;
  document.getElementById('waf-arglen').value=j.arg_length||0;
  document.getElementById('waf-totalarg').value=j.total_arg_length||0;
  wafDiff();
}
function wafCollect(){
  const mb=id=>Math.round(parseFloat(document.getElementById(id).value||'0')*1048576);
  const csv=id=>document.getElementById(id).value.split(',').map(v=>v.trim()).filter(Boolean);
  return {engine_mode:curMode,
    paranoia_level:parseInt(document.getElementById('waf-pl').value,10),
    audit_engine:document.getElementById('waf-audit').value,
    inbound_threshold:parseInt(document.getElementById('thr').value,10),
    outbound_threshold:parseInt(document.getElementById('waf-thr-out').value,10),
    request_body_limit:mb('waf-reqbody'),response_body_limit:mb('waf-respbody'),
    allowed_methods:csv('waf-methods').map(v=>v.toUpperCase()),
    allowed_http_versions:csv('waf-versions').map(v=>v.toUpperCase()),
    allowed_content_types:csv('waf-ctypes').map(v=>v.toLowerCase()),
    max_num_args:parseInt(document.getElementById('waf-maxargs').value||'0',10),
    arg_length:parseInt(document.getElementById('waf-arglen').value||'0',10),
    total_arg_length:parseInt(document.getElementById('waf-totalarg').value||'0',10)};
}
function wafValidate(c){
  const bad=(id,en)=>tr(id,en);
  if(!(c.paranoia_level>=1&&c.paranoia_level<=4))return bad('Paranoia Level harus 1–4.','Paranoia Level must be 1–4.');
  if(!(c.inbound_threshold>=1&&c.inbound_threshold<=100))return bad('Threshold inbound harus 1–100.','Inbound threshold must be 1–100.');
  if(!(c.outbound_threshold>=1&&c.outbound_threshold<=100))return bad('Threshold outbound harus 1–100.','Outbound threshold must be 1–100.');
  if(!(c.request_body_limit>=1024&&c.request_body_limit<=104857600))return bad('Batas body request harus 0,01–100 MB.','Request body limit must be 0.01–100 MB.');
  if(!(c.response_body_limit>=1024&&c.response_body_limit<=10485760))return bad('Batas body response harus 0,01–10 MB.','Response body limit must be 0.01–10 MB.');
  if(!c.allowed_methods.length||c.allowed_methods.some(m=>!/^[A-Z][A-Z0-9-]{0,19}$/.test(m)))return bad('Metode HTTP tidak valid (huruf besar/angka/strip, pisah koma).','Invalid HTTP method (uppercase/digits/dash, comma-separated).');
  const vers=['HTTP/0.9','HTTP/1.0','HTTP/1.1','HTTP/2','HTTP/2.0','HTTP/3','HTTP/3.0'];
  if(!c.allowed_http_versions.length||c.allowed_http_versions.some(v=>!vers.includes(v)))return bad('Versi HTTP tidak valid (contoh HTTP/1.1, HTTP/2).','Invalid HTTP version (e.g. HTTP/1.1, HTTP/2).');
  if(!c.allowed_content_types.length||c.allowed_content_types.some(t=>!/^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/.test(t)))return bad('Content-Type tidak valid (format tipe/subtipe, pisah koma).','Invalid Content-Type (type/subtype format, comma-separated).');
  if(c.max_num_args<0||c.arg_length<0||c.total_arg_length<0)return bad('Batas argumen tidak boleh negatif (0 = nonaktif).','Argument limits must not be negative (0 = off).');
  return '';
}
function wafDiff(){
  const el=document.getElementById('waf-diff');if(!el||!wafLive)return;
  const c=wafCollect();const labels={engine_mode:tr('Mode Engine','Engine Mode'),paranoia_level:'Paranoia Level',audit_engine:'Audit Log',inbound_threshold:'Threshold Inbound',outbound_threshold:'Threshold Outbound',request_body_limit:tr('Batas Body Request','Request Body Limit'),response_body_limit:tr('Batas Body Response','Response Body Limit'),allowed_methods:tr('Metode Diizinkan','Allowed Methods'),allowed_http_versions:tr('Versi HTTP Diizinkan','Allowed HTTP Versions'),allowed_content_types:tr('Content-Type Diizinkan','Allowed Content-Types'),max_num_args:tr('Maks Argumen','Max Arguments'),arg_length:tr('Maks Panjang Argumen','Max Argument Length'),total_arg_length:tr('Maks Total Argumen','Max Total Argument Length')};
  const fmt=v=>Array.isArray(v)?v.join(', '):String(v);
  const rows=Object.keys(labels).filter(k=>fmt(c[k])!==fmt(wafLive[k])).map(k=>'<div>• <b>'+esc(labels[k])+'</b>: '+esc(fmt(wafLive[k]))+' → <b>'+esc(fmt(c[k]))+'</b></div>');
  el.innerHTML=rows.length?rows.join(''):esc(tr('Tidak ada perubahan dari nilai live.','No changes from the live values.'));
}
function wafPreset(name){
  if(!wafLive)return;
  const base=Object.assign({},wafLive);
  if(name==='balanced'){base.engine_mode='On';base.paranoia_level=1;base.inbound_threshold=5;base.outbound_threshold=4;}
  if(name==='strict'){base.engine_mode='On';base.paranoia_level=2;base.inbound_threshold=5;base.outbound_threshold=4;}
  if(name==='monitor'){base.engine_mode='DetectionOnly';}
  wafFill(base);
  const m=document.getElementById('waf-msg');m.className='msg ok';
  m.textContent=tr('Preset dimuat ke form. Periksa Pratinjau Perubahan, lalu klik Terapkan.','Preset loaded into the form. Check the Change Preview, then click Apply.');
}
function wafResetDefaults(){if(wafDefaults)wafFill(wafDefaults);}
async function loadWaf(){
  const r=await fetch('/api/waf');const j=await r.json();
  wafLive=j;wafDefaults=j.defaults||null;wafFill(j);
  const cr=await fetch('/api/custom-rules');const cj=await cr.json();
  document.getElementById('custom').value=cj.content||'';
  loadExclusions();
}
let curMode='On';
function setToggle(m){curMode=m;document.querySelectorAll('#mode-toggle .opt').forEach(o=>o.classList.toggle('on',o.dataset.m===m));wafDiff();}
function setPill(m){const p=document.getElementById('waf-pill');p.textContent=m;p.className='pill'+(m==='Off'?' off':m==='DetectionOnly'?' det':'');}
document.getElementById('mode-toggle').addEventListener('click',e=>{const o=e.target.closest('.opt');if(o)setToggle(o.dataset.m);});
['waf-pl','waf-audit','thr','waf-thr-out','waf-reqbody','waf-respbody','waf-methods','waf-versions','waf-ctypes','waf-maxargs','waf-arglen','waf-totalarg'].forEach(id=>{
  const el=document.getElementById(id);if(el){el.addEventListener('input',wafDiff);el.addEventListener('change',wafDiff);}
});
async function saveWaf(){
  const c=wafCollect();const m=document.getElementById('waf-msg');
  const invalid=wafValidate(c);
  if(invalid){m.className='msg err';m.textContent='⚠️ '+invalid;return;}
  const b=new URLSearchParams({engine_mode:c.engine_mode,anomaly_threshold:c.inbound_threshold,
    paranoia_level:c.paranoia_level,outbound_threshold:c.outbound_threshold,
    request_body_limit:c.request_body_limit,response_body_limit:c.response_body_limit,
    audit_engine:c.audit_engine,allowed_methods:c.allowed_methods.join(','),
    allowed_http_versions:c.allowed_http_versions.join(','),
    allowed_content_types:c.allowed_content_types.join(','),
    max_num_args:c.max_num_args,arg_length:c.arg_length,total_arg_length:c.total_arg_length});
  try{const r=await post('/api/waf',b);
    const j=await r.json();
    if(j.status==='ok'){wafLive=j;wafFill(j);m.className='msg ok';m.textContent=tr('✅ Setting WAF diterapkan & WAF di-reload. Mode: ','✅ WAF settings applied & WAF reloaded. Mode: ')+j.engine_mode+', Paranoia '+j.paranoia_level+', threshold '+j.inbound_threshold+'/'+j.outbound_threshold;}
    else if(j.detail){m.className='msg err';m.textContent='⚠️ '+j.detail;}
    else{m.className='msg err';m.textContent=tr('⚠️ Tersimpan tapi reload gagal: ','⚠️ Saved but reload failed: ')+j.reload_msg;}
  }catch(e){m.className='msg err';m.textContent='Error: '+e.message;}
}
async function saveCustom(){
  const b=new URLSearchParams({content:document.getElementById('custom').value});
  const m=document.getElementById('custom-msg');
  try{const r=await post('/api/custom-rules',b);
    const j=await r.json();
    if(j.status==='ok'){m.className='msg ok';m.textContent='✅ Custom rules tersimpan & WAF di-reload.';}
    else{m.className='msg err';m.textContent='⚠️ Tersimpan tapi reload gagal: '+j.reload_msg;}
  }catch(e){m.className='msg err';m.textContent='Error: '+e.message;}
}
function resetThreatFilters(){
  document.getElementById('th-q').value='';document.getElementById('th-cat').value='';
  document.getElementById('th-ip').value='';document.getElementById('th-range').value='';
  threatPage=0;loadThreats();
}
function threatParams(){
  const params=new URLSearchParams();
  const q=document.getElementById('th-q').value.trim();
  const cat=document.getElementById('th-cat').value;
  const ip=document.getElementById('th-ip').value.trim();
  const range=document.getElementById('th-range').value;
  if(q)params.set('q',q); if(cat)params.set('category',cat); if(ip)params.set('ip',ip);
  if(range)params.set('since',new Date(Date.now()-Number(range)*3600*1000).toISOString());
  return params;
}
function exportThreats(fmt){
  const params=threatParams();params.set('format',fmt);
  window.location.href='/api/threats/export?'+params.toString();
}
function threatPrev(){if(threatPage>0){threatPage--;loadThreats();}}
function threatNext(){
  const size=Number(document.getElementById('th-pagesize').value||50);
  if((threatPage+1)*size<threatTotalRows){threatPage++;loadThreats();}
}
async function loadThreats(){
  loadLogStatus();
  const t=document.getElementById('threats-tbl');
  const totalEl=document.getElementById('threats-total');
  const size=Number(document.getElementById('th-pagesize').value||50);
  const params=threatParams();
  params.set('limit',size);params.set('offset',threatPage*size);
  t.innerHTML='<tr><td colspan="9" data-ts-style="color:var(--mut)">Memuat…</td></tr>';
  try{
    const r=await fetch('/api/threats?'+params.toString());
    if(r.status===401){location.href='/';return;}
    const j=await r.json();
    threatTotalRows=j.total_rows!==undefined?j.total_rows:(j.total||0);
    if(totalEl)totalEl.textContent=fmtNum(j.total_events||0)+' serangan ('+fmtNum(threatTotalRows)+' pola unik) tercatat persisten di SQLite.';
    const pages=Math.max(1,Math.ceil(threatTotalRows/size));
    document.getElementById('th-page-info').textContent='Halaman '+(threatPage+1)+' dari '+pages;
    document.getElementById('th-prev').disabled=threatPage<=0;
    document.getElementById('th-next').disabled=(threatPage+1)*size>=threatTotalRows;
    if(!j.threats.length){
      const filtered=params.has('q')||params.has('category')||params.has('ip')||params.has('since');
      t.innerHTML='<tr><td colspan="9" data-ts-style="color:var(--mut)">'+(filtered?'Tidak ada hasil untuk filter ini. <a href="#" data-ts-click="resetThreatFilters" data-ts-prevent="1">Reset filter</a>':'Belum ada serangan tercatat. 🎉')+'</td></tr>';
      return;
    }
    t.innerHTML=j.threats.map(x=>`<tr><td class="mono" title="${esc(x.time||'')}">${esc(fmtWIB(x.time))}</td><td class="mono">${esc(x.ip)}</td><td class="hide-mobile">${esc(x.method)}</td><td class="mono" title="${esc((x.host?x.host+' ':'')+(x.uri||''))}">${esc(x.host?x.host+' ':'')}${esc((x.uri||'').slice(0,70))}</td><td>${x.categories.map(badge).join(' ')}</td><td>${sevBadge(x.severity)}</td><td class="mono"><span class="pill">×${fmtNum(x.count||1)}</span></td><td class="mono hide-mobile" data-ts-style="font-size:11px" title="${esc((x.messages||[]).join('; '))}">${esc((x.messages||[]).join('; ').slice(0,90))}${x.rule_ids&&x.rule_ids.length?'<br>'+x.rule_ids.map(rid=>`<button class="save secondary" data-ts-style="padding:1px 7px;margin:1px;font-size:11px" data-rule-id="${esc(rid)}" data-rule-host="${esc(x.host||'')}" data-rule-uri="${esc(x.uri||'')}" title="Buat CRS exclusion untuk rule ini">rule ${esc(rid)}</button>`).join(' '):''}</td><td><button class="save" data-ts-style="padding:3px 9px;margin:0;background:var(--danger-bg);color:var(--crit)" data-block-ip="${esc(x.ip)}" title="Tambah IP ke alias blocklist">🚫 Blokir IP</button></td></tr>`).join('');
    bindThreatButtons(t);
  }catch(e){
    t.innerHTML='<tr><td colspan="9" data-ts-style="color:var(--red)">Gagal memuat Threat Log: '+esc(e.message)+' <a href="#" data-ts-click="loadThreats" data-ts-prevent="1">Coba lagi</a></td></tr>';
  }
}
async function loadLogStatus(){
  const el=document.getElementById('log-status');if(!el)return;
  try{
    const r=await fetch('/api/logs/status');if(!r.ok)return;
    const j=await r.json();
    const arch=(j.archives||[]).length;
    el.innerHTML=
      '<span>📄 Audit log: <b>'+fmtBytes(j.audit_size)+'</b> (rotasi otomatis &gt; '+esc(j.audit_max_mb)+' MB)</span>'+
      '<span>🗄️ Arsip: <b>'+arch+'</b> berkas .gz (simpan '+esc(j.archive_keep)+')</span>'+
      '<span>♻️ Rotasi terakhir: <b>'+esc(j.last_rotation?fmtWIB(j.last_rotation):'belum pernah')+'</b></span>'+
      '<span>💾 threats.db: <b>'+fmtBytes(j.db_size)+'</b> · '+fmtNum(j.threat_events)+' event · retensi '+esc(j.retention_days)+' hari</span>'+
      '<span>⚙️ Worker: <b>'+esc(j.worker&&j.worker.last_run?fmtWIB(j.worker.last_run):'belum jalan')+'</b>'+(j.worker&&j.worker.last_error?' · <b data-ts-style="color:var(--red)">'+esc(j.worker.last_error)+'</b>':'')+'</span>';
  }catch(e){}
}
async function rotateLog(){
  const m=document.getElementById('log-msg');
  try{
    const r=await post('/api/logs/rotate');
    const j=await r.json();
    if(r.ok){m.className='msg ok';m.textContent='✅ Log ter-rotate: '+(j.rotation.archive||'')+' ('+fmtBytes(j.rotation.size_before||0)+' sebelum rotasi).';}
    else{m.className='msg err';m.textContent='⚠️ Rotasi gagal: '+(j.detail||r.status);}
  }catch(e){m.className='msg err';m.textContent='Error: '+e.message;}
  loadLogStatus();loadThreats();
}
async function loadAuditLog(){
  const t=document.getElementById('audit-tbl');
  const q=document.getElementById('log-q').value.trim();
  t.innerHTML='<tr><td colspan="8" data-ts-style="color:var(--mut)">Memuat log audit…</td></tr>';
  try{
    const r=await fetch('/api/logs/audit?limit=100'+(q?'&q='+encodeURIComponent(q):''));
    const j=await r.json();
    if(!j.events||!j.events.length){
      t.innerHTML='<tr><td colspan="8" data-ts-style="color:var(--mut)">Tidak ada event audit yang cocok.</td></tr>';return;
    }
    t.innerHTML=j.events.map(ev=>`<tr><td class="mono" title="${esc(ev.time||'')}">${esc(ev.time_wib||fmtWIB(ev.time))}</td><td class="mono">${esc(ev.ip)}</td><td>${esc(ev.method)}</td><td class="mono" title="${esc((ev.host?ev.host+' ':'')+(ev.uri||''))}">${esc(ev.host?ev.host+' ':'')}${esc((ev.uri||'').slice(0,70))}</td><td>${(ev.categories||[]).map(badge).join(' ')}</td><td>${sevBadge(ev.severity)}</td><td>${statusPill(ev.status)}</td><td><details class="rawlog"><summary>JSON</summary><pre>${esc(JSON.stringify(ev.raw||{},null,2))}</pre></details></td></tr>`).join('');
  }catch(e){
    t.innerHTML='<tr><td colspan="8" data-ts-style="color:var(--red)">Gagal membaca log: '+esc(e.message)+'</td></tr>';
  }
}
async function changePassword(){
  const m=document.getElementById('pw-msg');
  const b=new URLSearchParams({
    current_password:document.getElementById('pw-current').value,
    new_password:document.getElementById('pw-new').value});
  try{
    const r=await post('/api/account/password',b);
    const j=await r.json();
    if(r.ok){m.className='msg ok';m.textContent='✅ Password berhasil diganti. Sesi lain sudah dicabut.';
      document.getElementById('pw-current').value='';document.getElementById('pw-new').value='';}
    else{m.className='msg err';m.textContent='⚠️ '+(j.detail||'Gagal mengganti password.');}
  }catch(e){m.className='msg err';m.textContent='Error: '+e.message;}
}
async function logout(){await post('/api/logout');location.href='/';}



// ============ SECURITY ENGINES ============
function engineStatusText(st){
 const state=(st&&st.state)||(st&&st.container)||'';
 const health=(st&&st.health)||'';
 if(state==='running'||state==='healthy')return '🟢 berjalan'+(health&&health!=='n/a'?' ('+health+')':'');
 if(state==='not_installed')return '⚪ belum terpasang / container tidak ditemukan';
 if(!state)return '⚪ status tidak diketahui';
 return '🟡 '+state+(health&&health!=='n/a'?' ('+health+')':'');
}
async function loadEngines(){
 const cor=document.getElementById('eng-coraza'),cs=document.getElementById('eng-crowdsec');
 try{
  const r=await fetch('/api/security-engines');if(r.status===401){location.href='/';return;}
  const j=await r.json(); const c=j.config||{}, st=j.status||{};
  cor.textContent='Status WAF: '+engineStatusText(st.coraza);
  const crowd=st.crowdsec||{};
  cs.textContent='Container: '+engineStatusText(crowd)+' · Bouncer: '+engineStatusText({container:crowd.bouncer})+
    ((c.crowdsec&&c.crowdsec.enabled)?'':' · CrowdSec belum diaktifkan — centang "Aktifkan CrowdSec" lalu Simpan Pilihan.');
  document.getElementById('eng-crowdsec-enabled').checked=!!(c.crowdsec&&c.crowdsec.enabled);
  document.getElementById('eng-crowdsec-mode').value=(c.crowdsec&&c.crowdsec.mode)||'detect';
 }catch(e){cor.textContent='⚠️ Gagal memuat status engine: '+e.message;cs.textContent='';}
}
async function saveEngines(){
 const b=new URLSearchParams({crowdsec_enabled:document.getElementById('eng-crowdsec-enabled').checked,crowdsec_mode:document.getElementById('eng-crowdsec-mode').value});
 const m=document.getElementById('eng-msg');
 try{const r=await post('/api/security-engines',b); const j=await r.json(); m.className='msg '+(r.ok?'ok':'err'); m.textContent=(r.ok?'✅ ':'⚠️ ')+(j.note||j.detail||'tersimpan'); loadEngines();}catch(e){m.className='msg err';m.textContent=e.message;}
}
async function refreshCrowdsec(){
 const r=await fetch('/api/security-engines'); const j=await r.json(); const st=j.status&&j.status.crowdsec||{};
 document.getElementById('eng-crowdsec').textContent='Container: '+engineStatusText(st)+' · Bouncer: '+engineStatusText({container:st.bouncer}); }
async function reloadCrowdsec(){
 const m=document.getElementById('eng-msg');
 try{const r=await post('/api/security-engines/crowdsec/reload'); const j=await r.json(); m.className='msg '+(r.ok?'ok':'err'); m.textContent='✅ CrowdSec berhasil dimuat ulang.'; await loadEngines();}catch(e){m.className='msg err';m.textContent=e.message;}
}


// ============ PROXY MANAGER ============
let AI_PROVIDERS={}; let editingDomain=null; let HOSTS=[];
async function loadHosts(){
  const r=await fetch('/api/proxy-hosts');const j=await r.json();
  AI_PROVIDERS=j.ai_providers||{};
  HOSTS=j.hosts||[];
  const t=document.getElementById('hosts-tbl');
  loadProxyExtras();
  if(!HOSTS.length){t.innerHTML='<tr><td colspan="7" data-ts-style="color:var(--mut)">Belum ada proxy host yang dikonfigurasi. Klik "➕ Tambah Host" untuk menambahkan domain + upstream pertama.</td></tr>';return;}
  t.innerHTML=HOSTS.map((h,idx)=>{
    const ssl=h.ssl&&h.ssl.enabled;
    const wm=h.waf_mode||'On';
    const us=h.upstream_status||{ok:true,message:''};
    const wafBadge=wm==='Off'?'<span class="pill off">🔴 off</span>':wm==='DetectionOnly'?'<span class="pill det">🟡 detect</span>':'<span class="pill">🟢 on</span>';
    const upstreamText=`${esc(h.scheme)}://${esc(h.upstream)}`+(us.ok?'':'<br><span data-ts-style="color:#c0392b;font-size:12px">⚠️ '+esc(us.message)+'</span>');
    return `<tr>
      <td class="mono">${esc(h.domain)}</td>
      <td class="mono">${upstreamText}</td>
      <td>${wafBadge}</td>
      <td>${ssl?'<span class="pill">🔒 aktif</span>':'<span class="pill off">tidak</span>'}</td>
      <td>${h.websocket?'✓':'–'}</td>
      <td data-ts-style="font-size:12px">${[
        h.acl_count?('🧱 ACL×'+h.acl_count):'',
        h.exclusion_count?('🧩 excl×'+h.exclusion_count):'',
        (h.basic_auth_paths||[]).length?('🔐 basic-auth'):'',
        h.mtls_mode&&h.mtls_mode!=='off'?('🪪 mTLS '+esc(h.mtls_mode)):'',
        h.security_headers&&h.security_headers!=='off'?('🛡️ hdr '+esc(h.security_headers)):'',
        (h.upstreams||[]).length?('⚖️ '+h.upstreams.length+' upstream'):'',
      ].filter(Boolean).join('<br>')||'–'}</td>
      <td>
        <button class="save" data-ts-style="padding:4px 10px;margin:0" data-ts-click="editHost" data-ts-arg-num="${idx}">✏️</button>
        <button class="save" data-ts-style="padding:4px 10px;margin:0;background:var(--blue);color:#fff" data-ts-click="openSSL" data-ts-arg-num="${idx}">🔒 SSL</button>
        <button class="save" data-ts-style="padding:4px 10px;margin:0;background:var(--danger-bg);color:var(--crit)" data-ts-click="delHost" data-ts-arg-num="${idx}">🗑️</button>
      </td></tr>`;
  }).join('');
}
function openHostForm(){editingDomain=null;document.getElementById('host-form-title').textContent='➕ Tambah Proxy Host';
  ['f-domain','f-upstream','f-custom'].forEach(i=>document.getElementById(i).value='');
  document.getElementById('f-domain').disabled=false;
  document.getElementById('f-scheme').value='http';document.getElementById('f-waf').value='Off';
  document.getElementById('f-ws').checked=true;document.getElementById('f-exploit').checked=true;document.getElementById('f-forcessl').checked=false;
  document.getElementById('f-headers').value='off';document.getElementById('f-upstreams').value='';
  document.getElementById('f-tls-verify').checked=false;document.getElementById('f-sni').value='';
  document.getElementById('host-form').style.display='block';document.getElementById('host-msg').className='msg';}
function closeHostForm(){document.getElementById('host-form').style.display='none';}
function editHost(idx){const h=HOSTS[idx];if(!h)return;editingDomain=h.domain;
  document.getElementById('host-form-title').textContent='✏️ Edit: '+h.domain;
  document.getElementById('f-domain').value=h.domain;document.getElementById('f-domain').disabled=true;
  document.getElementById('f-upstream').value=h.upstream;document.getElementById('f-scheme').value=h.scheme||'http';
  document.getElementById('f-waf').value=h.waf_mode||'On';
  document.getElementById('f-ws').checked=!!h.websocket;document.getElementById('f-exploit').checked=!!h.block_exploits;
  document.getElementById('f-forcessl').checked=!!(h.ssl&&h.ssl.force);
  document.getElementById('f-custom').value=h.custom_config||'';
  document.getElementById('f-headers').value=h.security_headers||'off';
  document.getElementById('f-upstreams').value=(h.upstreams||[]).map(u=>[u.addr,u.weight,u.max_fails,u.fail_timeout].join(' ')).join('\n');
  document.getElementById('f-tls-verify').checked=!!h.upstream_tls_verify;
  document.getElementById('f-sni').value=h.upstream_sni||'';
  document.getElementById('host-form').style.display='block';document.getElementById('host-msg').className='msg';}
async function saveHost(){
  const b=new URLSearchParams({domain:document.getElementById('f-domain').value,upstream:document.getElementById('f-upstream').value,
    scheme:document.getElementById('f-scheme').value,websocket:document.getElementById('f-ws').checked,
    block_exploits:document.getElementById('f-exploit').checked,force_ssl:document.getElementById('f-forcessl').checked,
    waf_mode:document.getElementById('f-waf').value,
    security_headers:document.getElementById('f-headers').value,
    upstreams_text:document.getElementById('f-upstreams').value,
    upstream_tls_verify:document.getElementById('f-tls-verify').checked,
    upstream_sni:document.getElementById('f-sni').value,
    custom_config:document.getElementById('f-custom').value});
  const m=document.getElementById('host-msg');
  try{const r=await post('/api/proxy-hosts',b);
    const j=await r.json();
    if(!r.ok){m.className='msg err';m.textContent='⚠️ '+(j.detail||'Gagal');return;}
    m.className='msg ok';m.textContent='✅ Host tersimpan & WAF di-reload.';loadHosts();setTimeout(closeHostForm,900);
  }catch(e){m.className='msg err';m.textContent='Error: '+e.message;}
}
async function delHost(idx){const h=HOSTS[idx];if(!h)return;const domain=h.domain;if(!confirm(tr('Hapus host ','Delete host ')+domain+'?'))return;
  await post('/api/proxy-hosts/delete',new URLSearchParams({domain}));
  loadHosts();}
function openSSL(idx){const domain=HOSTS[idx]?HOSTS[idx].domain:'';if(!domain)return;document.getElementById('ssl-domain').textContent=domain;
  document.getElementById('ssl-panel').dataset.domain=domain;
  document.getElementById('ssl-panel').style.display='block';document.getElementById('ssl-msg').className='msg';
  document.getElementById('ssl-panel').scrollIntoView({behavior:'smooth'});}
async function reqLE(){const domain=document.getElementById('ssl-panel').dataset.domain;const m=document.getElementById('ssl-msg');
  m.className='msg';m.style.display='block';m.textContent='⏳ Meminta sertifikat Lets Encrypt… (bisa 10-30 detik)';
  const b=new URLSearchParams({domain,le_email:document.getElementById('le-email').value});
  try{const r=await post('/api/proxy-hosts/ssl-letsencrypt',b);
    const j=await r.json();
    if(!r.ok){m.className='msg err';m.textContent='⚠️ '+(j.detail||'Gagal');return;}
    m.className='msg ok';m.textContent='✅ '+j.message+(j.cert_info?'\\n'+j.cert_info:'');loadHosts();
  }catch(e){m.className='msg err';m.textContent='Error: '+e.message;}
}
function sslModeChange(){const mode=document.getElementById('ssl-mode').value;
  document.getElementById('ssl-separate').style.display=mode==='separate'?'block':'none';
  document.getElementById('ssl-bundle-pem').style.display=mode==='pem'?'block':'none';
  document.getElementById('ssl-bundle-pfx').style.display=mode==='pfx'?'block':'none';}
function fileB64(input){return new Promise((res,rej)=>{const f=input.files&&input.files[0];
  if(!f){res('');return;}
  if(f.size>262144){rej(new Error('File bundle terlalu besar (maks 256 KB)'));return;}
  const r=new FileReader();
  r.onload=()=>{const s=String(r.result);res(s.slice(s.indexOf(',')+1));};
  r.onerror=()=>rej(new Error('Gagal membaca file bundle'));
  r.readAsDataURL(f);});}
async function uploadCert(){const domain=document.getElementById('ssl-panel').dataset.domain;const m=document.getElementById('ssl-msg');
  const mode=document.getElementById('ssl-mode').value;
  m.className='msg';m.style.display='block';m.textContent='⏳ Mengunggah sertifikat…';
  try{
    let url,b;
    if(mode==='separate'){
      url='/api/proxy-hosts/ssl-upload';
      b=new URLSearchParams({domain,cert_pem:document.getElementById('up-cert').value,key_pem:document.getElementById('up-key').value});
    }else{
      url='/api/proxy-hosts/ssl-upload-bundle';
      let bundle_b64='';
      if(mode==='pem'){
        bundle_b64=await fileB64(document.getElementById('bundle-pem-file'));
        if(!bundle_b64){const t=document.getElementById('bundle-pem-text').value.trim();
          if(t)bundle_b64=btoa(unescape(encodeURIComponent(t)));}
      }else{
        bundle_b64=await fileB64(document.getElementById('bundle-pfx-file'));
      }
      if(!bundle_b64){m.className='msg err';m.textContent='⚠️ Pilih file bundle dulu (atau tempel isi bundle PEM).';return;}
      b=new URLSearchParams({domain,mode,bundle_b64,pfx_password:document.getElementById('bundle-pfx-pass').value});
    }
    const r=await post(url,b);
    const j=await r.json();
    if(!r.ok){m.className='msg err';m.textContent='⚠️ '+(j.detail||'Gagal');return;}
    m.className='msg ok';m.textContent='✅ '+j.message+(j.cert_info?'\\n'+j.cert_info:'');
    document.getElementById('bundle-pfx-pass').value='';
    loadHosts();
  }catch(e){m.className='msg err';m.textContent='Error: '+e.message;}
}



// ============ STREAMS ============
let STREAMS=[]; let editingStream=null;
async function loadStreams(){
  const r=await fetch('/api/streams'); const j=await r.json(); STREAMS=j.streams||[];
  const t=document.getElementById('streams-tbl');
  if(!STREAMS.length){t.innerHTML='<tr><td colspan="6" data-ts-style="color:var(--mut)">Belum ada stream. Klik "Tambah Stream".</td></tr>';return;}
  t.innerHTML=STREAMS.map((s,idx)=>`<tr><td class="mono">${esc(s.name)}</td><td class="mono">:${esc(s.listen_port)}</td><td>${esc((s.protocol||'tcp').toUpperCase())}</td><td class="mono">${esc(s.upstream_host)}:${esc(s.upstream_port)}</td><td>${s.enabled?'<span class="pill">aktif</span>':'<span class="pill off">nonaktif</span>'}</td><td><button class="save" data-ts-style="padding:4px 10px;margin:0" data-ts-click="editStream" data-ts-arg-num="${idx}">✏️</button> <button class="save" data-ts-style="padding:4px 10px;margin:0;background:var(--danger-bg);color:var(--crit)" data-ts-click="delStream" data-ts-arg-num="${idx}">🗑️</button></td></tr>`).join('');
}
function openStreamForm(){editingStream=null;document.getElementById('stream-form-title').textContent='➕ Tambah Stream';['s-name','s-listen','s-uphost','s-upport'].forEach(i=>document.getElementById(i).value='');document.getElementById('s-name').disabled=false;document.getElementById('s-proto').value='tcp';document.getElementById('s-enabled').value='true';document.getElementById('stream-form').style.display='block';document.getElementById('stream-msg').className='msg';}
function closeStreamForm(){document.getElementById('stream-form').style.display='none';}
function editStream(idx){const s=STREAMS[idx]; if(!s)return; editingStream=s.name;document.getElementById('stream-form-title').textContent='✏️ Edit: '+s.name;document.getElementById('s-name').value=s.name;document.getElementById('s-name').disabled=true;document.getElementById('s-listen').value=s.listen_port;document.getElementById('s-proto').value=s.protocol||'tcp';document.getElementById('s-uphost').value=s.upstream_host;document.getElementById('s-upport').value=s.upstream_port;document.getElementById('s-enabled').value=String(s.enabled!==false);document.getElementById('stream-form').style.display='block';document.getElementById('stream-msg').className='msg';}
async function saveStream(){const m=document.getElementById('stream-msg');const b=new URLSearchParams({name:document.getElementById('s-name').value,listen_port:document.getElementById('s-listen').value,protocol:document.getElementById('s-proto').value,upstream_host:document.getElementById('s-uphost').value,upstream_port:document.getElementById('s-upport').value,enabled:document.getElementById('s-enabled').value});try{const r=await post('/api/streams',b);const j=await r.json();if(!r.ok){m.className='msg err';m.textContent='⚠️ '+(j.detail||'Gagal');return;}m.className='msg ok';m.textContent='✅ Stream tersimpan & service stream reload.';loadStreams();setTimeout(closeStreamForm,900);}catch(e){m.className='msg err';m.textContent='Error: '+e.message;}}
async function delStream(idx){const st=STREAMS[idx];if(!st)return;const name=st.name;if(!confirm(tr('Hapus stream ','Delete stream ')+name+'?'))return;await post('/api/streams/delete',new URLSearchParams({name}));loadStreams();}

// ============ AI INTEGRATION ============
async function loadAI(){
  const r=await fetch('/api/ai-config');const j=await r.json();
  const sel=document.getElementById('ai-provider');
  sel.innerHTML=Object.entries(j.providers).map(([k,v])=>`<option value="${esc(k)}">${esc(v.label)}</option>`).join('');
  const c=j.config||{};const llm=c.llm||{};
  if(llm.provider)sel.value=llm.provider;
  document.getElementById('ai-model').value=llm.model||'';
  document.getElementById('ai-key').value='';
  document.getElementById('ai-key').placeholder=llm.api_key?('tersimpan: '+llm.api_key+' (kosongkan = tak berubah)'):'tempel API key';
  document.getElementById('ai-endpoint').value=llm.endpoint||'';
  document.getElementById('ai-enabled').checked=!!llm.enabled;
  document.getElementById('n8n-webhook').value=(c.n8n||{}).webhook||'';
  onProviderChange();
}
function onProviderChange(){const p=document.getElementById('ai-provider').value;const meta=AI_PROVIDERS[p]||{};
  const needs=meta.needs||[];
  document.getElementById('ai-key-wrap').style.display=needs.includes('api_key')?'block':'none';
  document.getElementById('ai-endpoint-wrap').style.display=needs.includes('endpoint')?'block':'none';
  if(meta.default_model&&!document.getElementById('ai-model').value)document.getElementById('ai-model').placeholder='mis. '+meta.default_model;
}
async function testAI(){const m=document.getElementById('ai-msg');m.className='msg';m.style.display='block';m.textContent='⏳ Menguji koneksi…';
  const b=new URLSearchParams({provider:document.getElementById('ai-provider').value,api_key:document.getElementById('ai-key').value,
    model:document.getElementById('ai-model').value,endpoint:document.getElementById('ai-endpoint').value});
  try{const r=await post('/api/ai-config/test',b);
    const j=await r.json();m.className='msg '+(j.status==='ok'?'ok':'err');m.textContent=(j.status==='ok'?'✅ ':'⚠️ ')+j.message;
  }catch(e){m.className='msg err';m.textContent='Error: '+e.message;}
}
async function saveAI(){const m=document.getElementById('ai-msg');
  const b=new URLSearchParams({provider:document.getElementById('ai-provider').value,api_key:document.getElementById('ai-key').value,
    model:document.getElementById('ai-model').value,endpoint:document.getElementById('ai-endpoint').value,
    n8n_webhook:document.getElementById('n8n-webhook').value,enabled:document.getElementById('ai-enabled').checked});
  try{const r=await post('/api/ai-config',b);
    const j=await r.json();m.className='msg ok';m.style.display='block';m.textContent='✅ Konfigurasi AI tersimpan.';
    document.getElementById('n8n-msg').className='msg ok';document.getElementById('n8n-msg').textContent='✅ Tersimpan.';loadAI();
  }catch(e){m.className='msg err';m.style.display='block';m.textContent='Error: '+e.message;}
}

// ============ LibreNMS ============
async function loadIntegrations(){
  const r=await fetch('/api/ai-config');const j=await r.json();const c=j.config||{};
  const ln=c.librenms||{};document.getElementById('ln-url').value=ln.url||'';
  document.getElementById('ln-token').placeholder=ln.token?('tersimpan: '+ln.token):'token API (kosongkan = tak berubah)';
  const tg=c.telegram||{};document.getElementById('tg-chat').value=tg.chat_id||'';
  document.getElementById('tg-token').placeholder=tg.token?('tersimpan: '+tg.token):'token bot (kosongkan = tak berubah)';
  document.getElementById('tg-notify').checked=tg.notify_setup!==false;
  document.getElementById('tg-notify-attacks').checked=tg.notify_attacks!==false;
  document.getElementById('tg-threshold').value=tg.attack_threshold||5;
  document.getElementById('tg-cooldown').value=tg.alert_cooldown_minutes||15;
}

// ============ RATE LIMITING ============
let RL_RULES=[]; let RL_HOSTS=[]; let editingRlId=null;
const SCOPE_LABEL={ip:'Per-IP',header:'Per-Header',cookie:'Per-Cookie',apikey:'Per-API-Key'};
async function loadRateLimits(){
  const r=await fetch('/api/rate-limits');const j=await r.json();
  RL_RULES=j.rules||[];RL_HOSTS=j.hosts||[];
  const sel=document.getElementById('rl-host');
  sel.innerHTML=RL_HOSTS.length?RL_HOSTS.map(h=>`<option value="${esc(h)}">${esc(h)}</option>`).join(''):'<option value="">(belum ada proxy host)</option>';
  const t=document.getElementById('rl-tbl');
  if(!RL_RULES.length){t.innerHTML='<tr><td colspan="7" data-ts-style="color:var(--mut)">Belum ada rule rate-limit yang dikonfigurasi — saat ini semua host tanpa batas laju (unlimited). Klik "➕ Tambah Rule" untuk membuat, mis. /login 5 req/menit per-IP.</td></tr>';return;}
  t.innerHTML=RL_RULES.map((r,idx)=>{
    const keyInfo=r.scope!=='ip'?` (${esc(r.key_name)})`:'';
    return `<tr>
      <td class="mono">${esc(r.host)}</td>
      <td class="mono">${esc(r.path_prefix)}</td>
      <td>${esc(SCOPE_LABEL[r.scope]||r.scope)}${keyInfo}</td>
      <td class="mono">${esc(r.rate)}/${r.unit==='m'?'menit':'detik'}</td>
      <td>${r.burst}</td>
      <td>${r.enabled?'<span class="pill">aktif</span>':'<span class="pill off">nonaktif</span>'}</td>
      <td>
        <button class="save" data-ts-style="padding:4px 10px;margin:0" data-ts-click="editRl" data-ts-arg-num="${idx}">✏️</button>
        <button class="save" data-ts-style="padding:4px 10px;margin:0;background:var(--danger-bg);color:var(--crit)" data-ts-click="delRl" data-ts-arg-num="${idx}">🗑️</button>
      </td></tr>`;
  }).join('');
}
function rlScopeChanged(){
  const s=document.getElementById('rl-scope').value;
  const wrap=document.getElementById('rl-keyname-wrap');
  const lbl=document.getElementById('rl-keyname-lbl');
  const srcWrap=document.getElementById('rl-keysrc-wrap');
  wrap.style.display=s==='ip'?'none':'block';
  srcWrap.style.display=s==='apikey'?'block':'none';
  lbl.textContent=s==='header'?'Nama Header (contoh: X-Client-Id)':s==='cookie'?'Nama Cookie (contoh: session_id)':s==='apikey'?'Nama Header/Param API-Key (contoh: X-API-Key)':'Nama';
}
function openRlForm(){editingRlId=null;document.getElementById('rl-form-title').textContent='➕ Tambah Rate-Limit Rule';
  document.getElementById('rl-path').value='/';document.getElementById('rl-scope').value='ip';
  document.getElementById('rl-keyname').value='';document.getElementById('rl-keysrc').value='header';
  document.getElementById('rl-rate').value=5;document.getElementById('rl-unit').value='m';document.getElementById('rl-burst').value=0;
  document.getElementById('rl-nodelay').checked=true;rlScopeChanged();
  document.getElementById('rl-form').style.display='block';document.getElementById('rl-msg').className='msg';}
function closeRlForm(){document.getElementById('rl-form').style.display='none';}
function editRl(idx){const r=RL_RULES[idx];if(!r)return;editingRlId=r.id;
  document.getElementById('rl-form-title').textContent='✏️ Edit Rule: '+r.host+r.path_prefix;
  document.getElementById('rl-host').value=r.host;document.getElementById('rl-path').value=r.path_prefix;
  document.getElementById('rl-scope').value=r.scope;document.getElementById('rl-keyname').value=r.key_name||'';
  document.getElementById('rl-keysrc').value=r.key_source||'header';
  document.getElementById('rl-rate').value=r.rate;document.getElementById('rl-unit').value=r.unit;
  document.getElementById('rl-burst').value=r.burst;document.getElementById('rl-nodelay').checked=!!r.nodelay;
  rlScopeChanged();
  document.getElementById('rl-form').style.display='block';document.getElementById('rl-msg').className='msg';}
async function saveRl(){
  const b=new URLSearchParams({rule_id:editingRlId||'',host:document.getElementById('rl-host').value,
    path_prefix:document.getElementById('rl-path').value,scope:document.getElementById('rl-scope').value,
    key_name:document.getElementById('rl-keyname').value,key_source:document.getElementById('rl-keysrc').value,
    rate:document.getElementById('rl-rate').value,unit:document.getElementById('rl-unit').value,
    burst:document.getElementById('rl-burst').value||0,
    nodelay:document.getElementById('rl-nodelay').checked,enabled:true});
  const m=document.getElementById('rl-msg');
  try{const r=await post('/api/rate-limits',b);
    const j=await r.json();
    if(!r.ok){m.className='msg err';m.style.display='block';m.textContent='⚠️ '+(j.detail||'Gagal');return;}
    m.className='msg ok';m.style.display='block';m.textContent='✅ Rule tersimpan & WAF di-reload.';loadRateLimits();setTimeout(closeRlForm,900);
  }catch(e){m.className='msg err';m.style.display='block';m.textContent='Error: '+e.message;}
}
async function delRl(idx){const r=RL_RULES[idx];if(!r)return;if(!confirm(tr('Hapus rate-limit rule ini?','Delete this rate-limit rule?')))return;
  const b=new URLSearchParams({rule_id:r.id});
  await post('/api/rate-limits/delete',b);
  loadRateLimits();
}

// ============ BOT PROTECTION ============
async function loadBotProtect(){
  const r=await fetch('/api/bot-protection');const cfg=await r.json();
  document.querySelectorAll('#bot-mode-toggle .opt').forEach(o=>o.classList.toggle('on',o.dataset.m===cfg.challenge_mode));
  const pill=document.getElementById('bot-mode-pill');
  pill.textContent=cfg.challenge_mode==='block'?'🚫 Block':'📝 Hanya Catat';
  pill.className='pill'+(cfg.challenge_mode==='block'?' off':'');
  renderBotSection('allow',cfg.allow);
  renderBotSection('challenge',cfg.challenge);
  renderBotSection('block',cfg.block);
}
function renderBotSection(section,items){
  const el=document.getElementById('bot-'+section+'-list');
  const keys=Object.keys(items);
  if(!keys.length){el.innerHTML='<p data-ts-style="color:var(--mut);font-size:13px">Belum ada kategori.</p>';return;}
  el.innerHTML=keys.map(k=>{
    const it=items[k];
    return `<div data-ts-style="display:flex;align-items:center;justify-content:space-between;padding:8px 0;border-bottom:1px solid var(--lav)">
      <div><b>${esc(it.label)}</b><br><span class="mono" data-ts-style="font-size:11px;color:var(--mut)">${esc(it.ua.join(', '))}</span></div>
      <label data-ts-style="margin:0;display:flex;align-items:center;gap:6px;width:auto">
        <input type="checkbox" data-ts-style="width:auto" ${it.enabled?'checked':''} data-sec="${esc(section)}" data-key="${esc(k)}" data-ts-change="toggleBot" data-ts-arg-this="1"> aktif
      </label>
    </div>`;
  }).join('');
}
async function toggleBot(el){const section=el.dataset.sec,key=el.dataset.key,enabled=el.checked;
  const b=new URLSearchParams({section,key,enabled});
  try{
    const r=await post('/api/bot-protection/toggle',b);
    if(!r.ok){const j=await r.json();alert(tr('Gagal: ','Failed: ')+(j.detail||'error'));}
    loadBotProtect();
  }catch(e){alert('Error: '+e.message);}
}
document.getElementById('bot-mode-toggle')?.addEventListener('click', async e=>{
  const opt=e.target.closest('.opt');if(!opt)return;
  const b=new URLSearchParams({challenge_mode:opt.dataset.m});
  await post('/api/bot-protection/mode',b);
  loadBotProtect();
});
async function addBotCustom(){
  const b=new URLSearchParams({section:document.getElementById('bot-c-section').value,
    key:document.getElementById('bot-c-key').value,label:document.getElementById('bot-c-label').value,
    ua_list:document.getElementById('bot-c-ua').value});
  const m=document.getElementById('bot-c-msg');
  try{const r=await post('/api/bot-protection/custom',b);
    const j=await r.json();
    if(!r.ok){m.className='msg err';m.style.display='block';m.textContent='⚠️ '+(j.detail||'Gagal');return;}
    m.className='msg ok';m.style.display='block';m.textContent='✅ Kategori ditambahkan & WAF di-reload.';
    document.getElementById('bot-c-key').value='';document.getElementById('bot-c-label').value='';document.getElementById('bot-c-ua').value='';
    loadBotProtect();
  }catch(e){m.className='msg err';m.style.display='block';m.textContent='Error: '+e.message;}
}
async function testLN(){const m=document.getElementById('ln-msg');m.className='msg';m.style.display='block';m.textContent='⏳ Menguji…';
  const b=new URLSearchParams({url:document.getElementById('ln-url').value,token:document.getElementById('ln-token').value});
  try{const r=await post('/api/integration/librenms/test',b);
    const j=await r.json();m.className='msg '+(j.status==='ok'?'ok':'err');m.textContent=(j.status==='ok'?'✅ ':'⚠️ ')+j.message;
  }catch(e){m.className='msg err';m.textContent='Error: '+e.message;}}
async function saveLN(){const m=document.getElementById('ln-msg');
  const b=new URLSearchParams({url:document.getElementById('ln-url').value,token:document.getElementById('ln-token').value});
  try{const r=await post('/api/integration/librenms',b);
    await r.json();m.className='msg ok';m.style.display='block';m.textContent='✅ LibreNMS tersimpan.';loadIntegrations();
  }catch(e){m.className='msg err';m.style.display='block';m.textContent='Error: '+e.message;}}

// ============ Telegram ============
async function testTG(){const m=document.getElementById('tg-msg');m.className='msg';m.style.display='block';m.textContent='⏳ Menguji & kirim pesan tes…';
  const b=new URLSearchParams({token:document.getElementById('tg-token').value,chat_id:document.getElementById('tg-chat').value});
  try{const r=await post('/api/integration/telegram/test',b);
    const j=await r.json();m.className='msg '+(j.status==='ok'?'ok':'err');m.textContent=(j.status==='ok'?'✅ ':'⚠️ ')+j.message;
  }catch(e){m.className='msg err';m.textContent='Error: '+e.message;}}
async function saveTG(){const m=document.getElementById('tg-msg');
  const b=new URLSearchParams({token:document.getElementById('tg-token').value,chat_id:document.getElementById('tg-chat').value,notify_setup:document.getElementById('tg-notify').checked,notify_attacks:document.getElementById('tg-notify-attacks').checked,attack_threshold:document.getElementById('tg-threshold').value,alert_cooldown_minutes:document.getElementById('tg-cooldown').value});
  try{const r=await post('/api/integration/telegram',b);
    await r.json();m.className='msg ok';m.style.display='block';m.textContent='✅ Telegram tersimpan.';loadIntegrations();
  }catch(e){m.className='msg err';m.style.display='block';m.textContent='Error: '+e.message;}}


// ============ FITUR OPNsense: aliases/ACL/analitik/exclusion/live/paket host ============
let ALIASES=[];let ACLS=[];let EXCLUSIONS=[];let SCHEDULES=[];let BASICAUTH=[];let chartAnalytics=null;
function fillHostSelect(id,hosts,includeStar){
  const sel=document.getElementById(id);if(!sel)return;
  const cur=sel.value;
  sel.innerHTML=(includeStar?'<option value="*">* (semua host)</option>':'')+
    (hosts.length?hosts.map(h=>`<option value="${esc(h)}">${esc(h)}</option>`).join(''):'<option value="">(belum ada proxy host)</option>');
  if(cur)sel.value=cur;
}
function bindThreatButtons(scope){
  scope.querySelectorAll('[data-block-ip]').forEach(b=>b.addEventListener('click',()=>quickBlock(b.dataset.blockIp)));
  scope.querySelectorAll('[data-rule-id]').forEach(b=>b.addEventListener('click',()=>openExclusionFor(b.dataset.ruleHost,b.dataset.ruleUri,b.dataset.ruleId)));
}
async function quickBlock(ip){
  if(!ip||!confirm(tr('Blokir IP ','Block IP ')+ip+tr('? IP ditambah ke alias "blocklist" (ACL mode block yang memakai alias itu langsung berlaku).','? The IP is added to the "blocklist" alias (block-mode ACLs using it apply immediately).')))return;
  try{
    const r=await post('/api/aliases/quick-block',new URLSearchParams({ip}));
    const j=await r.json();
    alert((r.ok?'✅ ':'⚠️ ')+(j.message||j.detail||''));
  }catch(e){alert('Error: '+e.message);}
}
function openExclusionFor(host,uri,ruleId){
  document.querySelector('.nav a[data-p="waf"]').click();
  setTimeout(()=>{
    const path=(uri||'/').split('?')[0]||'/';
    if(host)document.getElementById('ex-host').value=host;
    document.getElementById('ex-path').value=path;
    document.getElementById('ex-rules').value=ruleId;
    document.getElementById('ex-note').value=tr('dari Threat Log','from Threat Log');
    document.getElementById('exclusions-tbl').scrollIntoView({behavior:'smooth'});
  },350);
}
// ---- Aliases & ACL ----
async function loadAliases(){
  const r=await fetch('/api/aliases');if(r.status===401){location.href='/';return;}
  const j=await r.json();ALIASES=j.aliases||[];ACLS=j.acls||[];
  const t=document.getElementById('aliases-tbl');
  t.innerHTML=ALIASES.length?ALIASES.map((a,idx)=>`<tr>
    <td class="mono"><b>${esc(a.name)}</b>${a.description?'<br><span data-ts-style="color:var(--mut);font-size:12px">'+esc(a.description)+'</span>':''}</td>
    <td>${a.kind==='urltable'?'🌐 URL-table':'✏️ manual'}</td>
    <td class="mono">${fmtNum(a.resolved_count)} entri</td>
    <td data-ts-style="font-size:12px">${a.kind==='urltable'?esc(a.preset||a.url||'')+'<br>'+fmtNum(a.feed_count)+' entri · '+(a.feed_updated?esc(fmtWIB(a.feed_updated)):'belum fetch')+(a.feed_status==='error'?'<br><span data-ts-style="color:var(--red)">'+esc(a.feed_error||'error')+'</span>':''):'–'}</td>
    <td data-ts-style="font-size:12px">${(a.references||[]).length?esc(a.references.join('; ')):'<span data-ts-style="color:var(--mut)">belum dipakai</span>'}</td>
    <td>${a.enabled?'<span class="pill">aktif</span>':'<span class="pill off">nonaktif</span>'}</td>
    <td><button class="save" data-ts-style="padding:4px 10px;margin:0" data-ts-click="editAlias" data-ts-arg-num="${idx}">✏️</button>
    ${a.kind==='urltable'?`<button class="save secondary" data-ts-style="padding:4px 10px;margin:0" data-ts-click="refreshAlias" data-ts-arg-num="${idx}" title="Fetch feed sekarang">♻️</button>`:''}
    <button class="save" data-ts-style="padding:4px 10px;margin:0;background:var(--danger-bg);color:var(--crit)" data-ts-click="delAlias" data-ts-arg-num="${idx}">🗑️</button></td></tr>`).join('')
    :'<tr><td colspan="7" data-ts-style="color:var(--mut)">Belum ada alias. Klik "Tambah Alias" — atau blokir IP dari Threat Log untuk membuat alias blocklist.</td></tr>';
  const at=document.getElementById('acls-tbl');
  at.innerHTML=ACLS.length?ACLS.map((a,idx)=>`<tr>
    <td class="mono">${esc(a.host)}</td><td class="mono">${esc(a.path)}</td>
    <td>${a.mode==='allow'?'<span class="pill det">allow-only</span>':'<span class="pill off">blocklist</span>'}</td>
    <td class="mono">@${esc(a.alias)}</td>
    <td>${a.enabled?'<span class="pill">aktif</span>':'<span class="pill off">nonaktif</span>'}</td>
    <td><button class="save" data-ts-style="padding:4px 10px;margin:0" data-ts-click="editAcl" data-ts-arg-num="${idx}">✏️</button>
    <button class="save" data-ts-style="padding:4px 10px;margin:0;background:var(--danger-bg);color:var(--crit)" data-ts-click="delAcl" data-ts-arg-num="${idx}">🗑️</button></td></tr>`).join('')
    :'<tr><td colspan="6" data-ts-style="color:var(--mut)">Belum ada ACL.</td></tr>';
  fillHostSelect('acl-host',j.hosts||[],false);
  const sel=document.getElementById('acl-alias');
  sel.innerHTML=ALIASES.length?ALIASES.map(a=>`<option value="${esc(a.name)}">@${esc(a.name)} (${fmtNum(a.resolved_count)} entri)</option>`).join(''):'<option value="">(buat alias dulu)</option>';
}
function aliasKindChanged(){
  document.getElementById('al-feed-wrap').style.display=
    document.getElementById('al-kind').value==='urltable'?'block':'none';
}
function openAliasForm(){
  ['al-name','al-desc','al-url','al-entries'].forEach(i=>document.getElementById(i).value='');
  document.getElementById('al-name').disabled=false;
  document.getElementById('al-kind').value='manual';document.getElementById('al-preset').value='';
  document.getElementById('al-refresh').value=12;document.getElementById('al-enabled').checked=true;
  document.getElementById('alias-form-title').textContent='➕ Tambah Alias';
  aliasKindChanged();document.getElementById('alias-form').style.display='block';
}
function editAlias(idx){const a=ALIASES[idx];if(!a)return;
  document.getElementById('alias-form-title').textContent='✏️ Edit Alias: '+a.name;
  document.getElementById('al-name').value=a.name;document.getElementById('al-name').disabled=true;
  document.getElementById('al-desc').value=a.description||'';
  document.getElementById('al-kind').value=a.kind||'manual';
  document.getElementById('al-preset').value=a.preset||'';
  document.getElementById('al-url').value=a.preset?'':(a.url||'');
  document.getElementById('al-refresh').value=a.refresh_hours||12;
  document.getElementById('al-entries').value=(a.entries||[]).join('\n');
  document.getElementById('al-enabled').checked=!!a.enabled;
  aliasKindChanged();document.getElementById('alias-form').style.display='block';
  document.getElementById('alias-form').scrollIntoView({behavior:'smooth'});
}
async function saveAlias(){
  const m=document.getElementById('alias-msg');
  const b=new URLSearchParams({name:document.getElementById('al-name').value,
    description:document.getElementById('al-desc').value,kind:document.getElementById('al-kind').value,
    preset:document.getElementById('al-preset').value,url:document.getElementById('al-url').value,
    refresh_hours:document.getElementById('al-refresh').value||12,
    entries:document.getElementById('al-entries').value,
    enabled:document.getElementById('al-enabled').checked});
  try{
    const r=await post('/api/aliases',b);const j=await r.json();
    if(!r.ok){m.className='msg err';m.style.display='block';m.textContent='⚠️ '+(j.detail||'Gagal');return;}
    m.className='msg ok';m.style.display='block';
    m.textContent='✅ Alias tersimpan. '+(j.message||'')+(document.getElementById('al-kind').value==='urltable'?' Klik ♻️ untuk fetch feed pertama.':'');
    loadAliases();
  }catch(e){m.className='msg err';m.style.display='block';m.textContent='Error: '+e.message;}
}
async function lookupAlias(){
  const ip=document.getElementById('al-lookup-ip').value.trim();
  const m=document.getElementById('al-lookup-msg');
  try{
    const r=await fetch('/api/aliases/lookup?ip='+encodeURIComponent(ip));
    const j=await r.json();
    if(!r.ok){m.className='msg err';m.style.display='block';m.textContent='⚠️ '+(j.detail||'Gagal');return;}
    const parts=(j.aliases||[]).map(a=>'@'+a.alias+(a.effective?' (efektif masuk)':a.excluded?' (di-exclude)':''));
    const acls=(j.acls||[]).map(a=>a.host+a.path+' mode '+a.mode);
    m.className='msg ok';m.style.display='block';
    m.textContent='IP '+j.ip+': '+(parts.length?('masuk '+parts.join(', ')):'tidak masuk alias mana pun')+(acls.length?(' · kena ACL: '+acls.join('; ')):' · tidak kena ACL');
  }catch(e){m.className='msg err';m.style.display='block';m.textContent='Error: '+e.message;}
}
async function refreshAlias(idx){const a=ALIASES[idx];if(!a)return;
  const m=document.getElementById('aliases-msg');m.className='msg';m.style.display='block';
  m.textContent='⏳ Fetch feed @'+a.name+'…';
  try{
    const r=await post('/api/aliases/refresh',new URLSearchParams({name:a.name}));
    const j=await r.json();
    m.className='msg '+(r.ok?'ok':'err');
    m.textContent=r.ok?('✅ Feed @'+a.name+': '+fmtNum(j.feed_count)+' entri. '+(j.message||'')):('⚠️ '+(j.detail||'Fetch gagal'));
  }catch(e){m.className='msg err';m.textContent='Error: '+e.message;}
  loadAliases();
}
async function delAlias(idx){const a=ALIASES[idx];if(!a)return;
  if(!confirm(tr('Hapus alias ','Delete alias ')+a.name+'?'))return;
  const r=await post('/api/aliases/delete',new URLSearchParams({name:a.name}));
  if(!r.ok){const j=await r.json();alert('⚠️ '+(j.detail||'Gagal'));}
  loadAliases();
}
function openAclForm(){
  document.getElementById('acl-path').value='/';document.getElementById('acl-mode').value='block';
  document.getElementById('acl-enabled').checked=true;
  document.getElementById('acl-form').style.display='block';
}
function editAcl(idx){const a=ACLS[idx];if(!a)return;
  document.getElementById('acl-host').value=a.host;document.getElementById('acl-path').value=a.path;
  document.getElementById('acl-mode').value=a.mode;document.getElementById('acl-alias').value=a.alias;
  document.getElementById('acl-enabled').checked=!!a.enabled;
  document.getElementById('acl-form').style.display='block';
}
async function saveAcl(){
  const m=document.getElementById('acl-msg');
  const b=new URLSearchParams({host:document.getElementById('acl-host').value,
    path:document.getElementById('acl-path').value,mode:document.getElementById('acl-mode').value,
    alias:document.getElementById('acl-alias').value,
    enabled:document.getElementById('acl-enabled').checked});
  try{
    const r=await post('/api/acl',b);const j=await r.json();
    if(!r.ok){m.className='msg err';m.style.display='block';m.textContent='⚠️ '+(j.detail||'Gagal');return;}
    m.className='msg ok';m.style.display='block';m.textContent='✅ ACL tersimpan. '+(j.message||'');
    loadAliases();
  }catch(e){m.className='msg err';m.style.display='block';m.textContent='Error: '+e.message;}
}
async function delAcl(idx){const a=ACLS[idx];if(!a)return;
  if(!confirm(tr('Hapus ACL ','Delete ACL ')+a.host+a.path+'?'))return;
  await post('/api/acl/delete',new URLSearchParams({id:a.id}));
  loadAliases();
}
// ---- Analitik ----
async function loadAnalytics(){
  const hours=document.getElementById('an-hours').value;
  const host=document.getElementById('an-host').value;
  const r=await fetch('/api/analytics?hours='+encodeURIComponent(hours)+(host?'&host='+encodeURIComponent(host):''));
  if(r.status===401){location.href='/';return;}
  const j=await r.json();
  fillHostSelect('an-host',j.hosts||[],false);
  document.getElementById('an-host').insertAdjacentHTML('afterbegin','<option value="">Semua host</option>');
  document.getElementById('an-host').value=host;
  document.getElementById('an-req').textContent=fmtNum(j.total_requests);
  document.getElementById('an-rps').textContent='rata-rata '+j.avg_rps+' RPS · granularitas '+j.granularity;
  document.getElementById('an-bytes').textContent=fmtBytes(j.total_bytes);
  const e5=(j.per_host||[]).reduce((a,h)=>a+(h.errors_5xx||0),0);
  const e4=(j.per_host||[]).reduce((a,h)=>a+(h.errors_4xx||0),0);
  document.getElementById('an-5xx').textContent=fmtNum(e5);
  document.getElementById('an-4xx').textContent=fmtNum(e4);
  const ls=j.log_status||{};
  document.getElementById('an-logstat').innerHTML=
    '<span>📄 Access log: <b>'+esc(ls.log_path||'')+'</b> '+(ls.log_exists?fmtBytes(ls.log_bytes):'<b data-ts-style="color:var(--red)">belum ada</b>')+' (rotasi &gt; '+esc(ls.log_max_mb)+' MB, simpan '+esc(ls.archive_keep)+' arsip)</span>'+
    '<span>♻️ Ingest terakhir: <b>'+esc(ls.last_ingest?fmtWIB(ls.last_ingest):'belum pernah')+'</b></span>'+
    '<span>🗄️ analytics.db: <b>'+fmtBytes(ls.db_bytes)+'</b></span>';
  const t=document.getElementById('an-hosts-tbl');
  t.innerHTML=(j.per_host||[]).length?j.per_host.map(h=>`<tr><td class="mono">${esc(h.host||'(tanpa host)')}</td><td class="mono">${fmtNum(h.requests)}</td><td class="mono">${h.avg_rps}</td><td class="mono">${fmtBytes(h.bytes)}</td><td class="mono">${fmtNum(h.errors_4xx)}</td><td class="mono">${fmtNum(h.errors_5xx)}</td></tr>`).join('')
    :'<tr><td colspan="6" data-ts-style="color:var(--mut)">Belum ada data. Pastikan proxy host sudah di-render ulang (access_log ts_access) dan ada trafik masuk.</td></tr>';
  const topList=(id,rows)=>{
    const el=document.getElementById(id);
    if(!rows||!rows.length){el.innerHTML='<p data-ts-style="color:var(--mut);font-size:13px;margin:0">Belum ada data.</p>';return;}
    const max=Math.max(...rows.map(x=>x.bytes),1);
    el.innerHTML=rows.map(x=>`<div class="row"><span class="lbl mono" title="${esc(x.value)}">${esc(x.value)}</span><span class="bar"><i data-ts-style="width:${Math.round(x.bytes/max*100)}%"></i></span><span class="val">${fmtBytes(x.bytes)} · ${fmtNum(x.requests)}×</span></div>`).join('');
  };
  topList('an-top-ips',j.top_ips);topList('an-top-uris',j.top_uris);
  const series=j.series||[];
  const empty=document.getElementById('chart-analytics-empty');
  if(empty)empty.style.display=series.length?'none':'flex';
  if(chartAnalytics){try{chartAnalytics.destroy();}catch(_e){}chartAnalytics=null;}
  if(typeof Chart!=='undefined'&&series.length){
    chartAnalytics=new Chart(document.getElementById('chart-analytics'),{type:'bar',
      data:{labels:series.map(p=>p.time_wib),datasets:[
        {label:'2xx',data:series.map(p=>p.s2xx),backgroundColor:'#0e9f8a',stack:'s'},
        {label:'3xx',data:series.map(p=>p.s3xx),backgroundColor:'#8ba3b0',stack:'s'},
        {label:'4xx',data:series.map(p=>p.s4xx),backgroundColor:'#e8590c',stack:'s'},
        {label:'5xx',data:series.map(p=>p.s5xx),backgroundColor:'#d92d20',stack:'s'}]},
      options:{responsive:true,plugins:{legend:{position:'bottom'}},
        scales:{x:{stacked:true,ticks:{maxTicksLimit:8}},y:{stacked:true,ticks:{precision:0},beginAtZero:true}}}});
  }
}
async function ingestAnalytics(){
  const m=document.getElementById('an-msg');
  try{
    const r=await post('/api/analytics/ingest');const j=await r.json();
    m.className='msg ok';m.style.display='block';
    m.textContent='✅ Ingest: '+fmtNum(j.ingest.ingested||0)+' baris baru, '+fmtNum(j.ingest.skipped||0)+' dilewati'+(j.rotation.rotated?', log dirotasi.':'.');
    loadAnalytics();
  }catch(e){m.className='msg err';m.style.display='block';m.textContent='Error: '+e.message;}
}
// ---- CRS exclusion ----
async function loadExclusions(){
  const r=await fetch('/api/crs-exclusions');if(!r.ok)return;
  const j=await r.json();EXCLUSIONS=j.exclusions||[];
  const hosts=(j.hosts||[]).map(h=>h.domain);
  fillHostSelect('ex-host',hosts,false);fillHostSelect('ex-host-mode-host',hosts,false);
  const cur=(j.hosts||[]).find(h=>h.domain===document.getElementById('ex-host-mode-host').value);
  if(cur){document.getElementById('ex-host-mode').value=cur.waf_mode||'On';document.getElementById('ex-host-pl').value=String(cur.waf_paranoia||0);}
  const t=document.getElementById('exclusions-tbl');
  t.innerHTML=EXCLUSIONS.length?EXCLUSIONS.map((x,idx)=>`<tr>
    <td class="mono">${esc(x.host)}</td><td class="mono">${esc(x.path)}</td>
    <td class="mono">${esc((x.rule_ids||[]).join(', '))}</td>
    <td data-ts-style="font-size:12px">${esc(x.note||'')}</td>
    <td>${x.enabled?'<span class="pill">aktif</span>':'<span class="pill off">nonaktif</span>'}</td>
    <td><button class="save" data-ts-style="padding:4px 10px;margin:0;background:var(--danger-bg);color:var(--crit)" data-ts-click="delExclusion" data-ts-arg-num="${idx}">🗑️</button></td></tr>`).join('')
    :'<tr><td colspan="6" data-ts-style="color:var(--mut)">Belum ada exclusion aktif.</td></tr>';
}
async function saveExclusion(){
  const m=document.getElementById('ex-msg');
  const b=new URLSearchParams({host:document.getElementById('ex-host').value,
    path:document.getElementById('ex-path').value,rule_ids:document.getElementById('ex-rules').value,
    note:document.getElementById('ex-note').value,enabled:true});
  try{
    const r=await post('/api/crs-exclusions',b);const j=await r.json();
    if(!r.ok){m.className='msg err';m.style.display='block';m.textContent='⚠️ '+(j.detail||'Gagal');return;}
    m.className='msg ok';m.style.display='block';m.textContent='✅ Exclusion tersimpan. '+(j.message||'');
    loadExclusions();
  }catch(e){m.className='msg err';m.style.display='block';m.textContent='Error: '+e.message;}
}
async function delExclusion(idx){const x=EXCLUSIONS[idx];if(!x)return;
  if(!confirm(tr('Hapus exclusion rule ','Delete exclusion rule ')+(x.rule_ids||[]).join(',')+tr(' untuk ',' for ')+x.host+x.path+'?'))return;
  await post('/api/crs-exclusions/delete',new URLSearchParams({id:x.id}));
  loadExclusions();
}
async function saveHostMode(){
  const m=document.getElementById('ex-mode-msg');
  const b=new URLSearchParams({host:document.getElementById('ex-host-mode-host').value,
    waf_mode:document.getElementById('ex-host-mode').value,
    waf_paranoia:document.getElementById('ex-host-pl').value});
  try{
    const r=await post('/api/crs-exclusions/host-mode',b);const j=await r.json();
    if(!r.ok){m.className='msg err';m.style.display='block';m.textContent='⚠️ '+(j.detail||'Gagal');return;}
    m.className='msg ok';m.style.display='block';m.textContent='✅ Mode host diterapkan. '+(j.message||'');
    loadExclusions();
  }catch(e){m.className='msg err';m.style.display='block';m.textContent='Error: '+e.message;}
}
// ---- Live view SSE ----
let liveSource=null;
function toggleLive(){liveSource?stopLive():startLive();}
function startLive(){
  const params=new URLSearchParams();
  const cat=document.getElementById('live-cat').value;
  const ip=document.getElementById('live-ip').value.trim();
  const host=document.getElementById('live-host').value.trim();
  if(cat)params.set('category',cat);if(ip)params.set('ip',ip);if(host)params.set('host',host);
  const t=document.getElementById('live-tbl');t.innerHTML='';
  liveSource=new EventSource('/api/threats/live?'+params.toString());
  document.getElementById('live-btn').textContent='⏸️ Pause';
  const pill=document.getElementById('live-pill');pill.textContent='live';pill.className='pill';
  liveSource.addEventListener('threat',e=>{
    let x;try{x=JSON.parse(e.data);}catch(_e){return;}
    const tr=document.createElement('tr');
    tr.innerHTML=`<td class="mono">${esc(fmtWIB(x.time))}</td><td class="mono">${esc(x.ip)}</td>
      <td class="mono" title="${esc((x.host?x.host+' ':'')+(x.uri||''))}">${esc(x.host?x.host+' ':'')}${esc((x.uri||'').slice(0,60))}</td>
      <td>${(x.categories||[]).map(badge).join(' ')}</td>
      <td>${(x.rule_ids||[]).map(rid=>`<button class="save secondary" data-ts-style="padding:1px 7px;margin:1px;font-size:11px" data-rule-id="${esc(rid)}" data-rule-host="${esc(x.host||'')}" data-rule-uri="${esc(x.uri||'')}">rule ${esc(rid)}</button>`).join(' ')||'–'}</td>
      <td><button class="save" data-ts-style="padding:3px 9px;margin:0;background:var(--danger-bg);color:var(--crit)" data-block-ip="${esc(x.ip)}">🚫 Blokir IP</button></td>`;
    bindThreatButtons(tr);
    t.prepend(tr);
    while(t.rows.length>100)t.deleteRow(-1);
  });
  liveSource.onerror=()=>{
    const pill=document.getElementById('live-pill');
    if(liveSource){pill.textContent='menyambung ulang…';pill.className='pill det';}
  };
}
function stopLive(){
  if(liveSource)liveSource.close();liveSource=null;
  document.getElementById('live-btn').textContent='▶️ Mulai Live';
  const pill=document.getElementById('live-pill');pill.textContent='berhenti';pill.className='pill off';
}
// ---- Paket proxy host: basic auth, mTLS, schedules, health ----
async function loadProxyExtras(){
  try{
    const r=await fetch('/api/proxy-extras');if(!r.ok)return;
    const j=await r.json();SCHEDULES=j.schedules||[];BASICAUTH=j.basic_auth||[];
    const hosts=j.hosts||[];
    fillHostSelect('ba-host',hosts,false);fillHostSelect('mtls-host',hosts,false);
    fillHostSelect('sch-host',hosts,true);
    const bt=document.getElementById('basicauth-tbl');
    bt.innerHTML=BASICAUTH.length?BASICAUTH.map((b,idx)=>`<tr>
      <td class="mono">${esc(b.host)}</td><td class="mono">${esc(b.path)}</td>
      <td class="mono">${esc((b.users||[]).join(', '))}</td>
      <td>${b.enabled?'<span class="pill">aktif</span>':'<span class="pill off">nonaktif</span>'}</td>
      <td><button class="save" data-ts-style="padding:4px 10px;margin:0;background:var(--danger-bg);color:var(--crit)" data-ts-click="delBasicAuth" data-ts-arg-num="${idx}">🗑️ Hapus semua user</button></td></tr>`).join('')
      :'<tr><td colspan="5" data-ts-style="color:var(--mut)">Belum ada basic auth.</td></tr>';
    const dayName=(typeof curLang!=='undefined'&&curLang==='en')?['','Mon','Tue','Wed','Thu','Fri','Sat','Sun']:['','Sen','Sel','Rab','Kam','Jum','Sab','Min'];
    const st=document.getElementById('schedules-tbl');
    st.innerHTML=SCHEDULES.length?SCHEDULES.map((x,idx)=>`<tr>
      <td>${esc(x.name||x.id)}</td><td class="mono">${esc(x.host)}</td><td>${esc(x.kind)}</td>
      <td class="mono">${esc(x.value)}</td>
      <td>${esc((x.days||[]).map(d=>dayName[d]||d).join(','))}</td>
      <td class="mono">${esc(x.start)}–${esc(x.end)}</td>
      <td>${x.enabled?'<span class="pill">aktif</span>':'<span class="pill off">nonaktif</span>'}</td>
      <td><button class="save" data-ts-style="padding:4px 10px;margin:0;background:var(--danger-bg);color:var(--crit)" data-ts-click="delSchedule" data-ts-arg-num="${idx}">🗑️</button></td></tr>`).join('')
      :'<tr><td colspan="8" data-ts-style="color:var(--mut)">Belum ada jadwal.</td></tr>';
    scheduleKindChanged();
    loadHealthHistory();
  }catch(e){}
}
async function saveBasicAuth(){
  const m=document.getElementById('ba-msg');
  const b=new URLSearchParams({host:document.getElementById('ba-host').value,
    path:document.getElementById('ba-path').value,username:document.getElementById('ba-user').value,
    password:document.getElementById('ba-pass').value,enabled:true});
  try{
    const r=await post('/api/basic-auth',b);const j=await r.json();
    if(!r.ok){m.className='msg err';m.style.display='block';m.textContent='⚠️ '+(j.detail||'Gagal');return;}
    m.className='msg ok';m.style.display='block';m.textContent='✅ Basic auth tersimpan (hash saja). '+(j.message||'');
    document.getElementById('ba-pass').value='';
    loadProxyExtras();loadHosts();
  }catch(e){m.className='msg err';m.style.display='block';m.textContent='Error: '+e.message;}
}
async function delBasicAuth(idx){const b=BASICAUTH[idx];if(!b)return;
  if(!confirm(tr('Hapus semua user basic auth ','Delete all basic-auth users for ')+b.host+b.path+'?'))return;
  await post('/api/basic-auth/delete',new URLSearchParams({host:b.host,path:b.path,username:''}));
  loadProxyExtras();loadHosts();
}
async function saveMtls(){
  const m=document.getElementById('mtls-msg');
  const b=new URLSearchParams({host:document.getElementById('mtls-host').value,
    mode:document.getElementById('mtls-mode').value,ca_pem:document.getElementById('mtls-ca').value});
  try{
    const r=await post('/api/mtls',b);const j=await r.json();
    if(!r.ok){m.className='msg err';m.style.display='block';m.textContent='⚠️ '+(j.detail||'Gagal');return;}
    m.className='msg ok';m.style.display='block';m.textContent='✅ mTLS tersimpan. '+(j.message||'');
    loadHosts();
  }catch(e){m.className='msg err';m.style.display='block';m.textContent='Error: '+e.message;}
}
function scheduleKindChanged(){
  const kind=document.getElementById('sch-kind').value;
  const sel=document.getElementById('sch-value');
  const opts=kind==='waf_mode'?[['On','🟢 On — Blocking'],['DetectionOnly','🟡 DetectionOnly'],['Off','🔴 Off']]
    :kind==='acl'?[['on','ACL aktif'],['off','ACL nonaktif']]
    :[['public','TV public'],['token','TV token'],['off','TV off']];
  sel.innerHTML=opts.map(o=>`<option value="${esc(o[0])}">${esc(o[1])}</option>`).join('');
}
async function saveSchedule(){
  const m=document.getElementById('sch-msg');
  const b=new URLSearchParams({name:document.getElementById('sch-name').value,
    host:document.getElementById('sch-host').value,kind:document.getElementById('sch-kind').value,
    value:document.getElementById('sch-value').value,days:document.getElementById('sch-days').value,
    start:document.getElementById('sch-start').value,end:document.getElementById('sch-end').value,
    enabled:true});
  try{
    const r=await post('/api/schedules',b);const j=await r.json();
    if(!r.ok){m.className='msg err';m.style.display='block';m.textContent='⚠️ '+(j.detail||'Gagal');return;}
    m.className='msg ok';m.style.display='block';m.textContent='✅ Jadwal tersimpan (WIB). '+(j.message||'');
    loadProxyExtras();
  }catch(e){m.className='msg err';m.style.display='block';m.textContent='Error: '+e.message;}
}
async function delSchedule(idx){const x=SCHEDULES[idx];if(!x)return;
  if(!confirm(tr('Hapus jadwal ','Delete schedule ')+(x.name||x.id)+'?'))return;
  await post('/api/schedules/delete',new URLSearchParams({id:x.id}));
  loadProxyExtras();
}
async function loadHealthHistory(){
  const r=await fetch('/api/health-history?hours=24');if(!r.ok)return;
  const j=await r.json();
  const t=document.getElementById('health-tbl2');if(!t)return;
  t.innerHTML=(j.upstreams||[]).length?j.upstreams.map(u=>`<tr>
    <td class="mono">${esc(u.host)}</td><td class="mono">${esc(u.upstream)}</td>
    <td>${u.last_ok?'<span class="pill">🟢 up</span>':'<span class="pill off">🔴 down</span>'}</td>
    <td class="mono">${fmtNum(u.samples)}</td><td class="mono">${u.loss_percent}%</td>
    <td class="mono">${u.avg_latency_ms===null||u.avg_latency_ms===undefined?'–':u.avg_latency_ms+' ms'}</td>
    <td class="mono">${u.max_latency_ms===null||u.max_latency_ms===undefined?'–':u.max_latency_ms+' ms'}</td>
    <td class="mono">${esc(u.last_time_wib||'')}</td></tr>`).join('')
    :'<tr><td colspan="8" data-ts-style="color:var(--mut)">Belum ada sampel. Klik "Probe Sekarang" atau tunggu worker (5 menit).</td></tr>';
}
async function probeHealth(){
  const m=document.getElementById('health-msg');m.className='msg';m.style.display='block';
  m.textContent='⏳ Probe upstream…';
  try{
    const r=await post('/api/health-history/probe');const j=await r.json();
    m.className='msg ok';m.textContent='✅ Probe selesai: '+fmtNum(j.probe.probed||0)+' upstream.';
    loadHealthHistory();
  }catch(e){m.className='msg err';m.textContent='Error: '+e.message;}
}

// ============ SIDEBAR (collapse desktop / drawer mobile) ============
function toggleSidebar(){
  if(window.innerWidth<=1000){document.body.classList.toggle('sidebar-open');}
  else{
    const collapsed=document.body.classList.toggle('sidebar-collapsed');
    try{localStorage.setItem('ts_sidebar',collapsed?'collapsed':'open');}catch(_e){}
  }
}
(function initSidebar(){
  try{if(localStorage.getItem('ts_sidebar')==='collapsed'&&window.innerWidth>1000){document.body.classList.add('sidebar-collapsed');}}catch(_e){}
})();
nav.addEventListener('click',e=>{if(window.innerWidth<=1000){document.body.classList.remove('sidebar-open');}});

// ============ THEME ============
function toggleTheme(){const dark=document.body.classList.toggle('dark');
  localStorage.setItem('ts_theme',dark?'dark':'light');
  document.getElementById('theme-btn').textContent=dark?'☀️':'🌙';}
(function initTheme(){if(localStorage.getItem('ts_theme')==='dark'){document.body.classList.add('dark');
  var tb=document.getElementById('theme-btn');if(tb)tb.textContent='☀️';}})();

// ============ i18n (dictionary phrase-based, full coverage) ============
const NAV={
  id:{dash:'Dashboard',analytics:'Analitik Trafik',waf:'WAF & Keamanan',engines:'Mesin Keamanan',threats:'Log Ancaman',ratelimit:'Pembatasan Rate',botprotect:'Proteksi Bot',aliases:'Aliases & ACL',proxy:'Proxy & Perutean',streams:'Stream',ai:'AI & Otomasi',integ:'Integrasi & Monitoring'},
  en:{dash:'Dashboard',analytics:'Traffic Analytics',waf:'WAF & Security',engines:'Security Engines',threats:'Threat Log',ratelimit:'Rate Limiting',botprotect:'Bot Protection',aliases:'Aliases & ACL',proxy:'Proxy & Routing',streams:'Streams',ai:'AI & Automation',integ:'Integrations & Monitoring'}
};
// Peta terjemahan frasa ID -> EN untuk seluruh teks statis
const T={
  '🛡️ Setting Firewall WAF — ModSecurity + OWASP CRS':'🛡️ WAF Firewall Settings — ModSecurity + OWASP CRS',
  'Atur cara kerja engine WAF yang terpasang (ModSecurity v3 + OWASP CRS) dengan form yang mudah dicustom. Nilai yang tampil adalah nilai live dari config. Panduan lengkap per field ada di panel kanan (tombol ❓ Panduan, bisa disembunyikan).':'Configure the installed WAF engine (ModSecurity v3 + OWASP CRS) with an easy-to-customise form. Shown values are the live config values. Full per-field guidance is in the right panel (❓ Guide button, can be hidden).',
  'Preset siap pakai (satu klik, lalu periksa pratinjau sebelum Terapkan)':'Ready presets (one click, then check the preview before Apply)',
  '⚖️ Seimbang':'⚖️ Balanced',
  'Blocking, Paranoia 1, threshold 5/4':'Blocking, Paranoia 1, threshold 5/4',
  '🔒 Ketat':'🔒 Strict',
  'Blocking, Paranoia 2, threshold 5/4':'Blocking, Paranoia 2, threshold 5/4',
  '👀 Pantau':'👀 Monitor',
  'DetectionOnly, catat saja':'DetectionOnly, log only',
  'Mode Engine':'Engine Mode',
  'Paranoia Level CRS (1–4, makin tinggi makin ketat & rawan false-positive)':'CRS Paranoia Level (1–4, higher is stricter & more false-positive prone)',
  '1 — Standar (disarankan)':'1 — Standard (recommended)',
  '2 — Ketat':'2 — Strict',
  '3 — Sangat ketat':'3 — Very strict',
  '4 — Maksimum (ahli)':'4 — Maximum (expert)',
  'Audit Log (pencatatan serangan)':'Audit Log (attack logging)',
  'RelevantOnly — hanya event relevan (disarankan)':'RelevantOnly — relevant events only (recommended)',
  'On — catat semua request':'On — log every request',
  'Off — tidak mencatat (Log Ancaman kosong)':'Off — no logging (Threat Log empty)',
  'Anomaly Threshold Masuk / Inbound (1–100, makin kecil makin ketat)':'Inbound Anomaly Threshold (1–100, lower is stricter)',
  'Anomaly Threshold Keluar / Outbound (1–100)':'Outbound Anomaly Threshold (1–100)',
  'Batas Ukuran Body Request (MB)':'Request Body Size Limit (MB)',
  'Batas Ukuran Body Response yang Diperiksa (MB)':'Inspected Response Body Size Limit (MB)',
  '🧩 Kebijakan Protokol CRS (yang diizinkan)':'🧩 CRS Protocol Policy (allowlists)',
  'Metode HTTP yang Diizinkan (pisah koma)':'Allowed HTTP Methods (comma-separated)',
  'Versi HTTP yang Diizinkan (pisah koma)':'Allowed HTTP Versions (comma-separated)',
  'Content-Type Request yang Diizinkan (pisah koma)':'Allowed Request Content-Types (comma-separated)',
  '📏 Batas Argumen (0 = nonaktif / default CRS)':'📏 Argument Limits (0 = off / CRS default)',
  'Maks Jumlah Argumen per Request':'Max Arguments per Request',
  'Maks Panjang Satu Argumen (karakter)':'Max Single Argument Length (chars)',
  'Maks Total Panjang Argumen (karakter)':'Max Total Argument Length (chars)',
  'Pratinjau Perubahan (dibandingkan nilai live)':'Change Preview (vs live values)',
  'Tidak ada perubahan dari nilai live.':'No changes from the live values.',
  '💾 Terapkan & Reload WAF':'💾 Apply & Reload WAF',
  '↩️ Kembalikan Default':'↩️ Restore Defaults',
  'Paranoia host (override)':'Host paranoia (override)',
  'Ikut global':'Follow global',
  '1 — Standar':'1 — Standard',
  'Utama':'Main','Pemantauan':'Monitoring','Keamanan':'Security','Jaringan':'Network','Sistem':'System','Kecerdasan':'Intelligence','Keluar':'Logout',
  '🖥️ CPU':'🖥️ CPU','🧠 Memori':'🧠 Memory','💾 Disk':'💾 Disk','🚨 Ancaman Diblokir':'🚨 Threats Blocked','total di log':'total in log',
  '📈 Serangan per Kategori':'📈 Attacks by Category','🌡️ Kesehatan Sistem':'🌡️ Kesehatan Sistem',
  '🚨 Serangan Terbaru (Live Threat Feed)':'🚨 Recent Attacks (Live Threat Feed)',
  'Waktu':'Time','Metode':'Metode','Kategori':'Category','Status':'Status','Pesan Rule':'Rule Message','Memuat…':'Loading…',
  '🛡️ Mode Engine':'🛡️ Mode Engine','Atur cara kerja WAF terhadap request berbahaya.':'Configure how the WAF handles malicious requests.',
  '🟢 Blocking':'🟢 Blocking','Blokir serangan (produksi)':'Block attacks (production)','🟡 Detection':'🟡 Detection',
  'Catat saja, tak blokir':'Log only, no block','🔴 Off':'🔴 Off','WAF nonaktif':'WAF disabled',
  'Anomaly Scoring Threshold (OWASP CRS) — makin kecil makin ketat':'Anomaly Scoring Threshold (OWASP CRS) — lower = stricter',
  '💾 Simpan & Reload WAF':'💾 Save & Reload WAF','✏️ Aturan Khusus':'✏️ Aturan Khusus',
  'Aturan khusus (whitelist IP, blokir User-Agent, rate-limit). Format ModSecurity SecLang.':'Custom rules (IP whitelist, block User-Agent, rate-limit). ModSecurity SecLang format.',
  '💾 Simpan Custom Rules & Reload':'💾 Save Custom Rules & Reload','🚨 Log Ancaman Lengkap':'🚨 Full Threat Log',
  '🌐 Proxy Hosts':'🌐 Proxy Hosts','➕ Tambah Host':'➕ Add Host','Upstream':'Upstream','Aksi':'Action',
  '➕ Tambah Proxy Host':'➕ Add Proxy Host','Domain (contoh: app.teelee.my.id)':'Domain (e.g. app.teelee.my.id)',
  'Upstream / Backend (host:port)':'Upstream / Backend (host:port)','Scheme ke backend':'Backend scheme',
  '🛡️ Proteksi WAF (ModSecurity/CRS)':'🛡️ WAF Protection (Coraza/ModSecurity)',
  '🟢 On — Blocking (blokir serangan)':'🟢 On — Blocking (block attacks)','🟡 Detection Only (catat saja)':'🟡 Detection Only (log only)',
  '🔴 Off (tanpa WAF)':'🔴 Off (no WAF)','Opsi':'Options',
  'Custom Nginx Config (opsional — disisipkan dalam server block)':'Custom Nginx Config (optional — injected into server block)',
  '💾 Simpan & Reload':'💾 Save & Reload','Batal':'Cancel','🔒 SSL untuk':'🔒 SSL for',
  '🌐 Let\u0027s Encrypt (otomatis)':'🌐 Let\u0027s Encrypt (automatic)','Domain harus sudah mengarah ke IP server ini.':'Domain must already point to this server IP.',
  'Email (opsional, utk notifikasi kedaluwarsa)':'Email (optional, for expiry notice)','🔐 Terbitkan Sertifikat':'🔐 Issue Certificate',
  '📤 Upload Sertifikat Sendiri':'📤 Upload Your Own Certificate',
  'Mode Upload':'Upload Mode','Cert + Private Key terpisah':'Separate Cert + Private Key',
  'Bundle PEM satu file (fullchain + key)':'Single-file PEM bundle (fullchain + key)',
  'Bundle PKCS#12 (.pfx / .p12)':'PKCS#12 bundle (.pfx / .p12)',
  'File Bundle PEM (.pem / .crt berisi fullchain + private key)':'PEM bundle file (.pem / .crt containing fullchain + private key)',
  'atau tempel isi bundle PEM':'or paste the PEM bundle contents',
  'File Bundle PKCS#12 (.pfx / .p12)':'PKCS#12 bundle file (.pfx / .p12)',
  'Password Bundle':'Bundle Password','Private Key (PEM)':'Private Key (PEM)','Sertifikat (fullchain PEM)':'Sertifikat (fullchain PEM)',
  'Private Key (PEM)':'Private Key (PEM)','📤 Upload & Aktifkan':'📤 Upload & Enable','Tutup':'Close',
  '🤖 Integrasi Platform AI':'🤖 AI Platform Integration',
  'Sambungkan LLM untuk Log Intelligence — analisis otomatis log serangan. Pilih provider, isi kredensial, uji koneksi.':'Connect an LLM for Log Intelligence — automatic attack-log analysis. Pick a provider, enter credentials, test the connection.',
  'Provider AI':'AI Provider','Model':'Model','API Key':'API Key','Endpoint (untuk Ollama/Custom)':'Endpoint (for Ollama/Custom)',
  'Aktifkan Log Intelligence':'Enable Log Intelligence','🔌 Uji Koneksi':'🔌 Test Connection','💾 Simpan Konfigurasi':'💾 Save Configuration',
  '🔔 n8n Automation (Alert Rules)':'🔔 n8n Automation (Alert Rules)',
  'Webhook n8n untuk memicu alert (mis. ke OpenClaw) saat anomali/serangan.':'n8n webhook to trigger alerts (e.g. to OpenClaw) on anomaly/attack.',
  'n8n Webhook URL':'n8n Webhook URL','💾 Simpan':'💾 Save',
  '📡 LibreNMS Monitoring':'📡 LibreNMS Monitoring','Tarik metrik perangkat jaringan dari LibreNMS via API.':'Pull network device metrics from LibreNMS via API.',
  'URL LibreNMS':'LibreNMS URL','X-Auth-Token':'X-Auth-Token',
  '🤖 Telegram Bot (Notifikasi & Alert)':'🤖 Telegram Bot (Notifications & Alerts)',
  'Bot Token':'Bot Token','Chat ID (tujuan notifikasi)':'Chat ID (notification target)',
  'Kirim password admin ke Telegram saat setup':'Send admin password to Telegram on setup',
  '🔌 Uji Koneksi (kirim pesan tes)':'🔌 Test Connection (send test message)','🔗 Wazuh SIEM':'🔗 Wazuh SIEM',
  'Integrasi Wazuh (korelasi event SIEM) menyusul — beri tahu endpoint & kredensialnya.':'Wazuh integration (SIEM event correlation) coming soon — provide the endpoint & credentials.',
  "📈 Analitik Trafik":"📈 Traffic Analytics",
  "🛡️ WAF & Keamanan":"🛡️ WAF & Security",
  "🧩 Mesin Keamanan":"🧩 Security Engines",
  "🚨 Log Ancaman":"🚨 Threat Log",
  "⏱️ Pembatasan Rate":"⏱️ Rate Limiting",
  "🤖 Proteksi Bot":"🤖 Bot Protection",
  "🌐 Proxy & Perutean":"🌐 Proxy & Routing",
  "🔀 Stream":"🔀 Streams",
  "🤖 AI & Otomasi":"🤖 AI & Automation",
  "📡 Integrasi & Monitoring":"📡 Integrations & Monitoring",
  "🧠 Memori":"🧠 Memory",
  "🚨 Ancaman Diblokir":"🚨 Threats Blocked",
  "total di log":"total in log",
  "📈 Serangan per Kategori":"📈 Attacks by Category",
  "Belum ada serangan tercatat":"No attacks recorded yet",
  "🌡️ Kesehatan Sistem":"🌡️ System Health",
  "Memuat…":"Loading…",
  "📊 Tren Serangan 24 Jam Terakhir (per jam, WIB)":"📊 Attack Trend, Last 24 Hours (hourly, WIB)",
  "Belum ada serangan 24 jam terakhir":"No attacks in the last 24 hours",
  "🎯 Penyerang & Target Teratas":"🎯 Top Attackers & Targets",
  "Top IP":"Top IPs",
  "(klik untuk filter Threat Log)":"(click to filter the Threat Log)",
  "Top URI":"Top URIs",
  "Top Host":"Top Hosts",
  "🚨 Serangan Terbaru (Live Threat Feed)":"🚨 Recent Attacks (Live Threat Feed)",
  "Waktu (WIB)":"Time (WIB)",
  "Metode":"Method",
  "Kategori":"Category",
  "Tingkat Bahaya":"Severity",
  "Memori":"Memory",
  "Disk":"Disk",
  "Suhu CPU":"CPU Temperature",
  "bebas":"free",
  "Boot":"Boot",
  "📈 Analitik Trafik Sah (access log)":"📈 Legitimate Traffic Analytics (access log)",
  "Request, status, bytes, top talker IP & URI per proxy host dari access log nginx (rollup menit/jam/hari). Access log dirotasi otomatis oleh worker.":"Requests, status, bytes, top talker IPs & URIs per proxy host from the nginx access log (minute/hour/day rollups). The access log is rotated automatically by the worker.",
  "Rentang":"Range",
  "1 jam":"1 hour",
  "24 jam":"24 hours",
  "7 hari":"7 days",
  "30 hari":"30 days",
  "90 hari":"90 days",
  "Semua host":"All hosts",
  "🔍 Terapkan":"🔍 Apply",
  "♻️ Ingest Log Sekarang":"♻️ Ingest Log Now",
  "📥 Requests":"📥 Requests",
  "💾 Bytes Terkirim":"💾 Bytes Sent",
  "⚠️ Error 5xx":"⚠️ 5xx Errors",
  "🚫 Error 4xx":"🚫 4xx Errors",
  "Belum ada data access log pada rentang ini":"No access-log data in this range yet",
  "🌐 Per Proxy Host":"🌐 By Proxy Host",
  "Rata-rata RPS":"Average RPS",
  "🎯 Top Talker IP (by bytes)":"🎯 Top Talker IPs (by bytes)",
  "🔗 Top URI (by bytes, tanpa query)":"🔗 Top URIs (by bytes, no query)",
  "🧱 Aliases (grup IP)":"🧱 Aliases (IP groups)",
  "➕ Tambah Alias":"➕ Add Alias",
  "Grup IP/CIDR manual atau URL-table threat feed (Spamhaus DROP, bogon) yang di-refresh berkala. Entri mendukung exclusion":"Manual IP/CIDR groups or URL-table threat feeds (Spamhaus DROP, bogon) refreshed periodically. Entries support exclusion",
  "dan nesting":"and nesting",
  "Nama":"Name",
  "Tipe":"Type",
  "Entri":"Entries",
  "Dipakai Di":"Used In",
  "Cek IP masuk alias / kena ACL apa":"Check which alias / ACL an IP matches",
  "contoh: 203.0.113.66":"e.g. 203.0.113.66",
  "🔍 Cek IP":"🔍 Check IP",
  "Nama (huruf kecil/angka/_/-)":"Name (lowercase/numbers/_/-)",
  "contoh: blocklist":"e.g. blocklist",
  "Deskripsi":"Description",
  "opsional":"optional",
  "Manual (daftar CIDR)":"Manual (CIDR list)",
  "Aktif":"Enabled",
  "Preset feed":"Feed preset",
  "— URL custom —":"— Custom URL —",
  "Refresh tiap (jam)":"Refresh every (hours)",
  "URL feed custom (http/https publik; kosong bila pakai preset)":"Custom feed URL (public http/https; empty if using a preset)",
  "https://contoh.id/blocklist.txt":"https://example.com/blocklist.txt",
  "Entri manual (satu per baris: IP/CIDR,":"Manual entries (one per line: IP/CIDR,",
  "exclusion,":"exclusion,",
  "nesting)":"nesting)",
  "💾 Simpan Alias":"💾 Save Alias",
  "🚦 IP ACL per Proxy Host/Path":"🚦 IP ACL per Proxy Host/Path",
  "➕ Tambah ACL":"➕ Add ACL",
  ": IP di alias ditolak, sisanya lolos.":": IPs in the alias are rejected, the rest pass.",
  ": hanya IP di alias yang lolos (mis. panel hanya dari IP kantor). ACL path spesifik meng-override ACL host (":": only IPs in the alias pass (e.g. panel only from the office IP). A specific-path ACL overrides the host ACL (",
  "➕ Tambah / Ubah ACL":"➕ Add / Edit ACL",
  "Path ( / = seluruh host)":"Path ( / = whole host)",
  "Blocklist (tolak isi alias)":"Blocklist (reject alias contents)",
  "Allow-only (hanya isi alias)":"Allow-only (alias contents only)",
  "🧩 CRS Rule Exclusion per Host/Path + DetectionOnly per Host":"🧩 CRS Rule Exclusions per Host/Path + DetectionOnly per Host",
  "Nonaktifkan rule CRS tertentu untuk host/path yang false-positive (klik rule-id di Threat Log untuk mengisi form ini), dan atur mode WAF per host (DetectionOnly = learning mode, catat saja).":"Disable specific CRS rules for hosts/paths with false positives (click a rule-id in the Threat Log to fill this form), and set the WAF mode per host (DetectionOnly = learning mode, log only).",
  "Mode WAF host":"Host WAF mode",
  "🟡 DetectionOnly — learning":"🟡 DetectionOnly — learning",
  "💾 Terapkan Mode":"💾 Apply Mode",
  "Catatan":"Note",
  "➕ Tambah Exclusion":"➕ Add Exclusion",
  "Rule-ID CRS (pisah koma)":"CRS Rule-IDs (comma-separated)",
  "contoh: 942100, 949110":"e.g. 942100, 949110",
  "alasan false-positive":"false-positive reason",
  "💾 Simpan Exclusion & Reload":"💾 Save Exclusion & Reload",
  "Mode aktif: ModSecurity + OWASP CRS sebagai WAF utama, CrowdSec sebagai lapisan IPS/reputasi tambahan.":"Active mode: ModSecurity + OWASP CRS as the primary WAF, CrowdSec as an extra IPS/reputation layer.",
  "WAF Utama: ModSecurity + OWASP CRS":"Primary WAF: ModSecurity + OWASP CRS",
  "aktif":"active",
  "Mendeteksi dan memblokir serangan HTTP per request via OWASP CRS.":"Detects and blocks HTTP attacks per request via OWASP CRS.",
  "Proteksi Tambahan: CrowdSec":"Extra Protection: CrowdSec",
  "Aktifkan CrowdSec":"Enable CrowdSec",
  "Deteksi saja":"Detect only",
  "Blokir (butuh bouncer)":"Block (needs bouncer)",
  "Membaca log ModSecurity/nginx lalu membuat keputusan ban IP. Pemblokiran butuh bouncer.":"Reads ModSecurity/nginx logs and makes IP ban decisions. Blocking needs a bouncer.",
  "💾 Simpan Pilihan":"💾 Save Selection",
  "♻️ Muat Ulang CrowdSec/Bouncer":"♻️ Reload CrowdSec/Bouncer",
  "🔴 Tampilan Langsung (SSE realtime)":"🔴 Live View (realtime SSE)",
  "berhenti":"stopped",
  "Semua":"All",
  "▶️ Mulai Live":"▶️ Start Live",
  "🧹 Bersihkan":"🧹 Clear",
  "Rule-ID (klik = exclusion)":"Rule-ID (click = exclusion)",
  "Klik “Mulai Live” untuk streaming event ancaman baru (maks 100 baris ditampilkan).":"Click “Start Live” to stream new threat events (max 100 rows shown).",
  "🚨 Threat Log Lengkap":"🚨 Full Threat Log",
  "Cari (IP / URI)":"Search (IP / URI)",
  "contoh: 1.2.3.4 atau /wp-admin":"e.g. 1.2.3.4 or /wp-admin",
  "Semua kategori":"All categories",
  "contoh: 203.0.113.10":"e.g. 203.0.113.10",
  "Rentang waktu":"Time range",
  "Semua waktu":"All time",
  "1 jam terakhir":"Last 1 hour",
  "24 jam terakhir":"Last 24 hours",
  "7 hari terakhir":"Last 7 days",
  "30 hari terakhir":"Last 30 days",
  "Per halaman":"Per page",
  "Jumlah":"Count",
  "Pesan Rule / Rule-ID":"Rule Message / Rule-ID",
  "← Sebelumnya":"← Previous",
  "Halaman 1":"Page 1",
  "Berikutnya →":"Next →",
  "🗂️ Log Audit & Rotasi":"🗂️ Audit Log & Rotation",
  "Memuat status log…":"Loading log status…",
  "🔄 Muat Ulang Status":"🔄 Reload Status",
  "♻️ Rotasi Log Sekarang":"♻️ Rotate Log Now",
  "Cari di log audit mentah (IP / URI / host / pesan)":"Search the raw audit log (IP / URI / host / message)",
  "contoh: 203.0.113.10 atau wp-admin":"e.g. 203.0.113.10 or wp-admin",
  "📖 Baca Log":"📖 Read Log",
  "Detail":"Detail",
  "Klik “Baca Log” untuk melihat event audit terakhir (teredaksi).":"Click “Read Log” to see the latest audit events (redacted).",
  "⏱️ Rate Limiting per Host":"⏱️ Rate Limiting per Host",
  "➕ Tambah Rule":"➕ Add Rule",
  "Batasi laju request per scope (IP/header/cookie/API-key) untuk path tertentu di suatu host. Contoh:":"Limit request rate per scope (IP/header/cookie/API-key) for a specific path on a host. Example:",
  "5 req/menit per-IP,":"5 req/min per IP,",
  "100 req/detik per API-key.":"100 req/sec per API key.",
  "➕ Tambah Rate-Limit Rule":"➕ Add Rate-Limit Rule",
  "Path Prefix (contoh: /login, /api, / untuk semua)":"Path Prefix (e.g. /login, /api, / for all)",
  "Scope (siapa yang dihitung)":"Scope (who is counted)",
  "Per-IP":"Per IP",
  "Per-Header":"Per Header",
  "Per-Cookie":"Per Cookie",
  "Per-API-Key":"Per API Key",
  "Nama Header/Cookie":"Header/Cookie Name",
  "contoh: X-API-Key atau session_id":"e.g. X-API-Key or session_id",
  "Sumber API Key":"API Key Source",
  "Query param":"Query param",
  "Per":"Per",
  "menit":"minute",
  "detik":"second",
  "Burst (opsional)":"Burst (optional)",
  "auto=2x rate":"auto = 2x rate",
  "Nodelay (tolak langsung saat burst habis, bukan antre)":"Nodelay (reject immediately when burst is exhausted, no queueing)",
  "💡 Contoh cepat:":"💡 Quick examples:",
  "→ path":"→ path",
  ", scope Per-IP, 5/menit.":", scope Per IP, 5/min.",
  ", scope Per-API-Key, 100/detik.":", scope Per API Key, 100/sec.",
  "→ jangan buat rule (unlimited by default).":"→ do not create a rule (unlimited by default).",
  "🤖 Mode Challenge":"🤖 Challenge Mode",
  "Bot non-jahat (curl, python-requests, scraper generik) tanpa infra CAPTCHA — pilih perlakuannya:":"Non-malicious bots (curl, python-requests, generic scrapers) without CAPTCHA infra — choose how to treat them:",
  "📝 Hanya Catat":"📝 Hanya Catat",
  "Tercatat di Threat Log, tetap diteruskan (fail-open)":"Recorded in the Threat Log, still forwarded (fail-open)",
  "🚫 Block":"🚫 Block",
  "Ditolak 403 (lebih ketat, bisa false-positive)":"Rejected with 403 (stricter, may false-positive)",
  "✅ Allow-list (bot resmi, tak diganggu)":"✅ Allow-list (official bots, left alone)",
  "Verifikasi via User-Agent string saja (bisa dipalsukan) — cukup untuk niat \"jangan ganggu SEO crawler\".":"Verified by User-Agent string only (spoofable) — enough for “do not disturb SEO crawlers”.",
  "🚫 Block-list (scanner/exploit tool)":"🚫 Block-list (scanners/exploit tools)",
  "⚠️ Challenge-list (bot/tool netral)":"⚠️ Challenge-list (neutral bots/tools)",
  "➕ Tambah Kategori Custom":"➕ Add Custom Category",
  "Key (identifier, huruf/angka/underscore)":"Key (identifier, letters/numbers/underscore)",
  "contoh: yandex":"e.g. yandex",
  "Label":"Label",
  "contoh: YandexBot":"e.g. YandexBot",
  "User-Agent pattern (pisahkan koma jika lebih dari satu)":"User-Agent patterns (comma-separated if more than one)",
  "contoh: YandexBot, Yandex":"e.g. YandexBot, Yandex",
  "➕ Tambah & Reload WAF":"➕ Add & Reload WAF",
  "Fitur":"Features",
  "🛡️ Proteksi WAF (ModSecurity/CRS)":"🛡️ WAF Protection (ModSecurity/CRS)",
  "🔴 Off — WAF disable (normal page)":"🔴 Off — WAF disabled (normal page)",
  "Preset Header Keamanan":"Security Headers Preset",
  "Off":"Off",
  "Basic (nosniff, frame, referrer, permissions)":"Basic (nosniff, frame, referrer, permissions)",
  "Strict (+ HSTS di SSL, CSP)":"Strict (+ HSTS on SSL, CSP)",
  "SNI upstream (bila verifikasi TLS aktif)":"Upstream SNI (when TLS verification is on)",
  "kosong = Host request":"empty = request Host",
  "Verifikasi sertifikat TLS upstream (proxy_ssl_verify, scheme https)":"Verify upstream TLS certificate (proxy_ssl_verify, https scheme)",
  "Upstream tambahan / load balancing (satu per baris:":"Additional upstreams / load balancing (one per line:",
  "host:port [weight] [max_fails] [fail_timeout_detik]":"host:port [weight] [max_fails] [fail_timeout_seconds]",
  "; kosong = upstream tunggal di atas)":"; empty = single upstream above)",
  "# contoh:":"# example:",
  "🔐 Basic Auth & mTLS per Host/Path":"🔐 Basic Auth & mTLS per Host/Path",
  "Basic auth diverifikasi backend dashboard via":"Basic auth is verified by the dashboard backend via",
  "(password hanya hash PBKDF2). mTLS: upload CA, klien wajib sertifikat (mode on) atau opsional; DN diteruskan ke upstream sebagai":"(password stored as PBKDF2 hash only). mTLS: upload a CA, clients must present a certificate (on mode) or optionally; the DN is forwarded upstream as",
  "contoh: operator":"e.g. operator",
  "Password (min 12 karakter)":"Password (min 12 characters)",
  "💾 Simpan Basic Auth & Reload":"💾 Save Basic Auth & Reload",
  "🪪 Sertifikat Klien mTLS":"🪪 Sertifikat Klien mTLS",
  "Proxy Host (SSL harus aktif)":"Proxy Host (SSL must be enabled)",
  "On — wajib sertifikat klien":"On — client certificate required",
  "Optional — terima bila ada":"Optional — accept if presented",
  "CA Certificate (PEM; kosongkan bila sudah pernah upload)":"CA Certificate (PEM; leave empty if already uploaded)",
  "💾 Simpan mTLS & Reload":"💾 Save mTLS & Reload",
  "🕐 Schedules (jendela waktu WIB)":"🕐 Schedules (WIB time windows)",
  "Mode WAF / ACL / TV portal hanya berlaku pada jendela waktu tertentu (mis. DetectionOnly jam kerja, blocking penuh malam). Worker mengevaluasi tiap menit dan me-reload WAF saat transisi. Jendela boleh melewati tengah malam (22:00–06:00).":"WAF mode / ACL / TV portal apply only within a time window (e.g. DetectionOnly during work hours, full blocking at night). The worker evaluates every minute and reloads the WAF on transitions. Windows may cross midnight (22:00–06:00).",
  "Jenis":"Kind",
  "Nilai":"Value",
  "Hari":"Days",
  "Jam WIB":"Time (WIB)",
  "Nama jadwal":"Schedule name",
  "contoh: blocking-malam":"e.g. night-blocking",
  "Host (* = semua; TV abaikan host)":"Host (* = all; TV ignores host)",
  "Mode WAF":"WAF Mode",
  "Nilai saat jendela aktif":"Value while the window is active",
  "Hari (1=Senin … 7=Minggu, pisah koma)":"Days (1=Monday … 7=Sunday, comma-separated)",
  "Mulai":"Start",
  "Selesai":"End",
  "💾 Simpan Jadwal":"💾 Save Schedule",
  "💓 Riwayat Kesehatan & Kualitas Upstream":"💓 Upstream Health History & Quality",
  "🔌 Probe Sekarang":"🔌 Probe Now",
  "Probe TCP berkala (worker tiap 5 menit) per upstream: latency rata-rata/maks dan loss % 24 jam terakhir — membedakan masalah WAF vs backend.":"Periodic TCP probes (worker every 5 minutes) per upstream: average/max latency and loss % over the last 24 hours — distinguishes WAF vs backend problems.",
  "Status Terakhir":"Last Status",
  "Sampel":"Samples",
  "Latency Rata-rata":"Average Latency",
  "Latency Maks":"Max Latency",
  "Terakhir (WIB)":"Last (WIB)",
  "🔀 Streams":"🔀 Streams",
  "➕ Tambah Stream":"➕ Add Stream",
  "TCP/UDP forwarding seperti Nginx Proxy Manager Streams. Catatan: stream tidak melewati ModSecurity/WAF HTTP.":"TCP/UDP forwarding like Nginx Proxy Manager Streams. Note: streams do not pass through ModSecurity/HTTP WAF.",
  "Listen":"Listen",
  "Protocol":"Protocol",
  "Forward To":"Forward To",
  "Nonaktif":"Disabled",
  "💾 Simpan & Reload Streams":"💾 Save & Reload Streams",
  "mis. gemini-2.0-flash":"e.g. gemini-2.0-flash",
  "tempel API key (kosongkan = tak berubah)":"paste API key (empty = unchanged)",
  "token API (kosongkan = tak berubah)":"API token (empty = unchanged)",
  "Bot untuk kirim alert serangan & password admin. Buat bot via":"Bot for sending attack alerts & the admin password. Create a bot via",
  ", ambil token. Chat ID bisa dari":", get the token. Chat ID can come from",
  "123456:ABC-... (kosongkan = tak berubah)":"123456:ABC-... (empty = unchanged)",
  "mis. 8138695":"e.g. 8138695",
  "Kirim alert serangan ke Telegram":"Send attack alerts to Telegram",
  "Ambang alert (serangan per IP, default 5)":"Alert threshold (attacks per IP, default 5)",
  "Cooldown alert (menit, default 15)":"Alert cooldown (minutes, default 15)",
  "RCE / SQLi di-alert lebih cepat (≥2x dalam 10 menit), kategori lain ikut ambang di atas. Satu IP+kategori tidak di-alert ulang selama cooldown.":"RCE / SQLi alert sooner (≥2x within 10 minutes); other categories follow the threshold above. One IP+category is not re-alerted during cooldown.",
  "🔐 Keamanan Akun Admin":"🔐 Admin Account Security",
  "Ganti password admin (minimal 12 karakter). Sesi login lain akan dicabut. Lupa password? Reset dari host:":"Change the admin password (minimum 12 characters). Other login sessions will be revoked. Forgot the password? Reset from the host:",
  "Password saat ini":"Current password",
  "Password baru":"New password",
  "🔑 Ganti Password":"🔑 Change Password",
  "🚧 Integrasi Wazuh (korelasi event SIEM) menyusul — beri tahu endpoint & kredensialnya.":"🚧 Wazuh integration (SIEM event correlation) coming soon — provide the endpoint & credentials.",
  "Belum ada data.":"No data yet.",
  "Belum ada serangan tercatat. 🎉":"No attacks recorded yet. 🎉",
  "Chart library gagal dimuat":"Chart library failed to load",
  "Belum ada proxy host yang dikonfigurasi. Klik \"➕ Tambah Host\" untuk menambahkan domain + upstream pertama.":"No proxy hosts configured yet. Click \"➕ Add Host\" to add the first domain + upstream.",
  "Belum ada rule rate-limit yang dikonfigurasi — saat ini semua host tanpa batas laju (unlimited). Klik \"➕ Tambah Rule\" untuk membuat, mis. /login 5 req/menit per-IP.":"No rate-limit rules configured yet — all hosts are currently unlimited. Click \"➕ Add Rule\" to create one, e.g. /login 5 req/min per IP.",
  "Belum ada alias. Klik \"Tambah Alias\" — atau blokir IP dari Threat Log untuk membuat alias blocklist.":"No aliases yet. Click \"Add Alias\" — or block an IP from the Threat Log to create a blocklist alias.",
  "Belum ada ACL.":"No ACLs yet.",
  "Belum ada basic auth.":"No basic auth yet.",
  "Belum ada data. Pastikan proxy host sudah di-render ulang (access_log ts_access) dan ada trafik masuk.":"No data yet. Make sure proxy hosts have been re-rendered (access_log ts_access) and traffic is coming in.",
  "Belum ada exclusion aktif.":"No active exclusions yet.",
  "Belum ada stream. Klik \"Tambah Stream\".":"No streams yet. Click \"Add Stream\".",
  "Belum ada jadwal.":"No schedules yet.",
  "Belum ada sampel. Klik \"Probe Sekarang\" atau tunggu worker (5 menit).":"No samples yet. Click \"Probe Now\" or wait for the worker (5 minutes).",
  "Memuat log audit…":"Loading audit log…",
  "Tidak ada event audit yang cocok.":"No matching audit events.",
  "Belum ada kategori.":"No categories yet.",
  "(belum ada proxy host)":"(no proxy hosts yet)",
  "(buat alias dulu)":"(create an alias first)",
  "* (semua host)":"* (all hosts)",
  "belum dipakai":"not used yet",
  "tidak":"no",
  "nonaktif":"disabled",
  "🔒 aktif":"🔒 enabled",
  "🚫 Blokir IP":"🚫 Block IP",
  "🔴 Kritis":"🔴 Critical",
  "🟠 Tinggi":"🟠 High",
  "🟡 Sedang":"🟡 Medium",
  "⚪ Rendah":"⚪ Low",
  "⏸️ Pause":"⏸️ Pause",
  "live":"live",
  "menyambung ulang…":"reconnecting…",
  "🗑️ Hapus semua user":"🗑️ Delete all users",
  "ACL aktif":"ACL enabled",
  "ACL nonaktif":"ACL disabled",
  "TV public":"TV public",
  "TV token":"TV token",
  "TV off":"TV off",
  "🟢 On — Blocking":"🟢 On — Blocking",
  "🟡 DetectionOnly":"🟡 DetectionOnly",
  "Status WAF:":"WAF status:",
  "Container:":"Container:",
  "· Bouncer:":"· Bouncer:",
  "🟢 berjalan":"🟢 running",
  "⚪ belum terpasang / container tidak ditemukan":"⚪ not installed / container not found",
  "⚪ status tidak diketahui":"⚪ unknown status",
  "· CrowdSec belum diaktifkan — centang \"Aktifkan CrowdSec\" lalu Simpan Pilihan.":"· CrowdSec is not enabled yet — tick \"Enable CrowdSec\" then Save Selection.",
  "⚠️ Gagal memuat status engine:":"⚠️ Failed to load engine status:",
  "✅ CrowdSec berhasil dimuat ulang.":"✅ CrowdSec reloaded successfully.",
  "tersimpan":"saved",
  "Filter Threat Log untuk IP ini":"Filter the Threat Log for this IP",
  "Buat CRS exclusion untuk rule ini":"Create a CRS exclusion for this rule",
  "Fetch feed sekarang":"Fetch feed now",
  "🌐 URL-table":"🌐 URL-table",
  "✏️ manual":"✏️ manual",
  "belum fetch":"not fetched yet",
  "⏱️ Pembatasan Rate per Host":"⏱️ Rate Limiting per Host",
  "# contoh:\nproxy_read_timeout 300s;\nadd_header X-Custom yes;":"# example:\nproxy_read_timeout 300s;\nadd_header X-Custom yes;",
  "🛡️ Mode Engine":"🛡️ Engine Mode","✏️ Aturan Khusus":"✏️ Custom Rules","📝 Hanya Catat":"📝 Log Only",
  "Protokol":"Protocol","Teruskan Ke":"Forward To","10.1.1.10 atau nama container":"10.1.1.10 or container-name",
  "💓 Riwayat Kesehatan & Kualitas Upstream":"💓 Upstream Health History & Quality",
  "🪪 Sertifikat Klien mTLS":"🪪 mTLS Client Certificate","Preset Header Keamanan":"Security Headers Preset",
  "Sertifikat (fullchain PEM)":"Certificate (fullchain PEM)",
};
let curLang=localStorage.getItem('ts_lang')||'id';
let origHTML=null;
function setLang(l){curLang=l;localStorage.setItem('ts_lang',l);location.reload();}
const T_PATTERNS=[
  [/^Halaman (\d+) dari (\d+)$/,'Page $1 of $2'],
  [/^(\S+) serangan \(+(\S+) pola unik\) tercatat persisten di SQLite\.$/,'$1 attacks ($2 unique patterns) stored persistently in SQLite.'],
  [/^(\S+) serangan 24 jam terakhir \(([^)]+)\) · (\S+) IP unik$/,'$1 attacks in the last 24 hours ($2) · $3 unique IPs'],
  [/^(.+) vs kemarin$/,'$1 vs yesterday'],
  [/^Tidak ada hasil untuk filter ini\./,'No results for this filter.'],
  [/Reset filter/,'Reset filter'],
  [/^Gagal memuat Threat Log:/,'Failed to load Threat Log:'],
  [/Coba lagi/,'Try again'],
  [/^Gagal membaca log:/,'Failed to read log:'],
  [/^📄 Audit log:/,'📄 Audit log:'],
  [/\(rotasi otomatis > ([^)]+)\)/,'(auto-rotate > $1)'],
  [/^🗄️ Arsip:/,'🗄️ Archives:'],
  [/berkas \.gz \(simpan (\S+) arsip\)/,'.gz files (keep $1 archives)'],
  [/^♻️ Rotasi terakhir:/,'♻️ Last rotation:'],
  [/belum pernah/g,'never'],
  [/^💾 threats\.db:/,'💾 threats.db:'],
  [/event · retensi (\S+) hari/,'events · retention $1 days'],
  [/^⚙️ Worker:/,'⚙️ Worker:'],
  [/belum jalan/g,'not run yet'],
  [/^✅ Log ter-rotate:/,'✅ Log rotated:'],
  [/sebelum rotasi/,'before rotation'],
  [/^⚠️ Rotasi gagal:/,'⚠️ Rotation failed:'],
  [/^✅ Password berhasil diganti\. Sesi lain sudah dicabut\./,'✅ Password changed. Other sessions have been revoked.'],
  [/^⚠️ Gagal mengganti password\./,'⚠️ Failed to change password.'],
  [/^✅ Tersimpan & WAF di-reload\. Mode:/,'✅ Saved & WAF reloaded. Mode:'],
  [/^⚠️ Tersimpan tapi reload gagal:/,'⚠️ Saved but reload failed:'],
  [/^✅ Custom rules tersimpan & WAF di-reload\./,'✅ Custom rules saved & WAF reloaded.'],
  [/^✅ Host tersimpan & WAF di-reload\./,'✅ Host saved & WAF reloaded.'],
  [/^✅ Stream tersimpan & service stream reload\./,'✅ Stream saved & stream service reloaded.'],
  [/^✅ Rule tersimpan & WAF di-reload\./,'✅ Rule saved & WAF reloaded.'],
  [/^✅ Kategori ditambahkan & WAF di-reload\./,'✅ Category added & WAF reloaded.'],
  [/^✅ Konfigurasi AI tersimpan\./,'✅ AI configuration saved.'],
  [/^✅ LibreNMS tersimpan\./,'✅ LibreNMS saved.'],
  [/^✅ Telegram tersimpan\./,'✅ Telegram saved.'],
  [/^✅ Tersimpan\./,'✅ Saved.'],
  [/^⏳ Menguji koneksi…/,'⏳ Testing connection…'],
  [/^⏳ Menguji & kirim pesan tes…/,'⏳ Testing & sending test message…'],
  [/^⏳ Menguji…/,'⏳ Testing…'],
  [/^⏳ Meminta sertifikat Lets Encrypt… \(bisa 10-30 detik\)/,'⏳ Requesting Let\'s Encrypt certificate… (may take 10-30 seconds)'],
  [/^⏳ Mengunggah sertifikat…/,'⏳ Uploading certificate…'],
  [/^⚠️ Pilih file bundle dulu \(atau tempel isi bundle PEM\)\./,'⚠️ Choose a bundle file first (or paste the PEM bundle contents).'],
  [/^⏳ Fetch feed/,'⏳ Fetching feed'],
  [/^⏳ Probe upstream…/,'⏳ Probing upstreams…'],
  [/^✅ Alias tersimpan\./,'✅ Alias saved.'],
  [/Klik ♻️ untuk fetch feed pertama\./,'Click ♻️ to fetch the feed for the first time.'],
  [/^✅ Feed/,'✅ Feed'],
  [/entri\./,'entries.'],
  [/^⚠️ Fetch gagal/,'⚠️ Fetch failed'],
  [/^✅ ACL tersimpan\./,'✅ ACL saved.'],
  [/^✅ Exclusion tersimpan\./,'✅ Exclusion saved.'],
  [/^✅ Mode host diterapkan\./,'✅ Host mode applied.'],
  [/^✅ Basic auth tersimpan \(hash saja\)\./,'✅ Basic auth saved (hash only).'],
  [/^✅ mTLS tersimpan\./,'✅ mTLS saved.'],
  [/^✅ Jadwal tersimpan \(WIB\)\./,'✅ Schedule saved (WIB).'],
  [/^✅ Probe selesai:/,'✅ Probe finished:'],
  [/upstream\./,'upstreams.'],
  [/^✅ Ingest:/,'✅ Ingest:'],
  [/baris baru,/,'new rows,'],
  [/dilewati/,'skipped'],
  [/log dirotasi\./,'log rotated.'],
  [/rata-rata (.+) RPS · granularitas (.+)$/,'average $1 RPS · granularity $2'],
  [/^📄 Access log:/,'📄 Access log:'],
  [/belum ada/,'not present yet'],
  [/\(rotasi > ([^,]+), simpan (\S+) arsip\)/,'(rotate > $1, keep $2 archives)'],
  [/^♻️ Ingest terakhir:/,'♻️ Last ingest:'],
  [/^✏️ Edit Alias:/,'✏️ Edit Alias:'],
  [/^✏️ Edit Rule:/,'✏️ Edit Rule:'],
  [/^✏️ Edit:/,'✏️ Edit:'],
  [/tersimpan:/g,'saved:'],
  [/\(kosongkan = tak berubah\)/g,'(empty = unchanged)'],
  [/^mis\. /,'e.g. '],
  [/^(\S+) entri$/,'$1 entries'],
  [/^(\S+) entri ·/,'$1 entries ·'],
  [/^Nama Header \(contoh:/,'Header Name (e.g.:'],
  [/^Nama Cookie \(contoh:/,'Cookie Name (e.g.:'],
  [/^Nama Header\/Param API-Key \(contoh:/,'API-Key Header/Param Name (e.g.:'],
  [/^Nama$/,'Name'],
  [/^Sen$/,'Mon'],[/^Sel$/,'Tue'],[/^Rab$/,'Wed'],[/^Kam$/,'Thu'],[/^Jum$/,'Fri'],[/^Sab$/,'Sat'],[/^Min$/,'Sun'],
];
function translateText(t){
  if(T[t])return T[t];
  let out=t;
  for(const [re,rep] of T_PATTERNS)out=out.replace(re,rep);
  return out;
}
function translateNode(root){
  if(!root||root.nodeType!==1)return;
  const walker=document.createTreeWalker(root,NodeFilter.SHOW_TEXT,null);
  const nodes=[];while(walker.nextNode())nodes.push(walker.currentNode);
  nodes.forEach(n=>{const t=n.nodeValue.trim();if(!t)return;const tr=translateText(t);
    if(tr!==t)n.nodeValue=n.nodeValue.replace(t,tr);});
  root.querySelectorAll('[placeholder]').forEach(e=>{const p=e.getAttribute('placeholder');const tr=translateText(p||'');
    if(tr&&tr!==p)e.setAttribute('placeholder',tr);});
  root.querySelectorAll('[title]').forEach(e=>{const p=e.getAttribute('title');const tr=translateText(p||'');
    if(tr&&tr!==p)e.setAttribute('title',tr);});
}
let i18nObserver=null;
function observeI18n(){
  if(curLang!=='en'||i18nObserver)return;
  i18nObserver=new MutationObserver(muts=>{
    i18nObserver.disconnect();
    try{for(const m of muts)for(const n of m.addedNodes)translateNode(n);}finally{
      i18nObserver.observe(document.body,{childList:true,subtree:true});}
  });
  i18nObserver.observe(document.body,{childList:true,subtree:true});
}
function applyLang(){
  // nav labels + sections
  document.querySelectorAll('.nav a').forEach(a=>{const p=a.dataset.p;const lbl=a.querySelector('.nav-lbl');if(lbl)lbl.textContent=NAV[curLang][p];else a.textContent=NAV[curLang][p];});
  document.querySelectorAll('.nav .sec').forEach(s=>{const t=s.textContent.trim();
    const idmap={'Main':'Utama','Monitoring':'Pemantauan','Security':'Keamanan','Network':'Jaringan','System':'Sistem','Intelligence':'Kecerdasan'};
    const base=idmap[t]||t;s.textContent=curLang==='en'?(T[base]||base):base;});
  // titles
  Object.keys(NAV[curLang]).forEach(k=>titles[k]=NAV[curLang][k]);
  const active=document.querySelector('.nav a.active');if(active)document.getElementById('ptitle').textContent=titles[active.dataset.p];
  // full content translate (EN) or restore (ID)
  document.documentElement.lang=curLang;
  if(curLang==='en'){ document.querySelectorAll('.page, .topbar').forEach(translateNode); observeI18n(); }
  else if(origHTML!==null){ /* reload to restore ID cleanly */ }
  document.getElementById('lang-sel').value=curLang;
}

['th-q','th-ip','log-q'].forEach(id=>{const el=document.getElementById(id);
  if(el)el.addEventListener('keydown',e=>{if(e.key==='Enter'){
    if(id==='log-q')loadAuditLog();else{threatPage=0;loadThreats();}}});});
loadCsrf();loadOverview();
setInterval(()=>{if(document.visibilityState==='visible')loadOverview();},10000);
/* ===== Panel Bantuan sisi kanan (panduan per menu, dwibahasa, bisa disembunyikan) ===== */
const HELP={
dash:{t:['Dashboard — cara membaca','Dashboard — how to read it'],
i:['Ringkasan kondisi server dan serangan. Tidak ada form di sini; semua angka otomatis.','Server and attack summary. No form here; everything is automatic.'],
items:[
['Kartu CPU/Memori/Disk','CPU/Memory/Disk cards','Kondisi host dashboard. Disk hampir penuh = log dan database terancam; cek panel Log Audit di Log Ancaman untuk rotasi.','Dashboard host condition. A nearly full disk endangers logs and the database; check the Audit Log panel in Threat Log for rotation.'],
['Ancaman Diblokir','Blocked Threats','Total pola serangan unik yang tercatat persisten. Klik angka/kategori untuk melihat detailnya di Log Ancaman.','Total unique attack patterns stored persistently. Click a category to see details in Threat Log.'],
['Tren 24 jam','24-hour trend','Batang per jam (WIB). Lonjakan tiba-tiba biasanya scan atau serangan terkoordinasi; bandingkan dengan delta vs kemarin.','Hourly bars (WIB). A sudden spike usually means scanning or a coordinated attack; compare with the vs-yesterday delta.'],
['Penyerang & Target Teratas','Top Attackers & Targets','Klik IP untuk langsung memfilter Log Ancaman pada IP itu.','Click an IP to filter Threat Log by that IP.']],
tip:['Dashboard refresh otomatis tiap 10 detik saat tab terlihat.','The dashboard auto-refreshes every 10 seconds while the tab is visible.']},
analytics:{t:['Analitik Trafik — cara membaca','Traffic Analytics — how to read it'],
i:['Trafik sah dari access log nginx: siapa memakai bandwidth, host mana paling sibuk.','Legitimate traffic from the nginx access log: who uses bandwidth, which host is busiest.'],
items:[
['Rentang','Range','Pilih jendela waktu (menit/jam/hari). Rollup menit disimpan 7 hari, jam 90 hari, hari 400 hari.','Pick the time window. Minute rollups are kept 7 days, hourly 90 days, daily 400 days.'],
['Proxy Host','Proxy Host','Kosongkan untuk semua host, atau pilih satu host untuk fokus. Lalu klik Terapkan.','Leave empty for all hosts, or pick one host to focus. Then click Apply.'],
['RPS / Bytes / Status','RPS / Bytes / Status','RPS = request per detik rata-rata. Bytes besar dari satu IP bisa berarti download berat atau scraping. Status 5xx naik = backend bermasalah, bukan WAF.','RPS = average requests per second. Large bytes from one IP may mean heavy downloads or scraping. Rising 5xx means backend trouble, not the WAF.'],
['Top Talker & Top URI','Top Talkers & Top URIs','Diurutkan by bytes. URI ditampilkan tanpa query string agar token tidak bocor.','Sorted by bytes. URIs are shown without query strings so tokens do not leak.'],
['Ingest Log Sekarang','Ingest Log Now','Memaksa pembacaan access log saat ini juga; normalnya worker membaca berkala dan idempoten (tidak dobel hitung).','Forces an access-log read now; normally the worker reads periodically and idempotently (no double counting).']],
tip:['Grafik kosong biasanya karena belum ada trafik lewat WAF atau access log baru terbentuk — tunggu beberapa menit lalu Ingest.','An empty chart usually means no traffic through the WAF yet or a fresh access log — wait a few minutes, then Ingest.']},
aliases:{t:['Aliases & ACL — cara mengisi','Aliases & ACL — how to fill in'],
i:['Alias = grup IP/CIDR bernama. ACL = aturan allow/block memakai alias pada host/path tertentu.','An alias is a named IP/CIDR group. An ACL is an allow/block rule using an alias on a host/path.'],
items:[
['Nama alias','Alias name','Huruf kecil, angka, _ atau -. Contoh: kantor, spamhaus, pelanggan-vip. Nama tidak bisa diganti sembarangan karena dirujuk ACL.','Lowercase letters, digits, _ or -. E.g. kantor, spamhaus, pelanggan-vip. Avoid renaming later; ACLs reference the name.','alias-name'],
['Tipe & Preset feed','Type & Feed preset','Manual = isi sendiri. Feed = daftar publik yang di-refresh otomatis (Spamhaus DROP = IP kriminal, Bogon = IP tidak valid). Refresh tiap jam: 24 cukup untuk feed publik.','Manual = your own entries. Feed = a public list auto-refreshed (Spamhaus DROP = criminal IPs, Bogon = invalid IPs). Refresh every 24 hours is enough for public feeds.','alias-type,alias-preset,alias-refresh'],
['Entri manual','Manual entries','Satu per baris: IP (1.2.3.4), CIDR (10.0.0.0/8), !IP = exclusion (dikecualikan), @alias = nesting (memasukkan alias lain, siklus ditolak).','One per line: IP (1.2.3.4), CIDR (10.0.0.0/8), !IP = exclusion, @alias = nesting (includes another alias; cycles are rejected).','alias-entries'],
['ACL: Host & Path','ACL: Host & Path','Path / = seluruh host. Path /admin = hanya area itu. Contoh aman: block alias spamhaus di /, allow alias kantor di /admin.','Path / = whole host. Path /admin = only that area. Safe example: block the spamhaus alias on /, allow the kantor alias on /admin.','acl-host,acl-path'],
['Mode allow/block','Allow/block mode','Block = IP di alias ditolak 403. Allow = hanya IP di alias yang boleh masuk, sisanya 403 — hati-hati, salah isi bisa mengunci diri sendiri.','Block = IPs in the alias get 403. Allow = only IPs in the alias may enter, everyone else gets 403 — careful, a mistake can lock you out.','acl-mode,acl-alias'],
['Cek IP','Check IP','Masukkan IP untuk melihat masuk alias apa dan kena ACL apa, sebelum menerapkan perubahan.','Enter an IP to see which aliases contain it and which ACLs hit it, before applying changes.']],
tip:['Simpan ACL me-reload WAF dengan nginx -t; config rusak otomatis rollback. Quick-block dari Log Ancaman membuat ACL block satu IP.','Saving an ACL reloads the WAF with nginx -t; a broken config rolls back automatically. Quick-block from Threat Log creates a single-IP block ACL.']},
waf:{t:['WAF & Keamanan — cara mengisi','WAF & Security — how to fill in'],
i:['Form setting engine WAF yang terpasang: ModSecurity v3 + OWASP CRS. Nilai tampil = nilai live. Ubah, lihat Pratinjau Perubahan, lalu Terapkan; config salah = rollback otomatis ke config lama.','Settings form for the installed WAF engine: ModSecurity v3 + OWASP CRS. Shown values are the live values. Change, check the Change Preview, then Apply; a bad config rolls back automatically.'],
items:[
['Preset','Presets','Seimbang = produksi normal (Blocking, Paranoia 1). Ketat = Paranoia 2, lebih banyak rule, risiko false-positive naik. Pantau = DetectionOnly untuk belajar. Preset hanya mengisi form; belum berlaku sebelum Terapkan.','Balanced = normal production (Blocking, Paranoia 1). Strict = Paranoia 2, more rules, higher false-positive risk. Monitor = DetectionOnly for learning. A preset only fills the form; nothing applies until Apply.'],
['Mode Engine','Engine Mode','On = blokir serangan. DetectionOnly = hanya catat, tidak blokir (untuk belajar false-positive). Off = WAF mati, jangan di produksi.','On = block attacks. DetectionOnly = log only, no blocking (to learn false positives). Off = WAF disabled; never in production.'],
['Paranoia Level','Paranoia Level','1 = standar CRS, false-positive paling sedikit. 2 = rule tambahan (mis. deteksi lebih agresif), perlu tuning exclusion. 3–4 hanya untuk ahli dengan waktu tuning. Naikkan bertahap: Pantau dulu 1–2 hari, buat exclusion, baru Blocking.','1 = CRS standard, fewest false positives. 2 = extra rules (more aggressive detection), needs exclusion tuning. 3–4 only for experts with tuning time. Raise gradually: Monitor 1–2 days, add exclusions, then Blocking.','waf-pl'],
['Anomaly Threshold','Anomaly Threshold','Skor serangan CRS; request diblokir bila skor mencapai threshold. Makin kecil makin ketat. Default 5 masuk / 4 keluar. Turunkan hanya bila serangan lolos; naikkan bila pengguna sah sering kena blokir.','CRS attack score; a request is blocked when the score reaches the threshold. Lower is stricter. Default 5 inbound / 4 outbound. Lower only if attacks slip through; raise if legitimate users are often blocked.','thr,waf-thr-out'],
['Audit Log','Audit Log','RelevantOnly = catat event relevan saja (disarankan, Log Ancaman terisi). On = semua request, log cepat membengkak. Off = tidak mencatat, Log Ancaman dan alert Telegram berhenti.','RelevantOnly = log relevant events only (recommended, feeds Threat Log). On = every request, log grows fast. Off = no logging; Threat Log and Telegram alerts stop.','waf-audit'],
['Batas Body','Body Limits','Request: upload lebih besar dari batas ditolak. Naikkan bila pelanggan upload file besar (contoh 50 MB), tapi makin besar makin berat diperiksa. Response: hanya bagian awal respons sebesar ini yang diperiksa CRS.','Request: uploads larger than the limit are rejected. Raise it if customers upload big files (e.g. 50 MB), but bigger means heavier inspection. Response: only the first part of the response up to this size is inspected by CRS.','waf-reqbody,waf-respbody'],
['Metode / Versi / Content-Type Diizinkan','Allowed Methods / Versions / Content-Types','Daftar putih protokol CRS, pisah koma. Contoh metode: GET, HEAD, POST, OPTIONS, PUT, DELETE untuk API. Content-Type contoh: application/json, multipart/form-data, application/x-www-form-urlencoded. Terlalu longgar = permukaan serangan naik; terlalu ketat = aplikasi sah ditolak (rule 911/920).','CRS protocol allowlists, comma-separated. Example methods: GET, HEAD, POST, OPTIONS, PUT, DELETE for APIs. Example content-types: application/json, multipart/form-data, application/x-www-form-urlencoded. Too loose raises attack surface; too tight rejects legitimate apps (rules 911/920).','waf-methods,waf-versions,waf-ctypes'],
['Batas Argumen','Argument Limits','0 = nonaktif (default CRS). Isi bila aplikasi wajar: maks jumlah argumen contoh 255, panjang satu argumen contoh 400, total contoh 64000. Terlalu kecil memblokir form sah yang panjang.','0 = off (CRS default). Set if your app is predictable: e.g. max arguments 255, single argument length 400, total 64000. Too small blocks legitimate long forms.','waf-maxargs,waf-arglen,waf-totalarg'],
['Pratinjau & Terapkan','Preview & Apply','Pratinjau membandingkan form dengan nilai live. Terapkan = snapshot config lama, render, nginx -t, reload; gagal = rollback persis dan pesan error tampil. Sesudah terapkan uji: buka situs pelanggan (harus 200) dan kirim pola serangan uji (harus 403), lalu cek Log Ancaman.','Preview compares the form with live values. Apply = snapshot old config, render, nginx -t, reload; failure rolls back exactly with an error message. After applying, test: open a customer site (must be 200) and send a test attack pattern (must be 403), then check Threat Log.'],
['Aturan Khusus','Custom Rules','Rule ModSecurity mentah. Satu rule salah sintaks membuat simpan ditolak dan config lama dipertahankan (rollback). Uji dulu di DetectionOnly.','Raw ModSecurity rules. One syntax error rejects the save and keeps the old config (rollback). Test in DetectionOnly first.','custom'],
['Mode + Paranoia per Host','Per-Host Mode + Paranoia','Override hanya untuk host itu: mode On/DetectionOnly/Off dan Paranoia Ikut global/1–4. Pakai saat onboarding pelanggan baru atau host sensitif yang butuh lebih ketat dari global.','Override for that host only: mode On/DetectionOnly/Off and Paranoia Follow global/1–4. Use when onboarding a new customer or for a sensitive host that needs stricter rules than global.','ex-host-mode-host,ex-host-mode,ex-host-pl'],
['CRS Exclusion per Host/Path','CRS Exclusion per Host/Path','Isi Proxy Host, Path (/ = seluruh host), Rule-ID CRS pisah koma (contoh 942100,941160), catatan alasan. Hanya rule itu yang dikecualikan di host/path tersebut.','Fill Proxy Host, Path (/ = whole host), comma-separated CRS Rule-IDs (e.g. 942100,941160), and a reason note. Only those rules are excluded on that host/path.','ex-host,ex-path,ex-rules']],
tip:['Klik rule-id di Log Ancaman untuk mengisi form exclusion otomatis. Panel panduan ini bisa disembunyikan dengan tombol ❓ Panduan / ✕.','Click a rule-id in Threat Log to auto-fill the exclusion form. Hide this guide panel with the ❓ Guide / ✕ button.']},
engines:{t:['Mesin Keamanan — cara mengisi','Security Engines — how to fill in'],
i:['Engine tambahan di luar ModSecurity/CRS, terutama CrowdSec.','Extra engines beyond ModSecurity/CRS, mainly CrowdSec.'],
items:[
['Aktifkan CrowdSec','Enable CrowdSec','Centang untuk menjalankan container CrowdSec yang sudah ada. Belum diaktifkan = tidak ada ban berbasis reputasi komunitas.','Check to start the existing CrowdSec container. Disabled means no community-reputation bans.','eng-crowdsec-enabled'],
['Mode','Mode','Detect = hanya deteksi/catatan. Block = bouncer benar-benar memblokir IP yang diban CrowdSec. Mulai dari Detect, pantau, baru Block.','Detect = detection/logging only. Block = the bouncer actually blocks CrowdSec-banned IPs. Start with Detect, monitor, then Block.','eng-crowdsec-mode'],
['Status & Muat Ulang','Status & Reload','Status menampilkan keadaan engine. Muat Ulang CrowdSec/Bouncer dipakai sesudah mengubah config CrowdSec di host.','Status shows engine state. Reload CrowdSec/Bouncer after changing CrowdSec config on the host.']],
tip:['WAF utama tetap ModSecurity + OWASP CRS; CrowdSec adalah lapisan reputasi IP tambahan, bukan pengganti.','The main WAF remains ModSecurity + OWASP CRS; CrowdSec is an extra IP-reputation layer, not a replacement.']},
threats:{t:['Log Ancaman — cara memakai','Threat Log — how to use it'],
i:['Semua serangan tercatat persisten di SQLite, lengkap dengan live view dan log audit mentah.','All attacks stored persistently in SQLite, with live view and raw audit log.'],
items:[
['Filter','Filters','Kategori, IP, Host, rentang waktu, dan cari bebas (IP/URI). Klik Terapkan; Reset mengembalikan semua waktu. Enter di kolom cari juga menerapkan.','Category, IP, Host, time range, and free search (IP/URI). Click Apply; Reset returns to all time. Enter in the search box also applies.','th-q,th-ip'],
['Severity','Severity','Kritis (RCE) > Tinggi (SQLi) > Sedang (XSS/LFI) > Rendah. Urutkan perhatian dari kritis dulu.','Critical (RCE) > High (SQLi) > Medium (XSS/LFI) > Low. Triage from critical first.'],
['Live View (SSE)','Live View (SSE)','Mulai Live menampilkan serangan realtime; bisa pause/resume dan difilter. Maks 100 baris tampil agar browser ringan.','Start Live shows attacks in real time; pause/resume and filter as needed. Max 100 rows shown to keep the browser light.'],
['Klik rule-id / Quick-block','Click rule-id / Quick-block','Klik rule-id membuka form CRS exclusion terisi otomatis. Quick-block membuat ACL blokir untuk IP penyerang.','Clicking a rule-id opens the CRS exclusion form pre-filled. Quick-block creates a block ACL for the attacker IP.'],
['Ekspor CSV/JSON','Export CSV/JSON','Mengunduh sesuai filter aktif (maks 5000 baris). Aman dari CSV formula injection.','Downloads matching the active filter (max 5000 rows). Safe from CSV formula injection.'],
['Log Audit & Rotasi','Audit Log & Rotation','Status ukuran log, arsip, retensi, heartbeat worker. Baca Log menampilkan event mentah teredaksi (token/password disamarkan). Rotasi manual bila log membengkak.','Log size, archives, retention, worker heartbeat. Read Log shows redacted raw events (tokens/passwords masked). Rotate manually if the log bloats.','log-q']],
tip:['Count ×N adalah jumlah kejadian pola yang sama; total event dan total baris pola ditampilkan terpisah agar tidak rancu.','The ×N count is occurrences of the same pattern; total events and total pattern rows are shown separately to avoid confusion.']},
ratelimit:{t:['Pembatasan Rate — cara mengisi Add Rule','Rate Limiting — how to fill in Add Rule'],
i:['Batasi laju request pada path tertentu. Tanpa rule = unlimited. Contoh utama: /login 5 req/menit per-IP untuk menahan brute-force.','Limit request rate on a path. No rule means unlimited. Main example: /login 5 req/min per-IP to stop brute force.'],
items:[
['Proxy Host','Proxy Host','Host yang dikenai rule. Rule hanya berlaku di host ini, bukan semua host.','The host this rule applies to. It does not affect other hosts.','rl-host'],
['Path Prefix','Path Prefix','Awalan path yang dibatasi. /login = halaman login saja, /api = semua endpoint API, / = seluruh host (hati-hati, bisa mengenai aset statis).','Path prefix to limit. /login = login page only, /api = all API endpoints, / = whole host (careful, static assets included).','rl-path'],
['Scope','Scope','Siapa yang dihitung: Per-IP (umum), Per-Header, Per-Cookie, Per-API-Key. Untuk login pakai Per-IP; untuk API berbayar pakai Per-API-Key agar satu pelanggan tidak mengganggu yang lain.','Who is counted: Per-IP (common), Per-Header, Per-Cookie, Per-API-Key. Use Per-IP for login; Per-API-Key for paid APIs so one customer does not affect others.','rl-scope'],
['Nama Header/Cookie & Sumber API Key','Header/Cookie name & API key source','Muncul bila scope bukan IP. Isi nama persis, contoh X-API-Key atau session_id. Sumber API Key: Header atau Query param, sesuai cara klien mengirimnya.','Shown when scope is not IP. Enter the exact name, e.g. X-API-Key or session_id. API key source: Header or Query param, matching how clients send it.','rl-keyname,rl-keysrc'],
['Rate + Per','Rate + Per','Jumlah request yang diizinkan per satuan waktu. Contoh: Rate 5, Per menit = 5 req/menit. API: Rate 100, Per detik. Terlalu kecil membuat pengguna sah kena 429/503.','Allowed requests per time unit. E.g. Rate 5, Per minute = 5 req/min. API: Rate 100, Per second. Too small makes legitimate users hit 429/503.','rl-rate,rl-unit'],
['Burst','Burst','Toleransi ledakan sesaat di atas rate. 0 = otomatis 2x rate. Burst besar membuat limit terasa longgar di awal.','Tolerance for short bursts above the rate. 0 = automatic 2x rate. A large burst makes the limit feel loose at first.','rl-burst'],
['Nodelay','Nodelay','Dicentang: request berlebih langsung ditolak. Tidak dicentang: request diantrekan/dilambatkan sampai burst habis. Untuk login, centang.','Checked: excess requests are rejected immediately. Unchecked: requests are queued/delayed until burst is exhausted. For login, check it.','rl-nodelay'],
['Contoh pengisian benar','Correct example','Login: Host app.contoh.id, Path /login, Scope Per-IP, Rate 5, Per menit, Burst 0, Nodelay centang. API: Path /api, Scope Per-API-Key, Nama X-API-Key, Rate 100, Per detik. Homepage: jangan buat rule.','Login: Host app.example.id, Path /login, Scope Per-IP, Rate 5, Per minute, Burst 0, Nodelay checked. API: Path /api, Scope Per-API-Key, Name X-API-Key, Rate 100, Per second. Homepage: do not create a rule.']],
tip:['Simpan me-reload WAF dengan nginx -t + rollback. Uji dari IP lain: request ke-6 dalam semenit ke /login harus ditolak.','Saving reloads the WAF with nginx -t + rollback. Test from another IP: the 6th request within a minute to /login must be rejected.']},
botprotect:{t:['Proteksi Bot — cara mengisi','Bot Protection — how to fill in'],
i:['Klasifikasi bot dari User-Agent: allow (resmi), block (scanner), challenge (netral).','Bot classification by User-Agent: allow (official), block (scanners), challenge (neutral).'],
items:[
['Mode Challenge','Challenge Mode','Menentukan perlakuan bot challenge-list. Mode ketat bisa mengenai crawler sah yang belum terdaftar; pantau Log Ancaman sesudah mengubah.','Decides how challenge-list bots are treated. Strict mode can hit unlisted legitimate crawlers; watch Threat Log after changing.'],
['Allow / Block / Challenge list','Allow / Block / Challenge lists','Allow = bot resmi tidak diganggu (Googlebot dll). Block = scanner/exploit tool ditolak. Challenge = bot netral diuji. Jangan masukkan bot pencari ke block.','Allow = official bots untouched (Googlebot etc). Block = scanners/exploit tools rejected. Challenge = neutral bots tested. Never put search bots in block.'],
['Tambah Kategori Custom','Add Custom Category','Kategori tujuan, Key identifier (huruf/angka/underscore, contoh bot_internal), Label tampilan, dan User-Agent pattern pisah koma. Pattern terlalu umum (mis. bot) bisa mengenai banyak klien sah.','Target category, Key identifier (letters/digits/underscore, e.g. internal_bot), display Label, and comma-separated User-Agent patterns. An overly broad pattern (e.g. bot) can hit many legitimate clients.','bot-c-key,bot-c-label,bot-c-ua']],
tip:['User-Agent mudah dipalsukan; proteksi bot adalah lapisan tambahan, bukan pengganti WAF dan rate limit.','User-Agent is easy to spoof; bot protection is an extra layer, not a replacement for WAF and rate limiting.']},
proxy:{t:['Proxy & Perutean — cara mengisi','Proxy & Routing — how to fill in'],
i:['Proxy host = domain publik diteruskan ke backend, lengkap SSL, basic auth, mTLS, jadwal, dan kesehatan upstream.','A proxy host forwards a public domain to a backend, with SSL, basic auth, mTLS, schedules, and upstream health.'],
items:[
['Domain & Upstream','Domain & Upstream','Domain contoh app.teelee.my.id. Upstream host:port backend, contoh 10.1.1.62:8080. Scheme https bila backend bicara TLS.','Domain e.g. app.teelee.my.id. Upstream is backend host:port, e.g. 10.1.1.62:8080. Use https scheme if the backend speaks TLS.'],
['Opsi host','Host options','Proteksi WAF: lewatkan ModSecurity/CRS. WebSocket untuk aplikasi realtime. Block Exploits menolak pola umum. Force SSL mengalihkan HTTP ke HTTPS. Preset Header Keamanan menambah HSTS/CSP/nosniff.','WAF Protection: pass through ModSecurity/CRS. WebSocket for realtime apps. Block Exploits rejects common patterns. Force SSL redirects HTTP to HTTPS. Security Headers Preset adds HSTS/CSP/nosniff.'],
['Upstream tambahan (load balancing)','Extra upstreams (load balancing)','Satu per baris: host:port [weight] [max_fails] [fail_timeout_detik]. Contoh: 10.1.1.63:8080 2 = bobot dua kali. Kosong = upstream tunggal.','One per line: host:port [weight] [max_fails] [fail_timeout_seconds]. E.g. 10.1.1.63:8080 2 = double weight. Empty = single upstream.'],
['Verifikasi TLS upstream & SNI','Upstream TLS verification & SNI','Aktifkan untuk scheme https agar sertifikat backend diverifikasi (anti MITM ke backend). Isi SNI bila nama sertifikat backend berbeda dari host upstream.','Enable for https scheme so the backend certificate is verified (anti-MITM to backend). Set SNI if the backend certificate name differs from the upstream host.'],
['Custom Nginx Config','Custom Nginx Config','Disisipkan dalam server block. Salah sintaks = simpan ditolak, config lama dipertahankan. Jangan duplikasi directive yang sudah dibuat form.','Inserted into the server block. A syntax error rejects the save and keeps the old config. Do not duplicate directives the form already creates.'],
['SSL: Terbitkan / Upload / Bundle','SSL: Issue / Upload / Bundle','Terbitkan = Let Encrypt otomatis (domain harus mengarah ke WAF ini). Upload ada 3 mode: (1) Cert + Private Key terpisah — tempel fullchain PEM dan private key PEM; (2) Bundle PEM satu file berisi fullchain + private key sekaligus (pilih file .pem/.crt atau tempel isinya); (3) Bundle PKCS#12 (.pfx/.p12) + password bundle. Fullchain = sertifikat domain + intermediate/chain dari CA (bukan cert domain saja) — tanpa chain sebagian klien gagal validasi. Membuat bundle PEM: cat fullchain.pem privkey.pem > bundle.pem. Membuat .pfx: openssl pkcs12 -export -out bundle.pfx -inkey privkey.pem -in fullchain.pem. Key harus cocok dengan sertifikat; SAN/kedaluwarsa yang tidak cocok ditampilkan sebagai peringatan. Password .pfx tidak disimpan.','Issue = automatic Let Encrypt (domain must point to this WAF). Upload has 3 modes: (1) Separate Cert + Private Key — paste fullchain PEM and private key PEM; (2) Single-file PEM bundle containing fullchain + private key together (pick a .pem/.crt file or paste its contents); (3) PKCS#12 bundle (.pfx/.p12) + bundle password. Fullchain = domain certificate + intermediate/chain from the CA (not the domain cert alone) — without the chain some clients fail validation. Make a PEM bundle: cat fullchain.pem privkey.pem > bundle.pem. Make a .pfx: openssl pkcs12 -export -out bundle.pfx -inkey privkey.pem -in fullchain.pem. The key must match the certificate; SAN/expiry mismatches are shown as warnings. The .pfx password is never stored.','ssl-mode,up-cert,up-key,bundle-pem-file,bundle-pem-text,bundle-pfx-file,bundle-pfx-pass'],
['Basic Auth per Host/Path','Basic Auth per Host/Path','Host, Path, Username, Password min 12 karakter (disimpan ter-hash). Cocok melindungi /admin. Pengguna akan diminta login browser.','Host, Path, Username, Password min 12 characters (stored hashed). Good for protecting /admin. Users get a browser login prompt.','ba-host,ba-path,ba-user,ba-pass'],
['mTLS per Host/Path','mTLS per Host/Path','Host harus SSL aktif. Upload CA Certificate PEM; hanya klien bersertifikat dari CA itu yang lolos. Mode menentukan wajib/opsional.','Host must have SSL active. Upload the CA Certificate PEM; only clients with certificates from that CA pass. Mode sets required/optional.','mtls-host,mtls-mode,mtls-ca'],
['Schedules (WIB)','Schedules (WIB)','Nama, Host (* = semua), Jenis (Mode WAF/ACL/TV), nilai saat jendela aktif, Hari 1=Senin..7=Minggu pisah koma, Mulai-Selesai (boleh lewat tengah malam 22:00-06:00).','Name, Host (* = all), Kind (WAF mode/ACL/TV), value during the window, Days 1=Mon..7=Sun comma-separated, Start-End (may cross midnight 22:00-06:00).','sch-host,sch-kind,sch-days,sch-start,sch-end'],
['Kesehatan Upstream','Upstream Health','Riwayat latency/loss hasil probe. Probe Sekarang menguji saat ini juga. Loss tinggi + latency naik = masalah backend/jaringan, bukan WAF.','Probe latency/loss history. Probe Now tests immediately. High loss + rising latency means backend/network trouble, not the WAF.']],
tip:['Stream TCP/UDP ada di menu Stream. TV Portal diatur mode-nya lewat schedule jenis TV dan env TS_TV_MODE di host.','TCP/UDP streams live in the Streams menu. TV Portal mode is set via TV schedules and the TS_TV_MODE env on the host.']},
streams:{t:['Stream — cara mengisi','Streams — how to fill in'],
i:['Proxy Layer-4 TCP/UDP tanpa WAF: port publik diteruskan ke upstream.','Layer-4 TCP/UDP proxy without WAF: a public port forwarded to an upstream.'],
items:[
['Nama & Listen Port','Name & Listen Port','Nama bebas yang jelas, contoh dns-udp. Listen Port adalah port publik di host ini; jangan bentrok dengan 80/443/8181.','A clear free name, e.g. dns-udp. Listen Port is the public port on this host; do not clash with 80/443/8181.'],
['Protokol','Protocol','TCP untuk layanan koneksi (SSH, database, MQTT), UDP untuk DNS/game/VoIP. Salah pilih = layanan tidak menjawab.','TCP for connection services (SSH, database, MQTT), UDP for DNS/games/VoIP. Wrong choice means the service never answers.'],
['Upstream Host & Port','Upstream Host & Port','Alamat backend tujuan. Pastikan backend mengizinkan koneksi dari host WAF ini (firewall/ACL backend).','Destination backend address. Make sure the backend accepts connections from this WAF host (backend firewall/ACL).'],
['Aktif','Active','Nonaktifkan untuk mematikan stream tanpa menghapus definisinya.','Deactivate to stop a stream without deleting its definition.']],
tip:['Stream tidak melewati ModSecurity; lindungi backend dengan ACL alias/firewall dan autentikasi layanan itu sendiri.','Streams bypass ModSecurity; protect the backend with alias ACLs/firewall and the service own authentication.']},
ai:{t:['AI & Otomasi — cara mengisi','AI & Automation — how to fill in'],
i:['Provider AI untuk Log Intelligence dan webhook n8n untuk alert rules.','AI provider for Log Intelligence and n8n webhook for alert rules.'],
items:[
['Provider & Model','Provider & Model','Pilih provider lalu nama model persis seperti di provider. Endpoint hanya untuk Ollama/Custom (URL server sendiri).','Pick the provider, then the exact model name as in that provider. Endpoint is only for Ollama/Custom (your own server URL).','ai-provider,ai-model,ai-endpoint'],
['API Key','API Key','Kunci dari provider; disimpan di server, tidak ditampilkan ulang. Kosongkan saat edit bila tidak ingin mengganti.','Key from the provider; stored on the server, never shown again. Leave empty when editing to keep the current one.','ai-key'],
['Aktifkan Log Intelligence','Enable Log Intelligence','Mengizinkan ringkasan/analisa log oleh AI. Data sensitif diredaksi sebelum dikirim keluar.','Allows AI log summarization/analysis. Sensitive data is redacted before anything is sent out.','ai-enabled'],
['Uji Koneksi','Test Connection','Selalu uji sebelum simpan; gagal biasanya API key salah, model tidak ada, atau endpoint tidak terjangkau.','Always test before saving; failures usually mean a wrong API key, missing model, or unreachable endpoint.'],
['n8n Webhook URL','n8n Webhook URL','URL webhook workflow n8n penerima alert. Gunakan URL rahasia/bertoken dan HTTPS.','Webhook URL of the n8n workflow receiving alerts. Use a secret/tokenized HTTPS URL.']],
tip:['Tanpa provider aktif, dashboard dan alert Telegram tetap berjalan normal; AI hanya lapisan analisa tambahan.','Without an active provider, the dashboard and Telegram alerts still work normally; AI is only an extra analysis layer.']},
integ:{t:['Integrasi & Monitoring — cara mengisi','Integrations & Monitoring — how to fill in'],
i:['LibreNMS, Telegram alert, keamanan akun admin, dan Wazuh.','LibreNMS, Telegram alerts, admin account security, and Wazuh.'],
items:[
['LibreNMS: URL & Token','LibreNMS: URL & Token','URL server LibreNMS dan X-Auth-Token dari menu API LibreNMS. Uji Koneksi dulu, baru Simpan.','LibreNMS server URL and the X-Auth-Token from the LibreNMS API menu. Test Connection first, then Save.','ln-url,ln-token'],
['Telegram: Bot Token & Chat ID','Telegram: Bot Token & Chat ID','Bot Token dari BotFather. Chat ID tujuan: ID pribadi atau grup (grup biasanya negatif). Bot harus sudah di-start/diundang ke grup.','Bot Token from BotFather. Destination Chat ID: personal ID or group (groups are usually negative). The bot must be started/invited to the group first.'],
['Alert serangan Telegram','Telegram attack alerts','Centang untuk alert otomatis dari worker (tanpa membuka dashboard). Ambang default 5 serangan/IP; RCE/SQLi lebih cepat (2x/10 menit). Cooldown mencegah spam IP+kategori yang sama.','Check for automatic worker alerts (no dashboard needed). Default threshold 5 attacks/IP; RCE/SQLi faster (2x/10 min). Cooldown prevents spam from the same IP+category.'],
['Kirim password setup ke Telegram','Send setup password to Telegram','Hanya relevan saat setup awal. Matikan sesudah admin terbentuk agar password tidak beredar di chat.','Only relevant during initial setup. Turn it off once the admin exists so passwords do not circulate in chat.'],
['Ganti Password','Change Password','Password saat ini + password baru min 12 karakter. Sesi login lain dicabut. Lupa password: reset dari host dengan perintah reset-admin yang tertulis di panel.','Current password + new password min 12 characters. Other sessions are revoked. Forgot it: reset from the host with the reset-admin command shown in the panel.','pw-current,pw-new'],
['Wazuh SIEM','Wazuh SIEM','Belum aktif; panel ini penanda integrasi menyusul.','Not active yet; this panel marks a coming integration.']],
tip:['Alert Telegram tidak memuat query string mentah dan dibatasi global 20/10 menit lalu diringkas, agar tidak banjir saat serangan terdistribusi.','Telegram alerts carry no raw query strings and are globally capped at 20/10 minutes then summarized, to avoid flooding during distributed attacks.']}
};
let helpPage='dash';
function helpLang(){return (typeof curLang!=='undefined'&&curLang==='en')?1:0;}
function renderHelp(p){
  helpPage=HELP[p]?p:'dash';
  const h=HELP[helpPage],L=helpLang();
  const el=document.getElementById('help-body');if(!el)return;
  document.getElementById('help-title').textContent='❓ '+(L?'Guide':'Panduan')+' — '+h.t[L];
  let s='<p class="help-intro">'+esc(h.i[L])+'</p>';
  h.items.forEach(it=>{
    s+='<div class="help-item" data-f="'+esc(it[4]||'')+'"><b>'+esc(it[L])+'</b><p>'+esc(it[2+L])+'</p></div>';
  });
  s+='<div class="help-tip">💡 '+esc(h.tip[L])+'</div>';
  el.innerHTML=s;el.scrollTop=0;
}
function applyHelpPref(open){
  document.body.classList.toggle('help-open',open);
  document.body.classList.toggle('help-hidden',!open);
  const b=document.getElementById('help-btn');
  if(b)b.textContent='❓ '+(helpLang()?'Guide':'Panduan');
}
function toggleHelp(){
  const open=!document.body.classList.contains('help-open');
  applyHelpPref(open);
  try{localStorage.setItem('ts_help',open?'open':'hidden');}catch(_e){}
}
function initHelp(){
  let pref=null;try{pref=localStorage.getItem('ts_help');}catch(_e){}
  const open=pref?pref==='open':window.innerWidth>1000;
  applyHelpPref(open);
  renderHelp('dash');
  document.addEventListener('focusin',e=>{
    const id=e.target&&e.target.id;if(!id)return;
    document.querySelectorAll('#help-body .help-item').forEach(it=>{
      const f=(it.dataset.f||'').split(',').filter(Boolean);
      const hit=f.includes(id);
      it.classList.toggle('hl',hit);
      if(hit&&document.body.classList.contains('help-open'))it.scrollIntoView({block:'nearest',behavior:'smooth'});
    });
  });
}
initHelp();
applyLang();

/* Pengganti handler inline majemuk (CSP) */
function threatFirst(){threatPage=0;loadThreats();}
function __tsHide(id){document.getElementById(id).style.display='none';}
function __tsClear(id){document.getElementById(id).innerHTML='';}
