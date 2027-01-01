
const TR={'t-sub':{id:'Masuk ke Panel Administrasi',en:'Sign in to Admin Panel'},
  't-email':{id:'Email',en:'Email'},'t-pw':{id:'Password',en:'Password'},'t-btn':{id:'🔐 Masuk',en:'🔐 Sign In'}};
function tr(l){localStorage.setItem('ts_lang',l);document.getElementById('lang').value=l;
  for(const id in TR){const e=document.getElementById(id);if(e)e.textContent=TR[id][l];}}
tr(localStorage.getItem('ts_lang')||'id');
// P0.3: token CSRF double-submit — dibaca dari cookie ts_csrf (di-set server).
function getCookie(n){const m=document.cookie.match(new RegExp('(?:^|; )'+n+'=([^;]*)'));return m?decodeURIComponent(m[1]):'';}
async function doLogin(){
  const email=document.getElementById('email').value.trim();
  const password=document.getElementById('password').value;
  const err=document.getElementById('err'); err.textContent='';
  const b=new URLSearchParams({email,password});
  try{
    const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded','X-CSRF-Token':getCookie('ts_csrf')},body:b});
    const j=await r.json();
    if(!r.ok){err.textContent=j.detail||(localStorage.getItem('ts_lang')==='en'?'Login failed.':'Login gagal.');return;}
    location.href='/';
  }catch(e){err.textContent=(localStorage.getItem('ts_lang')==='en'?'Network error: ':'Error jaringan: ')+e.message;}
}
document.getElementById('password').addEventListener('keydown',e=>{if(e.key==='Enter')doLogin();});
