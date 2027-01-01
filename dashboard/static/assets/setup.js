
const TR={
  't-sub':{id:'Penyiapan Awal — Akun Administrator',en:'Initial Setup — Administrator Account'},
  't-step':{id:'👋 Selamat datang! Ini pertama kali sistem dijalankan. Masukkan <b>email admin</b>. Password kuat akan <b>dibuatkan otomatis</b> dan ditampilkan sekali.',en:'👋 Welcome! This is the first run. Enter the <b>admin email</b>. A strong password will be <b>auto-generated</b> and shown once.'},
  't-lbl-email':{id:'Email Administrator',en:'Administrator Email'},
  't-btn':{id:'🚀 Buat Akun & Generate Password',en:'🚀 Create Account & Generate Password'},
  't-done-h':{id:'Akun Admin Dibuat',en:'Admin Account Created'},
  't-done-sub':{id:'Simpan kredensial ini baik-baik',en:'Keep these credentials safe'},
  't-pw-lbl':{id:'Password (generated)',en:'Password (generated)'},
  't-warn':{id:'⚠️ Password ini hanya ditampilkan SEKARANG. Password juga dikirim ke Telegram admin. Salin & simpan sebelum lanjut.',en:'⚠️ This password is shown ONLY NOW. It is also sent to the admin Telegram. Copy & save it before continuing.'},
  't-next':{id:'➡️ Lanjut ke Halaman Login',en:'➡️ Continue to Login'}
};
function tr(l){localStorage.setItem('ts_lang',l);document.getElementById('lang').value=l;
  for(const id in TR){const e=document.getElementById(id);if(e)e.innerHTML=TR[id][l];}}
tr(localStorage.getItem('ts_lang')||'id');
// P0.3: token CSRF double-submit — dibaca dari cookie ts_csrf (di-set server).
function getCookie(n){const m=document.cookie.match(new RegExp('(?:^|; )'+n+'=([^;]*)'));return m?decodeURIComponent(m[1]):'';}
async function doSetup(){
  const email=document.getElementById('email').value.trim();
  const err=document.getElementById('err'); err.textContent='';
  if(!email.includes('@')){err.textContent=localStorage.getItem('ts_lang')==='en'?'Enter a valid email.':'Masukkan email yang valid.';return;}
  const b=new URLSearchParams({email});
  try{
    const r=await fetch('/api/setup',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded','X-CSRF-Token':getCookie('ts_csrf')},body:b});
    const j=await r.json();
    if(!r.ok){err.textContent=j.detail||(localStorage.getItem('ts_lang')==='en'?'Setup failed.':'Gagal setup.');return;}
    document.getElementById('d-email').textContent=j.email;
    document.getElementById('d-pw').textContent=j.password;
    document.getElementById('form-view').style.display='none';
    document.getElementById('done-view').style.display='block';
  }catch(e){err.textContent=(localStorage.getItem('ts_lang')==='en'?'Network error: ':'Error jaringan: ')+e.message;}
}
document.getElementById('email').addEventListener('keydown',e=>{if(e.key==='Enter')doSetup();});
