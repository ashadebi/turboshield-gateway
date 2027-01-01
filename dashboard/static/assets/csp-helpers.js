/* TurboShield CSP helpers — delegasi event + gaya dinamis via CSSOM.
   Menggantikan onclick/onchange/style inline supaya CSP bisa
   script-src 'self'; style-src 'self' tanpa 'unsafe-inline'.
   Handler: data-ts-click="namaFungsi" (+ data-ts-arg="string" |
   data-ts-arg-num="123" | data-ts-arg-this | data-ts-arg-value),
   data-ts-change sama, data-ts-prevent="1" untuk preventDefault.
   Fungsi dicari di window (deklarasi function klasik halaman).
   Gaya dinamis template: data-ts-style="..." diterapkan via CSSOM
   (el.style.cssText) — diizinkan CSP ketat, beda dengan atribut
   style= di markup yang diblokir style-src-attr. */
(function(){
  function applyStyle(el){
    var v=el.getAttribute('data-ts-style');
    if(v!==null){ el.removeAttribute('data-ts-style'); el.style.cssText=v; }
  }
  function scan(root){
    if(root.nodeType!==1) return;
    if(root.hasAttribute && root.hasAttribute('data-ts-style')) applyStyle(root);
    var list=root.querySelectorAll ? root.querySelectorAll('[data-ts-style]') : [];
    for(var i=0;i<list.length;i++) applyStyle(list[i]);
  }
  var obs=new MutationObserver(function(muts){
    for(var i=0;i<muts.length;i++){
      var added=muts[i].addedNodes;
      for(var j=0;j<added.length;j++) scan(added[j]);
    }
  });
  obs.observe(document.documentElement,{childList:true,subtree:true});
  document.addEventListener('DOMContentLoaded',function(){ scan(document.body); });

  function dispatch(ev, attr){
    var el=ev.target.closest ? ev.target.closest('['+attr+']') : null;
    if(!el) return;
    if(el.getAttribute('data-ts-prevent')==='1') ev.preventDefault();
    var name=el.getAttribute(attr);
    var fn=window[name];
    if(typeof fn!=='function') return;
    if(el.hasAttribute('data-ts-arg-num')) fn.call(el, Number(el.getAttribute('data-ts-arg-num')));
    else if(el.hasAttribute('data-ts-arg-this')) fn.call(el, el);
    else if(el.hasAttribute('data-ts-arg-value')) fn.call(el, el.value);
    else if(el.hasAttribute('data-ts-arg')) fn.call(el, el.getAttribute('data-ts-arg'));
    else fn.call(el);
  }
  document.addEventListener('click',function(ev){ dispatch(ev,'data-ts-click'); });
  document.addEventListener('change',function(ev){ dispatch(ev,'data-ts-change'); });
})();
