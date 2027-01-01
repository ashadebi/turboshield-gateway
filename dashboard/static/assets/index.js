
(function(){
  // Shell bootstrap: frontend statis terpisah dari backend API.
  // Tanya backend keadaan awal, lalu arahkan ke halaman statis yang tepat.
  function go(){
    document.getElementById('err').style.display='none';
    document.getElementById('loading').style.display='block';
    fetch('/api/bootstrap',{headers:{'Accept':'application/json'}})
      .then(function(r){ if(!r.ok) throw new Error('http '+r.status); return r.json(); })
      .then(function(j){
        if(location.hostname==='tv.teelee.my.id'){ location.replace('/tv.html'); return; }
        if(j.setup_required){ location.replace('/setup.html'); return; }
        if(j.authenticated){ location.replace('/dashboard.html'); return; }
        location.replace('/login.html');
      })
      .catch(function(){
        document.getElementById('loading').style.display='none';
        document.getElementById('err').style.display='block';
      });
  }
  document.getElementById('retry').addEventListener('click',go);
  go();
})();
