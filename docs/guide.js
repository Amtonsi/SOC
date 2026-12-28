(() => {
  const el=id=>document.getElementById(id)
  const root=document.documentElement
  const theme=el('theme')
  const menu=el('toggle')
  const setMenu=visible=>{
    menu.setAttribute('aria-expanded',String(visible))
    document.body.classList.toggle('with-nav',visible)
  }
  menu.onclick=()=>setMenu(!document.body.classList.contains('with-nav'))
  document.addEventListener('keydown',e=>{if (e.key==='Escape')setMenu(false)})
  document.addEventListener('click',e=>{
    if(e.target.closest('a') || !e.target.closest('header,aside'))setMenu(false)
  })
  el('print').onclick=()=>window.print()
  theme.onclick=()=>{
    const night=root.dataset.mode!=='night'
    root.dataset.mode=night?'night':'day'
    theme.setAttribute('aria-pressed',String(night))
    theme.textContent=night?'Светлая тема':'Тёмная тема'
  }
  const toc=[...document.querySelectorAll('nav a')]
  const sections=toc.map(a=>document.querySelector(a.getAttribute('href')))
  const active=i=>toc.forEach((a,j)=>{
    if(j===i)a.setAttribute('aria-current','location')
    else a.removeAttribute('aria-current')
  })
  let pending=false
  function track(){
    if(pending)return
    pending=true
    requestAnimationFrame(()=>{
      let last=0
      sections.forEach((s,i)=>{if(s.getBoundingClientRect().top<=120)last=i})
      active(last)
      pending=false
    })
  }
  addEventListener('scroll',track,{passive:true})
  track()
  const files=[...document.querySelectorAll('.listing details')]
  const search=el('file-filter')
  function filter(){
    const q=search.value.trim().toLowerCase()
    let count=0
    for(const file of files){
      const show=!q || file.dataset.path.toLowerCase().includes(q) ||
        (q.length>=3 && file.textContent.toLowerCase().includes(q))
      file.hidden=!show
      count+=Number(show)
    }
    el('match-count').textContent=count+' из '+files.length
  }
  search.addEventListener('input',filter)
  filter()
  el('collapse').onclick=()=>files.forEach(file=>{file.open=false})
  function reveal(){
    const target=el(location.hash.slice(1))
    if(!target || !target.matches('.listing details'))return
    if(target.hidden){search.value='';filter()}
    target.open=true
    target.scrollIntoView({block:'start'})
  }
  addEventListener('hashchange',reveal)
  reveal()
})()
