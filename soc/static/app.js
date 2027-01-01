import {$,esc,n,icon,button,sections,groups,roles,names,statuses,qualities,priorities,opts,badge,prio,table,empty,item,labels,text,list,code,panel} from './common.js'
import {render,labelsTime,eventsTable} from './views.js'
import {arrival,deviceCard,historyPanel,notices,registration} from './devices.js'
import {createAdvisor} from './advisor.js'

let me=null, inventory=[], views=[], page=null, filters={section:'overview'}, loadId=0, timer=null
let dark=localStorage.getItem('soc-theme')==='dark' || (!localStorage.getItem('soc-theme') && matchMedia('(prefers-color-scheme: dark)').matches)
const shell=$('#shell'),drawer=$('#drawer'),modal=$('#modal')
const advisor=createAdvisor($('#advisor'),api)
const sessionChange=window.BroadcastChannel?new BroadcastChannel('soc-session'):null
if(sessionChange)sessionChange.onmessage=advisor.close
window.addEventListener('pagehide',advisor.close)
const allowed=new Set(['section','site','object','zone','segment','asset','hours','start','end','priority','status','source','kind','q','synthetic','clock','quality','offset','rule','limit'])
const dates=(v,mode='full')=>labelsTime(v,me.timezone,mode)
const scoped=['site','object','zone','segment','asset','hours','start','end','synthetic','clock']
const descriptor={'hours':'Период','site':'Площадка','object':'Объект','zone':'Зона','segment':'Сегмент','asset':'Актив','source':'Источник',q:'Поиск',kind:'Событие',priority:'Приоритет',status:'Статус',quality:'Качество',rule:'Правило',synthetic:'Тест',clock:'Время'}
const periods={1:'Последний час',6:'Последние 6 часов',24:'Последние 24 часа',72:'Последние 3 дня',168:'Последние 7 дней',720:'Последние 30 дней',2160:'Последние 90 дней'}
const close=()=>{advisor.close();modal.close();drawer.close()}
const clean=values=>Object.fromEntries(Object.entries(values).filter(([k,v])=>allowed.has(k)&&v!==''&&v!=null&&v!==false&&v!==0&&v!=='false'&&!(k==='clock'&&v==='event')))
const qs=(values=filters)=>new URLSearchParams(clean(values)).toString()
const getForm=form=>Object.fromEntries(new FormData(form))
const clock=()=>`<span class="live">${icon('time',15)}${page?dates(page.asof,'time'):'—'} · ${esc(me.timezone)}</span>`
const assetName=a=>a?.netbios&&a.netbios!==a.name?a.netbios+' · '+a.name:a?.name
const readAsset=id=>assetName(inventory.find(x=>x.id===id))||id
function notify(message){
 const el=$('#toast')
 clearTimeout(timer)
 el.hidden=false;el.textContent=message
 timer=setTimeout(()=>el.hidden=true,4400)
}
function error(err){
 const target=modal.open?$('#modal .error'):drawer.open?$('#drawer .error'):null
 if(target)target.textContent=err.message
 else notify(err.message)
}
async function api(path,method='GET',body,signal){
 const headers={}
 if(me&&method!=='GET')headers['X-CSRF-Token']=me.csrf
 if(body)headers['Content-Type']='application/json'
 const r=await fetch(path,{method,credentials:'same-origin',headers,body:body?JSON.stringify(body):undefined,
   ...(signal?{signal,cache:'no-store',redirect:'error'}:{})})
 const result=await r.json().catch(()=>({}))
 if(signal?.aborted)throw new DOMException('Запрос отменён','AbortError')
 if(!r.ok){
   if(r.status===401&&path!=='/api/login')showLogin()
   throw Object.assign(new Error(r.status===429?'Слишком много попыток. Повторите позже.':result?.detail||'Ошибка сервера '+r.status),{status:r.status})
 }
 return result
}
function showLogin(){
 const hadSession=Boolean(me)
 if(hadSession)sessionChange?.postMessage('changed')
 me=null;page=null;inventory=[];views=[];loadId++
 close()
 shell.hidden=true
 for(const id of ['content','drawer','modal','filters','titlebar','header','rail','footer','issue','toast']){
    $('#'+id).replaceChildren()
 }
 $('#issue').hidden=true;$('#toast').hidden=true
 shell.classList.remove('menu-open')
 document.title='SOC · Центр мониторинга'
 if(location.hash&&hadSession)history.replaceState(null,'',location.pathname)
 $('#login').hidden=false
 $('#auth').reset()
 $('#auth-error').textContent=''
 $('#auth input').focus()
}
function theme(){
 document.documentElement.dataset.theme=dark?'dark':'light'
 const b=$('[data-action="theme"]')
 if(b){b.innerHTML=icon(dark?'sun':'moon');b.title=b.ariaLabel=dark?'Светлая тема':'Тёмная тема'}
}
async function options(){
 const info=await api('/api/options')
 inventory=info.assets;views=info.views
}
function header(){
 $('#rail').innerHTML=`<a class="brand" href="#section=overview" data-action="goto" data-value="overview"><img src="/static/mark.svg" width="35" height="35" alt=""><span>SOC</span></a>
 <nav>${Object.entries(sections).map(([id,[title,ic]])=>`${groups[id]?'<h3>'+groups[id]+'</h3>':''}
 <a href="#section=${id}" data-action="goto" data-value="${id}" class="navlink">${icon(ic)}<span>${title}</span></a>`).join('')}</nav>
 ${me.native?`<div class="native"><a href="/wazuh/app/dashboards#/view/soc-overview" data-wazuh rel="noopener" target="_blank">Wazuh Dashboard${icon('up',15)}</a><a href="/zabbix/index_http.php" rel="noopener" target="_blank">Zabbix Web${icon('up',15)}</a></div>`:''}
 <button class="identity" data-action="account"><strong>${esc(me.user.substring(0,2).toUpperCase())}</strong><span>${esc(me.user)}<small>${esc(roles[me.role])}</small></span>${icon('settings')}</button>`
 $('#header').innerHTML=`${button('menu','','menu','plain menu-button','','Меню')}
   <form id="search" role="search">${icon('search',19)}<input name="q" type="search" placeholder="Поиск по событиям, активам, инцидентам" aria-label="Глобальный поиск" maxlength="150" autocomplete="off"><kbd>/</kbd></form>
   <div class="right">
   <button type="button" data-action="advisor" class="advisor-link" aria-label="ИИ-помощник" aria-haspopup="dialog" aria-controls="advisor">${icon('advisor',19)}<span>ИИ<span>-помощник</span></span></button>
   ${button('views','Представления','view','plain with-text','','Сохранённые представления')}
   ${button('device-changes','','bell','plain header-changes','','Изменения устройств')}
   ${button('theme','','moon','plain','','Сменить тему')}
   ${me.native?button('admin','','settings','plain','','Управление'):''}
   ${button('account',me.user.slice(0,2).toUpperCase(),'','avatar','','Профиль')}</div>`
 theme()
}
async function start(profile){
 advisor.close()
 me=profile
 try{
   await options()
   header();$('#login').hidden=true;shell.hidden=false
   await route()
 }catch(e){showLogin();$('#auth-error').textContent=e.message}
}
function resetScope(patch={}){
 const seed=Object.fromEntries(scoped.map(k=>[k,filters[k]]))
 return clean({...seed,...patch})
}
function navigate(changes,reset=false){
 const next=clean({...(!reset?filters:resetScope()),offset:0,...changes})
 if(!Object.hasOwn(sections,next.section))next.section='overview'
 close()
 shell.classList.remove('menu-open')
 if(location.hash.slice(1)===qs(next))return route()
 location.hash=qs(next)
}
function route(){
 const selected=Object.fromEntries(new URLSearchParams(location.hash.slice(1)))
 filters=clean(selected)
 if(!Object.hasOwn(sections,filters.section))filters.section='overview'
 if(!me)return
 close()
 shell.classList.remove('menu-open')
 document.title=filters.section==='overview'?'Обзор SOC':sections[filters.section][0]+' · SOC'
 const dash=$('[data-wazuh]')
 if(dash)dash.href='/wazuh/app/dashboards#/view/soc-'+filters.section
 document.querySelectorAll('.navlink').forEach(a=>{
   if(a.dataset.value===filters.section)a.setAttribute('aria-current','page')
   else a.removeAttribute('aria-current')
   a.href='#'+qs(resetScope({section:a.dataset.value}))
 })
 $('#search input').value=filters.q||''
 window.scrollTo(0,0)
 page=null
 drawFilters()
 return load()
}
function drawFilters(){
 const f=filters,s=f.section
 const select=(key,label,dict,placeholder)=>`<label class="pick"><span>${label}</span><select name="${key}" data-change="filter" aria-label="${label}">${opts(dict,f[key],placeholder)}</select>${icon('down',15)}</label>`
 const matching=inventory.filter(a=>(!f.site||a.site===f.site)&&(!f.zone||a.zone===f.zone)&&(!f.object||a.object===f.object))
 const segments=Object.fromEntries(matching.map(a=>[a.segment,a.segment]))
 const assets=Object.fromEntries(matching.filter(a=>!f.segment||a.segment===f.segment).map(a=>[a.id,assetName(a)]))
 const label=f.start||f.end?'Выбранный период':periods[f.hours||24]||f.hours+' ч'
 const tags=Object.entries(f).filter(([k])=>['object','source','status','priority','rule','quality','clock','q','kind','synthetic'].includes(k))
 $('#titlebar').innerHTML=`<div><div class="crumb">${groups.overview} <span>/</span> ${sections[s][0]}</div><h1>${sections[s][0]}</h1><span id="updated">${clock()}</span></div><div class="row">${button('time',label,'time','tool','',label)}
    ${button('refresh','','refresh','tool icononly','','Обновить')+button('export','Экспорт','download','primary','','Экспорт отчёта')}</div>`
 $('#filters').innerHTML=`<div class="selector">
   ${select('site','Площадка',Object.fromEntries(Object.entries(me.sites).map(([id,v])=>[id,v.label])),'Все площадки')}
   ${select('zone','Зона',me.role==='ot'?{OT:'OT'}:{IT:'IT',DMZ:'DMZ',OT:'OT'},'Все зоны')}
   ${select('segment','Сегмент',segments,'Все сегменты')}
   ${select('asset','Актив',assets,'Все активы')}
   ${button('more','Фильтры','filter','tool','','Условия выборки')}
   ${button('save','','view','tool icononly','','Сохранить представление')}
   ${button('clear','Сбросить','close','plain icononly reset-action','','Сбросить фильтры')}
   </div>${tags.length?'<div class="tags">'+tags.map(([k,v])=>button('clear-field',descriptor[k]+' · '+(k==='synthetic'?'да':k==='clock'?'по приёму':k==='status'?(statuses[v]||'Открытые'):k==='source'?(names[v]||v):k==='quality'?(qualities[v]||v):v),'close','tag reverse',k)).join('')+'</div>':''}`
}
async function load(silent=false){
 const id=++loadId
 const content=$('#content')
 if(!silent){
    content.setAttribute('aria-busy','true')
    if(!page)content.innerHTML='<div class="skeleton"><span></span><span></span><span></span><span></span></div>'
 }
 try{
    const d=await api('/api/dashboard?'+qs())
    if(id!==loadId||!me)return
    const changed=page&&d.device_changes?.latest!==page.device_changes?.latest
    // A closed dialog restores focus to its opener. Keep keyboard navigation working when a device arrives.
    const blocked=()=>modal.open||drawer.open||advisor.visible||$('#filters').contains(document.activeElement)||
      (content.contains(document.activeElement)&&!(changed&&document.activeElement.matches('button[data-action]')))
    if(silent&&blocked())return
    if(changed){
      await options()
      if(id!==loadId||!me||(silent&&blocked()))return
      drawFilters()
    }
    const active=silent&&content.contains(document.activeElement)?document.activeElement:null
    const scroll=active?.closest('.tablebox')?.scrollLeft
    page=d
    deviceCount(d.device_changes)
    content.innerHTML=render(d,me)
    if(active){
      const next=Array.from(content.querySelectorAll('button[data-action]')).find(el=>
        el.dataset.action===active.dataset.action&&el.dataset.value===active.dataset.value&&el.className===active.className)
      if(next){
        next.focus({preventScroll:true})
        const box=next.closest('.tablebox')
        if(box&&scroll!=null)box.scrollLeft=scroll
      }
    }
    $('#issue').hidden=true
    $('#updated').innerHTML=clock()
    $('#footer').innerHTML=`<span>SOC · v${esc(me.version)}</span><span>${dates(d.start)} — ${dates(d.end)} · ${esc(me.timezone)}</span>`
 }catch(e){
    if(id!==loadId||!me)return
    $('#issue').hidden=false;$('#issue').textContent=e.message+(page?' · Отображается предыдущая выборка':'')
    if(!page)content.innerHTML=button('clear','Сбросить параметры','refresh','tool')
 }finally{if(id===loadId)content.removeAttribute('aria-busy')}
}
function display(el,title,body){
 advisor.close()
 const id=el.id
 el.innerHTML=`<div class="dialoghead"><h2 id="${id}-heading">${esc(title)}</h2>${button('close','','close','plain',id,'Закрыть')}</div><div class="inside"><div class="error" role="alert"></div>${body}</div>`
 if(!el.open)el.showModal()
 el.scrollTop=0
}
const popup=(title,body)=>display(modal,title,body)
const detail=(title,body)=>display(drawer,title,body)
const submit=(label='Применить')=>`<button type="submit" class="primary">${esc(label)}</button>`
const field=(key,label,initial='',type='text',attrs='')=>`<label>${esc(label)}<input type="${type}" name="${key}" value="${esc(initial)}" ${attrs}></label>`
const choose=(key,label,values,initial,placeholder)=>`<label>${esc(label)}<select name="${key}">${opts(values,initial,placeholder)}</select></label>`
const passInput=(name,label)=>field(name,label,'','password','required minlength="14" maxlength="128" autocomplete="new-password"')
const pickList=rows=>'<div class="choices">'+rows.join('')+'</div>'
function more(){
 const f=filters
 const objects=new Set(inventory.filter(a=>a.object&&(!f.site||a.site===f.site)&&(!f.zone||f.zone===a.zone)).map(a=>a.object))
 if(f.object)objects.add(f.object)
 popup('Условия выборки',`<form id="criteria">
   ${choose('object','Объект',Object.fromEntries([...objects].sort((a,b)=>a.localeCompare(b,'ru')).map(v=>[v,v])),f.object,'Все объекты')}
   ${choose('source','Источник',Object.fromEntries([...me.sources,'soc','agent'].map(k=>[k,names[k]||k])),f.source,'Все источники')}
   ${choose('priority','Приоритет',Object.fromEntries(priorities.slice(1).map((s,i)=>[i+1,'P'+(i+1)+' · '+s])),f.priority,'Все приоритеты')}
   ${choose('status','Статус инцидента',{open:'Все открытые',...statuses},f.status,'Все статусы')}
   ${choose('quality','Качество сведений',Object.fromEntries(['ok','partial','receipt_time','gap','unknown','future','delayed'].map(k=>[k,qualities[k]])),f.quality,'Любое')}
   ${field('kind','Тип события',f.kind||'','text','list="eventslist" maxlength="96"')}<datalist id="eventslist">${(page?.kinds||[]).map(v=>'<option value="'+esc(v.kind)+'"></option>').join('')}</datalist>
   ${field('rule','ID правила',f.rule||'','text','maxlength="96"')}
   ${choose('clock','Фильтровать события по времени',{event:'События',receipt:'Приёма'},f.clock||'event')}
   <label class="checkbox"><input type="checkbox" name="synthetic" ${f.synthetic?'checked':''}> Только синтетические данные</label>${submit()}</form>`)
}
const exportLinks=(what,action='download')=>'<div class="row wrap">'+['csv','html','pdf'].map(fmt=>button(action,fmt.toUpperCase(),'download','tool',what+'/'+fmt)).join('')+'</div>'
function exportsMenu(state=false){
 let key=state?'state':filters.section==='incidents'?'incident':filters.section==='assets'?'asset':'event'
 popup('Экспорт отчёта',`<p>${state?'Последнее известное состояние активов во всей выборке.':key==='incident'?'Инциденты за выбранный период.':key==='asset'?'Текущее состояние реестра.':'События за выбранный период.'}</p>${exportLinks(key)}<p class="caption">Права доступа и фильтры учитываются при выгрузке. Предельный размер журнала — 5000 строк.</p>`)
}
async function download(path){
 const r=await fetch(path,{credentials:'same-origin'})
 if(!r.ok){if(r.status===401)showLogin();throw Error((await r.json().catch(()=>({}))).detail||'Ошибка формирования отчёта')}
 const blob=await r.blob()
 const a=document.createElement('a')
 a.href=URL.createObjectURL(blob)
 a.download=r.headers.get('Content-Disposition')?.match(/filename="([^"]+)"/)?.[1]||'soc-report'
 document.body.append(a);a.click();a.remove()
 setTimeout(()=>URL.revokeObjectURL(a.href),10000)
 if(modal.open)modal.close()
 notify('Отчёт сформирован')
}
function period(){
 const local=value=>{const d=new Date(value);return new Date(d-d.getTimezoneOffset()*60000).toISOString().slice(0,16)}
 popup('Период наблюдения',pickList(Object.entries(periods).map(([k,v])=>button('hours',v,'time','plain',k)))+
 `<form id="range"><h3>Точные границы</h3><p>Время браузера · ${esc(Intl.DateTimeFormat().resolvedOptions().timeZone)}</p>
 ${field('start','От',local(filters.start||page?.start||Date.now()-86400000),'datetime-local','required')}
 ${field('end','До, не включая',local(filters.end||page?.end||Date.now()),'datetime-local','required')}${submit()}</form>`)
}
async function globalFind(q){
 if(!q)return navigate({q:''})
 const f=resetScope({section:'overview',q,limit:10})
 const d=await api('/api/dashboard?'+qs(f))
 const results=[['Активы',d.assets,'asset'],['Инциденты',d.incidents,'incident'],['События',d.events,'event']]
 const output=results.map(([label,rows,type])=>rows.length?'<h3>'+label+'</h3>'+pickList(rows.map(v=>button(type,(assetName(v)||v.title)+' · '+(v.asset||v.id),'next','plain reverse',v.id))):'').join('')
 detail('Поиск · '+q,(output||empty())+button('all-search','Открыть полный журнал','list','tool',q))
}
let reviewQuery={}, enrollment=null
function deviceCount(stats){
 const el=$('[data-action="device-changes"].header-changes')
 if(!el||!stats)return
 const summary=$('#device-summary')
 if(summary&&summary.textContent!==notices(stats))summary.textContent=notices(stats)
 if(el.dataset.unseen===String(stats.unseen))return
 el.dataset.unseen=String(stats.unseen)
 const title='Изменения устройств · '+n(stats.unseen)+' без отметки'
 el.setAttribute('aria-label',title)
 el.title=title
 el.innerHTML=icon('bell',19)+(stats.unseen?'<span>'+esc(stats.unseen>99?'99+':stats.unseen)+'</span>':'')
}
async function refreshDevices(){
 await options()
 drawFilters()
 await load()
}
async function changesPanel(query={}){
 const params=new URLSearchParams({...query,limit:15})
 const data=await api('/api/changes?'+params)
 reviewQuery=query
 if(!query.asset)deviceCount(data)
 detail('Изменения устройств',historyPanel(data,query,me,dates))
}
function mediaStatus(){
 const status=$('#media-status'), platform=$('#arm-file [name="platform"]')?.value
 const hint=$('#netbios-hint')
 if(hint)hint.hidden=platform==='linux'
 if(status)status.textContent=enrollment.media[platform]?
 'Установщик и файлы подключения входят в пакет.':
 'На сервере нет установщика для выбранной ОС. В архив войдут конфигурация и инструкция для автономного носителя.'
}
function updateHostLabel(recent){
 const id=recent.asset
 const asset=inventory.find(a=>a.id===id)
 if(!asset)return
 asset.netbios=recent.netbios
 const option=Array.from(document.querySelectorAll('#filters select[name=asset] option')).find(el=>el.value===id)
 if(option)option.textContent=assetName(asset)
 const current=page?.assets?.find(a=>a.id===id)
 if(current)current.netbios=recent.netbios
 for(const el of document.querySelectorAll('#content .entry[data-action=asset]')){
   if(el.dataset.value!==id)continue
   el.querySelector('span').textContent=recent.netbios
   el.querySelector('small').textContent='NetBIOS · '+(asset.name===recent.netbios?'':asset.name+' · ')+id
 }
}
let pulsePending=false
async function watchArrival(){
 if(!me||pulsePending||document.hidden||modal.open||advisor.visible)return
 const viewer=me
 const target=drawer.open?$('#device-live'):null
 const note=drawer.open?$('#review-update'):null
 const card=drawer.open?$('#card-netbios'):null
 const asset=target?.dataset.asset||note?.dataset.asset||card?.dataset.asset||''
 pulsePending=true
 try{
   const {recent,totals,scope}=await api('/api/changes/pulse?asset='+encodeURIComponent(asset))
   if(me!==viewer)return
   deviceCount(totals)
   if(!drawer.open){
     if(['assets','ot'].includes(filters.section)&&totals.latest!==page?.device_changes?.latest&&$('#content').getAttribute('aria-busy')!=='true')await load(true)
     return
   }
   if(card?.isConnected&&recent?.asset===card.dataset.asset&&recent.netbios){
     card.textContent=recent.netbios
     updateHostLabel(recent)
     const title=$('#drawer h2')
     if(title)title.textContent=recent.netbios
   }
   if(note?.isConnected&&scope){
     const changed=Number(note.dataset.latest)!==Number(scope.latest)||Number(note.dataset.unseen)!==scope.unseen
     note.hidden=!changed
   }
   if(target?.isConnected){
     const current=String(recent?.seq||0)
     if(target.dataset.seq!==current){
       target.dataset.seq=current
       target.innerHTML=arrival(recent,dates)
     }
   }
 }catch{
   if(me===viewer&&drawer.open&&target?.isConnected){
     delete target.dataset.seq
     target.textContent='Пока нет связи с сервером. Проверка повторится автоматически.'
   }
 }finally{pulsePending=false}
}
setInterval(watchArrival,10000)
document.addEventListener('visibilitychange',watchArrival)
async function connectDevice(){
 enrollment=await api('/api/onboarding')
 detail('Подключить устройство',registration(enrollment,me,filters,{field,choose}))
 mediaStatus()
 watchArrival()
}
async function downloadDevice(path,values,filename){
 const response=await fetch(path,{method:values?'POST':'GET',credentials:'same-origin',cache:'no-store',
   headers:values?{'Content-Type':'application/json','X-CSRF-Token':me.csrf}:{},
   body:values?JSON.stringify(values):undefined})
 if(!response.ok){
   if(response.status===401)showLogin()
   throw Error((await response.json().catch(()=>({}))).detail||'Не удалось подготовить файл')
 }
 const blob=await response.blob(),sha=response.headers.get('X-SOC-SHA256')
 if(sha){
   const actual=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',await blob.arrayBuffer())),x=>x.toString(16).padStart(2,'0')).join('')
   if(actual!==sha)throw Error('Контрольная сумма архива не совпала. Сверьте запись о выдаче в журнале.')
 }
 const a=document.createElement('a')
 a.href=URL.createObjectURL(blob)
 a.download=filename||response.headers.get('Content-Disposition')?.match(/filename="([^"]+)"/)?.[1]||'SOC.cfg'
 document.body.append(a);a.click();a.remove()
 setTimeout(()=>URL.revokeObjectURL(a.href),30000)
 const id=response.headers.get('X-SOC-Asset')
 if(!id)return notify('Файл подготовлен')
 const command=values.platform==='linux'?'sudo bash install.sh':'enroll.cmd'
 detail('Пакет АРМ подготовлен',`<div class="welcome-device">
    <span class="device-label">${icon('monitor')} ${esc(a.download)}</span>
    <p>Станция добавлена в реестр под ID <strong>${esc(id)}</strong>. Подтверждение связи появится после запуска агента.</p>
    <p>Проверьте контрольную сумму и распакуйте архив в защищённую папку на новой станции. Запустите <code>${command}</code> с правами администратора.</p>
    ${response.headers.get('X-SOC-Media')==='configuration'?'<p class="device-alert">Добавьте установщик из автономного комплекта по инструкции внутри архива.</p>':''}
    <div id="device-live" data-asset="${esc(id)}" class="device-live" role="status" aria-live="polite"><small>Ожидается подключение АРМ</small></div>
    <small>SHA-256 · проверено в браузере</small><code class="device-digest">${esc(sha)}</code></div>
    <div class="row wrap">${button('asset','Открыть карточку','box','primary',id)}${button('device-changes','Что изменилось','list','tool',id)}</div>`)
 watchArrival()
 await refreshDevices()
}
async function viewAsset(id){
 const a=await api('/api/assets/'+encodeURIComponent(id))
 const snap=a.state.find(x=>x.subject==='inventory')
 const connection=a.state.find(x=>x.subject==='connection')
 const alarm=a.state.find(x=>x.subject==='metrics')
 const windows=a.netbios||a.agent&&(/windows/i.test(a.os)||['xp','win7','modern','windows'].includes(a.binding?.platform))
 let body=`<div class="row">${prio(a.criticality,true)}${badge(a.status)}</div><h3>Паспорт узла</h3>`+
   (windows?`<p class="host-identity">Имя NetBIOS <strong id="card-netbios" role="status" data-asset="${esc(a.id)}">${esc(a.netbios||'Ожидается инвентаризация Windows')}</strong></p>`:'')+
   list({id:a.id,...(windows?{'Название в SOC':a.name}:{}),object:a.extra.object||'—',site:me.sites[a.site]?.label||a.site,zone:a.zone,segment:a.segment,vlan:a.extra.vlan,network:a.extra.network||'—',kind:a.kind,os:a.os,address:a.address,owner:a.owner||'Не назначен',agent:a.agent,zabbix:a.zabbix,kaspersky:a.kaspersky})+
   `<div class="row wrap">${button('filter-asset','События узла','list','primary',id)}${button('case-asset','Инциденты','alert','tool',id)}${me.native?button('edit-asset','Изменить','settings','tool',id):''}</div>
   ${deviceCard(a,me)}<h3>Ожидаемые потоки</h3>`+table(['Источник','Состояние','Последняя запись','Допуск'],a.streams.map(x=>[esc(names[x.source]),badge(x.status),x.event_id?item('event',x.event_id,dates(x.ts,'normal')):'—',n(x.limit/60)+' мин']),empty('Потоки не заданы','Интервалы задаются в карточке актива.'))+
   '<h3>Последние поступления</h3>'+table(['Источник','Событие','Приём','Качество'],a.sources.map(x=>[esc(names[x.source]),item('event',x.event_id,dates(x.ts,'normal')),dates(x.received,'normal'),badge(x.quality)]))
 if(connection)body+='<h3>Wazuh Agent</h3>'+list({name:connection.data.name,status:qualities[connection.data.status]||connection.data.status,'Версия':connection.data.version,'Последняя связь':connection.data.lastKeepAlive})
 if(snap){
    const rows=snap.data.packages||[]
    body+=`<details><summary>Инвентаризация ПО · ${rows.length} из ${n(snap.data.total)}</summary><p>${dates(snap.ts)} · ${badge(snap.data.complete?'ok':'partial')}</p>${table(['Пакет','Версия','Разработчик'],rows.map(p=>[esc(p.name),esc(p.version),esc(p.vendor)]))}</details>`
 }
 if(alarm)body+='<h3>Zabbix</h3>'+zabbixInfo(alarm.data)
 body+=`<div class="row wrap">${['systems','accounts','usb','integrity','protection'].map(k=>button('asset-view',sections[k][0],sections[k][1],'tool',JSON.stringify([id,k]))).join('')}</div>`
 detail(a.netbios||a.name,body)
}
function zabbixInfo(d){
 return (d.stream?'<p>Поток данных · '+esc(d.stream)+'. Физическая доступность оборудования не измерялась.</p>':'')+(d.problems?.length?table(['Проблема','Приоритет'],d.problems.map(r=>[esc(r.description),n(r.priority)])):'')+
    table(['Показатель','Значение','Время'],(d.metrics||[]).map(x=>[esc(x.name),esc(x.lastvalue)+' '+esc(x.units),dates(x.lastclock*1000,'normal')]))
}
async function viewEvent(id){
 const e=await api('/api/events/'+id)
 const extra=e.data
 let special=''
 if(e.source==='zabbix')special=zabbixInfo(extra)
 if(e.source==='policy')special=table(['Параметр','Было','Выбрано','Факт','Результат'],extra.values.map(x=>[x.name,x.before,x.selected,x.after,x.result].map(esc)))
 const compact=Object.fromEntries(Object.entries(extra).filter(([k,v])=>!['metrics','problems','values','packages'].includes(k)&&v!=null))
 detail('Событие',`<div class="row">${prio(e.priority,true)}${badge(e.quality)}${e.synthetic?'СИНТЕТИКА':''}</div><h3>${esc(e.title)}</h3>
   ${item('asset',e.asset,readAsset(e.asset))} <span class="subtle">· ${esc(names[e.source])}</span>
   ${list({id:e.id,kind:e.kind,site:e.site,zone:e.zone,segment:e.segment,ts:dates(e.ts),received:dates(e.received),indexed:dates(e.indexed)})}
   <h3>Нормализованные поля</h3>${list(compact)}${special}
   ${e.cases.length?'<h3>Связанные инциденты</h3>'+pickList(e.cases.map(c=>button('incident',(c.rule==='manual'?'Вручную':c.rule)+' · '+c.title,'next','plain reverse',c.id))):''}
   ${e.original?'<h3>Первичные данные</h3>'+list({transport:e.original.transport,sender:e.original.sender,digest:e.original.digest})+'<details><summary>Исходное сообщение</summary>'+code(e.original.payload)+'</details>':me.role==='operator'?'<p>Просмотр первичных данных ограничен для роли оператора.</p>':'<p>Срок хранения первичных данных истёк.</p>'}
   <div class="row wrap">${e.original&&['admin','analyst','ot'].includes(me.role)?button('open-case','Создать инцидент','plus','primary',id):''}${button('filter-asset','История узла','list','tool',e.asset)}${button('source','По источнику','filter','tool',e.source)}</div>`)
}
async function viewCase(id){
 advisor.close()
 const viewer=me
 const c=await api('/api/incidents/'+id)
 if(!viewer||viewer!==me)return
 let edit=''
 if(['admin','analyst','ot'].includes(me.role))edit=`<h3>Обработка</h3><form id="edit-case" data-id="${id}" data-version="${c.version}">
   <div class="pair">${choose('status','Статус',statuses,c.status)}
   ${choose('priority','Приоритет',Object.fromEntries(priorities.slice(1).map((v,i)=>[i+1,'P'+(i+1)+' · '+v])),c.priority)}</div>
   ${field('owner','Ответственный',c.owner,'text','maxlength="96"')}
   <label>Комментарий или основание закрытия<textarea name="comment" maxlength="3000" rows="3" placeholder="Зафиксируйте результат проверки"></textarea></label>
   ${submit('Сохранить изменения')}</form>`
 const changes={manual:'Открыто аналитиком',open:'Создан инцидент',group:'Добавлены свидетельства',edit:'Изменена карточка'}
 const timeline=c.timeline.map(x=>`<li><small>${dates(x.ts)} · ${esc(x.actor)}</small><strong>${esc(changes[x.action]||x.action)}</strong>
   ${Object.entries(x.info).map(([k,v])=>'<div>'+esc(labels[k]||k)+' · '+(k==='event'?item('event',v,v.slice(0,12)):esc(Array.isArray(v)?v.map(a=>statuses[a]||a||'—').join(' → '):text(v)))+'</div>').join('')}</li>`).join('')
 detail('Инцидент · '+id.slice(0,8).toUpperCase(),`<div class="row wrap">${prio(c.priority,true)}${badge(c.status)}${c.synthetic?'СИНТЕТИКА':''}
   ${button('advisor-case','Разобрать с ИИ','advisor','advisor-link',id)}</div><h3 id="case-title">${esc(c.title)}</h3>
   ${item('asset',c.asset,readAsset(c.asset))}
   ${list({id:c.id,site:c.site,zone:c.zone,rule:c.rule,owner:c.owner||'Не назначен',first_seen:dates(c.first_seen),last_seen:dates(c.last_seen),occurrences:c.occurrences,'MITRE ATT&CK':c.mitre||'Нет привязки'})}
   ${exportLinks(id,'case-report')}${edit}
   <h3>Свидетельства · ${n(c.evidence.length)}</h3>
   ${table(['Время','Источник','Событие'],c.evidence.map(e=>[dates(e.ts,'normal'),esc(names[e.source]),item('event',e.id,e.title)]))}
   <h3>Хронология</h3><ol class="timeline">${timeline}</ol>`)
}
async function auditUI(){
 const logs=await api('/api/audit')
 detail('Журнал аудита',table(['Время','Пользователь','Действие','Объект'],logs.map(v=>[dates(v.moment,'normal'),esc(v.actor),esc(v.action),'<details><summary>'+esc(v.object_id||'Сведения')+'</summary>'+code(v.fields)+'</details>'])))
}
async function adminPanel(){
 const users=await api('/api/admin/users')
 const feeds=await api('/api/admin/feeds')
 detail('Управление доступом',`<div class="row wrap">${button('new-user','Учётная запись','plus','primary')}${button('add-asset','Актив','box','tool')}${button('new-feed','Ключ API','key','tool')}</div>
 <h3>Учётные записи</h3>${table(['Логин','Роль','Площадки','Доступ'],users.map(u=>[button('edit-user',u.login,'','link',JSON.stringify(u)),esc(roles[u.role]),esc(u.sites.join(', ')),badge(u.enabled?'current':'disabled',u.enabled?'Разрешён':'Отключён')]))}
 <h3>Ключи источников</h3>${table(['Метка','Актив','Источник','Срок','Действие'],feeds.map(x=>[esc(x.label)+(x.synthetic?' · тест':''),esc(x.asset),esc(x.source),dates(x.expires,'normal'),x.disabled?'Отозван':button('revoke','Отозвать','','link',x.label)]),empty('Ключи не выданы','Доступ ограничивается активом и одним источником.'))}
 ${button('audit','Журнал аудита','list','tool')}`)
}
async function assetEditor(id=''){
 let a=id?await api('/api/assets/'+encodeURIComponent(id)):{}
 popup(id?'Изменение актива':'Новый актив',`<form id="edit-asset">
 <div class="pair">${field('id','Постоянный ID',a.id,'text','required '+(id?'readonly':''))}${field('name','Имя',a.name,'text','required')}</div>
 <div class="pair">${choose('site','Площадка',Object.fromEntries(Object.entries(me.sites).map(([k,v])=>[k,v.label])),a.site)}${choose('zone','Зона',{IT:'IT',OT:'OT',DMZ:'DMZ'},a.zone)}</div>
 <div class="pair">${field('segment','Сегмент',a.segment,'text','required')}${field('object','Объект',a.extra?.object)}</div>
 <div class="pair">${field('address','IP-адрес',a.address,'text',a.binding?.family==='syslog'?'readonly':'')}${field('network','Сеть',a.extra?.network)}</div>
 <div class="pair">${field('vlan','VLAN',a.extra?.vlan,'number','min="1" max="4094"')}${choose('criticality','Критичность',{1:'P1',2:'P2',3:'P3',4:'P4'},a.criticality||3)}</div>
 <div class="pair">${field('kind','Тип',a.kind||'АРМ')}${field('os','ОС',a.os)}</div>
 <div class="pair">${field('agent','ID агента Wazuh',a.agent,'text',a.binding?'readonly':'')}${field('zabbix','ID Zabbix',a.zabbix,'text',a.binding&&a.zabbix?'readonly':'')}</div>
 ${field('kaspersky','Устройство Kaspersky',a.kaspersky)}${field('owner','Ответственный',a.owner)}
 <label>Интервалы потоков в секундах · JSON<textarea name="expected" rows="2" placeholder='{"windows":3600}'>${esc(JSON.stringify(a.expected||{}))}</textarea></label>
 <label class="checkbox"><input type="checkbox" name="enabled" ${a.enabled===false?'':'checked'}>Активен</label>${submit('Сохранить')}</form>`)
}
function userEditor(u={}){
 if(me.user===u.login)return account()
 popup(u.login?'Изменение доступа':'Новая учётная запись',`<form id="edit-user" data-revision="${u.revision||''}">
 ${field('login','Имя',u.login,'text','required maxlength="48" '+(u.login?'readonly':''))}
 ${choose('role','Роль',roles,u.role||'operator')}
 <fieldset><legend>Площадки</legend>${Object.entries({'*':{label:'Все площадки'},...me.sites}).map(([id,v])=>`<label class="checkbox"><input type="checkbox" name="sites" value="${esc(id)}" ${u.sites?.includes(id)?'checked':''}>${esc(v.label)}</label>`).join('')}</fieldset>
 ${field('password',u.login?'Новый пароль, если требуется':'Пароль','','password','minlength="14" maxlength="128" autocomplete="new-password"')}
 <p class="subtle">От 14 до 128 байт. Обязательны оба регистра, цифра и специальный символ.</p>
 <label class="checkbox"><input type="checkbox" name="external" ${u.external?'checked':''}>Подключение через LDAPS</label>
 <label class="checkbox"><input type="checkbox" name="enabled" ${u.enabled===false?'':'checked'}>Доступ разрешён</label>
 ${submit('Сохранить')}</form>`)
}
function feedEditor(){
 popup('Доступ источника',`<form id="edit-feed">${field('label','Уникальная метка','','text','required pattern="[A-Za-z0-9_\\\\-]{2,64}"')}
 ${choose('source','Источник',Object.fromEntries(me.sources.map(k=>[k,names[k]])))}
 ${choose('asset','Актив',Object.fromEntries(inventory.map(a=>[a.id,assetName(a)])))}
 ${field('days','Действует, дней',30,'number','min="1" max="365" required')}
 <label class="checkbox"><input type="checkbox" name="synthetic" checked>Синтетические записи</label>
 ${submit('Выпустить ключ')}</form>`)
}
function account(){
 popup('Профиль',`<h3>${esc(me.user)}</h3><p>${esc(roles[me.role])} · ${esc(Object.values(me.sites).map(x=>x.label).join(', '))}</p>
 <p class="subtle">Сеанс завершается после ${n(me.session_minutes)} минут бездействия.</p>
 ${me.external?'':`<form id="change-pass">${field('current','Действующий пароль','','password','autocomplete="current-password" required')}${passInput('new','Новый пароль')}${passInput('repeat','Подтверждение')}
 <p class="subtle">От 14 до 128 байт, оба регистра, цифра и специальный символ. После изменения все сеансы завершатся.</p>${submit('Изменить пароль')}</form>`}
 ${button('logout','Выйти из системы','logout','tool wide')}`)
}
function saved(){
 popup('Представления',`<div class="saved">${views.length?views.map((v,i)=>`<div class="row">${button('apply-view',v.name,'view','plain',i)}${button('remove-view','','close','plain',i,'Удалить представление')}</div>`).join(''):'<p>Сохраните раздел и текущие фильтры для быстрого доступа.</p>'}</div>${button('save','Сохранить текущую выборку','plus','tool')}`)
}
async function act(el){
 const v=el.dataset.value||''
 switch(el.dataset.action){
 case 'close':return $('#'+v).close()
 case 'menu':shell.classList.toggle('menu-open');return
 case 'advisor':return me&&advisor.open({incidents:page?.incidents||[]})
 case 'advisor-case':return me&&drawer.open&&advisor.open({id:v,title:$('#case-title')?.textContent})
 case 'advisor-connection':return me?.native&&drawer.open&&advisor.open({connection:true})
 case 'theme':dark=!dark;localStorage.setItem('soc-theme',dark?'dark':'light');return theme()
 case 'logout':advisor.close();await api('/api/logout','POST');return showLogin()
 case 'account':return account()
 case 'goto':return navigate({section:v},true)
 case 'events':return navigate({section:'reports'},true)
 case 'source':return navigate({section:'reports',source:v},true)
 case 'policy':return navigate({section:'accounts',source:'policy'},true)
 case 'filter-asset':return navigate({section:'reports',asset:v},true)
 case 'case-asset':return navigate({section:'incidents',asset:v},true)
 case 'asset-view':{const [asset,section]=JSON.parse(v);return navigate({asset,section},true)}
 case 'zone':{const [site,zone,segment]=JSON.parse(v);return navigate({section:'assets',site,zone,segment,asset:''},true)}
 case 'all-search':return navigate({section:'reports',q:v},true)
 case 'page':return navigate({offset:Math.max(0,page.filters.offset+Number(v)*page.filters.limit)})
 case 'bucket':{
    const [start,end]=v.split(',').map(z=>new Date(+z).toISOString())
    return navigate({start,end,hours:''})
 }
 case 'kpi':{
    if(v.startsWith('kind|'))return navigate({kind:v.split('|')[1]})
    if(v==='current'){document.querySelector('.current')?.scrollIntoView({block:'center'});return}
    if(v==='events'){document.querySelector('.events')?.scrollIntoView({block:'start'});return}
    if(v==='assets')return navigate({section:'assets'},true)
    return navigate({section:'incidents',status:'open',priority:v==='critical'?1:0})
 }
 case 'asset':return viewAsset(v)
 case 'incident':return viewCase(v)
 case 'event':return viewEvent(v)
 case 'open-case':return popup('Новый инцидент',`<form id="create-case" data-id="${esc(v)}">
    ${field('title','Наименование','','text','minlength="4" maxlength="220" required')}
    ${choose('priority','Приоритет',Object.fromEntries(priorities.slice(1).map((p,i)=>[i+1,'P'+(i+1)+' · '+p])),3)}
    <label>Основание проверки<textarea name="reason" rows="4" required minlength="5" maxlength="1500"></textarea></label>
    <p class="subtle">Исходное событие будет приложено как доказательство. Вы станете ответственным за проверку.</p>
    ${submit('Создать')}</form>`)
 case 'more':return more()
 case 'clear':location.hash='section='+filters.section;return
 case 'clear-field':return navigate({[v]:''})
 case 'hours':return navigate({start:'',end:'',hours:v})
 case 'time':return period()
 case 'refresh':await options();drawFilters();return load()
 case 'export':return exportsMenu()
 case 'state-export':return exportsMenu(true)
 case 'sessions-export':return popup('Экспорт сеансов СНИ','<p>Все сеансы в выбранном периоде с учётом фильтров. До 5000 строк.</p>'+exportLinks('session'))
 case 'download':return download('/api/export/'+v+'?'+qs())
 case 'case-report':{
   const [id,fmt]=v.split('/')
   return download('/api/incidents/'+id+'/report/'+fmt)
 }
 case 'views':return saved()
 case 'save':return popup('Сохранение представления',`<form id="save-view">${field('name','Название',sections[filters.section][0],'text','required maxlength="80"')}<p>Представление с таким же названием будет обновлено.</p>${submit('Сохранить')}</form>`)
 case 'apply-view':{const key=qs(views[+v].settings);close();if(key===location.hash.slice(1))return route();location.hash=key;return}
 case 'remove-view':await api('/api/views?name='+encodeURIComponent(views[+v].name),'DELETE');await options();return saved()
 case 'admin':return adminPanel()
 case 'audit':return auditUI()
 case 'new-user':return userEditor()
 case 'edit-user':return userEditor(JSON.parse(v))
 case 'new-feed':return feedEditor()
 case 'revoke':return popup('Отзыв доступа','<p>Прекратить приём по ключу «'+esc(v)+'»?</p>'+button('confirm-revoke','Отозвать','','primary',v))
 case 'confirm-revoke':await api('/api/admin/feeds/'+encodeURIComponent(v),'DELETE');modal.close();return adminPanel()
 case 'connect-device':return connectDevice()
 case 'copy-host':await navigator.clipboard.writeText(v);el.setAttribute('aria-label','Адрес скопирован');el.title='Адрес скопирован';el.innerHTML=icon('file')+'<span>Скопировано</span>';return
 case 'device-changes':return changesPanel(v?{asset:v}:{})
 case 'review-refresh':return changesPanel(reviewQuery)
 case 'review-first':{const top={...reviewQuery};delete top.before;return changesPanel(top)}
 case 'review-filter':return changesPanel({...(reviewQuery.asset?{asset:reviewQuery.asset}:{}),unseen:!reviewQuery.unseen})
 case 'review-next':return changesPanel({...reviewQuery,before:v})
 case 'device-seen':{
   const stats=await api('/api/changes/'+encodeURIComponent(v)+'/seen','POST')
   deviceCount(stats)
   const at=drawer.scrollTop
   await changesPanel(reviewQuery)
   drawer.scrollTop=at
   return refreshDevices()
 }
 case 'device-export':return downloadDevice('/api/onboarding/configuration',null,'SOC-devices.json')
 case 'device-config':return downloadDevice('/api/devices/'+encodeURIComponent(v)+'/configuration',null,'SOC-'+v.replace(/[^a-zA-Z0-9.-]/g,'_')+'.json')
 case 'toggle-device':{
   const [id,enabled]=JSON.parse(v)
   return popup(enabled?'Возобновить приём':'Отключить приём',
     '<p>Устройство '+esc(readAsset(id))+'. Изменится только приём данных в SOC. Архив сохранится. Настройки устройства и агента Wazuh останутся прежними.</p>'+
     button('confirm-toggle',enabled?'Возобновить приём':'Отключить приём','pulse','primary',v))
 }
 case 'confirm-toggle':{
   const [id,enabled]=JSON.parse(v)
   await api('/api/devices/'+encodeURIComponent(id)+'/enabled','POST',{enabled})
   modal.close()
   await refreshDevices()
   return viewAsset(id)
 }
 case 'add-asset':return assetEditor()
 case 'edit-asset':return assetEditor(v)
 }
}
async function submitForm(form){
 const values=getForm(form)
 switch(form.id){
 case 'auth':{
   $('#auth-error').textContent=''
   const info=await api('/api/login','POST',values)
   sessionChange?.postMessage('changed')
   form.reset()
   return start(info)
 }
 case 'search':return globalFind(values.q.trim())
 case 'criteria':{
   if(values.object&&values.object!==filters.object){
    const matching=inventory.filter(a=>a.object===values.object&&(!filters.site||a.site===filters.site)&&(!filters.zone||a.zone===filters.zone))
    if(!matching.some(a=>a.id===filters.asset))values.asset=''
    if(!matching.some(a=>a.segment===filters.segment))values.segment=''
   }
   return navigate({...values,synthetic:!!values.synthetic,clock:values.clock==='receipt'?'receipt':''})
 }
 case 'range':{
   if(values.start>=values.end)throw Error('Начало должно предшествовать окончанию периода')
   return navigate({hours:'',start:new Date(values.start).toISOString(),end:new Date(values.end).toISOString()})
 }
 case 'save-view':
   await api('/api/views','POST',{name:values.name,settings:clean({...filters,offset:0})})
   await options();modal.close();return notify('Представление сохранено')
 case 'create-case':{
    const result=await api('/api/incidents','POST',{...values,priority:+values.priority,event_id:form.dataset.id})
    modal.close()
    await viewCase(result.id)
    await load()
    return
 }
 case 'edit-case':
   await api('/api/incidents/'+form.dataset.id,'PATCH',{...values,priority:+values.priority,version:+form.dataset.version})
   await viewCase(form.dataset.id);await load();return notify('Изменения записаны')
 case 'edit-user':{
   const sites=new FormData(form).getAll('sites')
   if(!sites.length)throw Error('Выберите площадку')
   await api('/api/admin/users','POST',{...values,sites:sites.includes('*')?['*']:sites,password:values.password||null,
       enabled:!!values.enabled,external:!!values.external,revision:+form.dataset.revision||null})
   modal.close();return adminPanel()
 }
 case 'change-pass':
   if(values.new!==values.repeat)throw Error('Пароли не совпадают')
   await api('/api/password','POST',{current:values.current,new:values.new})
   showLogin();return notify('Пароль изменён. Войдите заново.')
 case 'network-file':
   if(values.model!=='asa')delete values.interface
   values.initial=values.model!=='generic'&&!!values.initial
   return downloadDevice('/api/onboarding/network',values)
 case 'arm-file':
   if(!values.name?.trim())delete values.name
   if(!values.address)delete values.address
   return downloadDevice('/api/onboarding/package',values)
 case 'edit-asset':{
   let expected
   try{expected=JSON.parse(values.expected)}catch{throw Error('Укажите корректный JSON с интервалами')}
   const info=await api('/api/assets','POST',{...values,address:values.address||null,criticality:+values.criticality,
       vlan:+values.vlan||null,expected,enabled:!!values.enabled})
   await options();drawFilters();await load();modal.close();return viewAsset(info.id)
 }
 case 'edit-feed':{
   const info=await api('/api/admin/feeds','POST',{...values,days:+values.days,synthetic:!!values.synthetic})
   await adminPanel()
   return popup('Ключ выдан','<p>Показывается один раз. Перенесите его в защищённое хранилище источника.</p><pre class="one-time">'+esc(info.token)+'</pre>')
 }
 }
}
document.addEventListener('submit',e=>{
 e.preventDefault()
 const form=e.target, b=form.querySelector('button[type="submit"]')
 if(b)b.disabled=true
 submitForm(form).catch(ex=>{
   if(form.id==='auth'){$('#auth-error').textContent=ex.message;form.elements.password.value=''}
   else error(ex)
 }).finally(()=>{if(b)b.disabled=false})
})
document.addEventListener('click',e=>{
 const el=e.target.closest('[data-action]')
 if(!el||e.ctrlKey||e.metaKey)return
 e.preventDefault()
 act(el).catch(error)
})
document.addEventListener('change',e=>{
 const el=e.target
 if(el.form?.id==='network-file'&&el.name==='model'){
    const box=$('#out-interface')
    $('#initial-trap').hidden=el.value==='generic'
    box.hidden=el.value!=='asa'
    box.querySelector('input').disabled=box.hidden
 }
 if(el.form?.id==='arm-file'){
   if(el.name==='platform')mediaStatus()
   if(el.name==='site'){
     const p=enrollment.policy.profiles.find(p=>p.site===el.value&&!p.synthetic)
     el.form.elements.zone.value=p?.zone||'IT'
     el.form.elements.segment.value=p?.segment||'АРМ'
   }
 }
 if(el.dataset.change==='filter'){
   let next={[el.name]:el.value}
   if(['site','zone'].includes(el.name)){
    next.segment=''
    const f={...filters,...next}
    if(f.object&&!inventory.some(a=>a.object===f.object&&(!f.site||a.site===f.site)&&(!f.zone||a.zone===f.zone)))next.object=''
   }
   if(el.name!=='asset')next.asset=''
   navigate(next)
 }
})
document.addEventListener('keydown',e=>{
 if(!me)return
 if(e.key==='Escape')shell.classList.remove('menu-open')
 if((e.key==='Enter'||e.key===' ')&&e.target.matches('.bucket')){e.preventDefault();act(e.target).catch(error)}
 if(e.key==='/'&&!e.ctrlKey&&!e.altKey&&!e.metaKey&&!modal.open&&!drawer.open&&!advisor.visible&&!e.target.matches('input,textarea,select')){
    e.preventDefault();$('#search input').focus()
 }
})
for(const event of ['mouseover','focusin'])document.addEventListener(event,e=>{
 const b=e.target.closest('.bucket')
 if(b&&$('#bucketHint'))$('#bucketHint').textContent=b.getAttribute('aria-label')
})
for(const d of [drawer,modal]){
 d.addEventListener('close',()=>{if(!d.open)d.replaceChildren()})
 d.addEventListener('click',e=>{if(e.target===d){const r=d.getBoundingClientRect();if(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom)d.close()}})
}
window.addEventListener('hashchange',route)
for(const q of ['(max-width:540px)','(max-width:930px)']){
 matchMedia(q).addEventListener('change',()=>{
    if(page&&me&&!$('#content').hasAttribute('aria-busy'))$('#content').innerHTML=render(page,me)
 })
}
let lastAction=Date.now()
for(const event of ['keydown','pointerdown','wheel'])document.addEventListener(event,()=>{lastAction=Date.now()},{passive:true})
setInterval(async()=>{
 if(!me)return
 const elapsed=Date.now()-lastAction
 if(elapsed>me.session_minutes*60000){advisor.close();try{await api('/api/logout','POST')}catch{}showLogin();return}
 if(document.hidden||drawer.open||modal.open||advisor.visible||elapsed>55000||$('#content').getAttribute('aria-busy')==='true')return
 try{await load(true)}catch(ex){error(ex)}
},30000)
theme()
api('/api/me').then(start).catch(showLogin)
