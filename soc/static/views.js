import {esc,n,icon,button,badge,prio,panel,table,empty,item,names,sections,qualities,statuses,text,code} from './common.js'

import {connectionBar} from './devices.js'

export const labelsTime = (value,tz,mode='normal')=>{
  if (!value)return '—'
  const d=new Date(value)
  return mode==='time'?d.toLocaleTimeString('ru-RU',{timeZone:tz}):
    d.toLocaleString('ru-RU',{timeZone:tz,day:'2-digit',month:'2-digit',year:mode==='full'?'numeric':undefined,hour:'2-digit',minute:'2-digit',second:mode==='short'?undefined:'2-digit'})
}
const line=points=>points.map((p,i)=>(i?'L':'M')+p.join(',')).join(' ')
const colorList=['#0c998b','#4183ce','#da8a32','#8173c6','#45acc3','#cb5961','#7093ae','#82a946']
function historyGraph(d,time){
  if(!d.trend.length)return empty('Нет наблюдений в этом периоде')
  const start=Date.parse(d.start),end=Date.parse(d.end),step=d.step*1000
  const buckets=Array.from({length:Math.ceil((end-start)/step)},(_,i)=>({ts:start+i*step,n:0,high:0}))
  for(const row of d.trend){
    const i=Math.round((Date.parse(row.at)-start)/step)
    if (buckets[i])Object.assign(buckets[i],row)
  }
  const small=matchMedia('(max-width:540px)').matches
  const width=small?360:680,x0=small?45:49,x1=width-20,y0=18,y1=181
  let max=Math.max(4,...buckets.map(x=>x.n))
  max=Math.ceil(max/4)*4
  const dx=(x1-x0)/buckets.length
  const y=v=>+(y1-v*(y1-y0)/max).toFixed(2)
  const pts=buckets.map((b,i)=>[+(x0+dx*(i+.5)).toFixed(1),y(b.n)])
  const path=line(pts)
  const high=line(buckets.map((b,i)=>[pts[i][0],y(b.high)]))
  const grid=[0,1,2,3,4].map(i=>`<line x1="${x0}" x2="${x1}" y1="${y(i*max/4)}" y2="${y(i*max/4)}" class="gridline"/><text x="${x0-10}" y="${y(i*max/4)+4}" text-anchor="end">${n(i*max/4)}</text>`).join('')
  const marks=(small?[0,.5,1]:[0,.25,.5,.75,1]).map((q,i)=>`<text x="${x0+(x1-x0)*q}" y="207" text-anchor="${!i?'start':q===1?'end':'middle'}">${time(start+(end-start)*q,end-start>86400000?'short':'time').slice(0,end-start>86400000?12:5)}</text>`).join('')
  return `<div class="plot"><div class="legend"><span><b></b>Все события</span><span><b></b>Уровни P1 и P2</span><output id="bucketHint">Интервал · ${d.step%3600===0?n(d.step/3600)+' ч':n(d.step/60)+' мин'}</output></div>
    <svg viewBox="0 0 ${width} 216" class="plot-svg" role="group" aria-label="Число событий по интервалам">
    <defs><linearGradient id="shade" x1="0" x2="0" y1="0" y2="1"><stop stop-color="var(--a)" stop-opacity=".19"/><stop offset="1" stop-color="var(--a)" stop-opacity="0"/></linearGradient></defs>
    ${grid}${marks}<path fill="url(#shade)" d="${path} L${pts.at(-1)[0]},${y1} L${pts[0][0]},${y1}Z"/>
    <path fill="none" class="all-line" stroke-width="2.5" d="${path}"/><path fill="none" class="hi-line" stroke-width="2" d="${high}"/>
    ${buckets.map((b,i)=>{
      const hint=time(b.ts,'short')+' · '+n(b.n)+' событий, P1–P2 · '+n(b.high)
      return `<g role="button" tabindex="0" data-action="bucket" data-value="${b.ts},${Math.min(end,b.ts+step)}" aria-label="${esc(hint)}" class="bucket"><rect x="${x0+i*dx}" y="10" width="${dx}" height="178"/><circle cx="${pts[i][0]}" cy="${pts[i][1]}" r="4"/><title>${hint}</title></g>`
    }).join('')}</svg></div>`
}
function sourcePlot(d){
 if(!d.sources.length)return empty('Поступлений не зафиксировано')
 let sum=0
 const arcs=d.sources.map((row,i)=>{
   const size=row.n*100/d.counts.events, off=sum
   sum+=size
   return `<circle cx="75" cy="75" r="61" pathLength="100" fill="none" stroke="${colorList[i%8]}" stroke-width="13" stroke-dasharray="${Math.max(.2,size-.48)} 100" stroke-dashoffset="${-off}" transform="rotate(-90 75 75)"/>`
 }).join('')
 return `<div class="source-plot"><div class="ring"><svg viewBox="0 0 150 150">${arcs}</svg><div><strong>${n(d.sources.length)}</strong><span>потоков</span></div></div>
 <div class="source-list">${d.sources.map((x,i)=>`<button data-action="source" data-value="${esc(x.source)}"><svg width="9" height="9"><circle cx="4.5" cy="4.5" r="4.5" fill="${colorList[i%8]}"/></svg><span>${esc(names[x.source]||x.source)}</span><b>${n(x.n)}</b></button>`).join('')}</div></div>`
}
const jump=(name,section)=>button('goto',name,'next','link reverse',section)
const dateCell=(d,time)=>`<time datetime="${esc(d)}">${time(d)}</time>`
const entry=(id,title,extra,kind='event')=>`<button class="entry" data-action="${kind}" data-value="${esc(id)}"><span>${esc(title)}</span><small>${esc(extra)}</small></button>`
const paged=(f,total)=>`<div class="pager"><span>${n(total?f.offset+1:0)}–${n(Math.min(total,f.offset+f.limit))} из ${n(total)}</span><button data-action="page" data-value="-1" aria-label="Назад" ${f.offset?'':'disabled'}>${icon('prev')}</button><button data-action="page" data-value="1" aria-label="Далее" ${f.offset+f.limit<total?'':'disabled'}>${icon('next')}</button></div>`
const alertTable=(rows,time,short=false)=>table(['Приоритет','Инцидент','Актив','Статус',...(short?[]:['Ответственный','Срабатываний']),'Обновлено'],
 rows.map(x=>[prio(x.priority),entry(x.id,x.title,x.id.slice(0,8).toUpperCase()+' · '+x.rule,'incident'),item('asset',x.asset),badge(x.status),
 ...(short?[]:[esc(x.owner||'Не назначен'),n(x.occurrences)]),dateCell(x.updated,time)]),
 empty('В выборке нет инцидентов','Убедитесь, что нужные источники передают события.'))
export function eventsTable(rows,time){
  return table(['Время события','Актив','Источник','Событие','Уровень','Качество','Приём'],
    rows.map(x=>[dateCell(x.ts,time),item('asset',x.asset),item('source',x.source,names[x.source]||x.source),entry(x.id,x.title,x.subject&&x.subject!==x.title?x.subject:x.kind),prio(x.priority),badge(x.quality),dateCell(x.received,time)]))
}
function flowTable(list,t,detailed=false){
  const rows=[]
  for(const a of list)for(const r of a.streams)rows.push({a,...r})
  rows.sort((x,y)=>Number(['ok','receipt_time'].includes(x.status))-Number(['ok','receipt_time'].includes(y.status))||x.a.criticality-y.a.criticality)
  if(!rows.length)return empty('Нет заданных интервалов','Укажите ожидаемые источники и допустимый перерыв при регистрации актива.')
  return table(['Актив','Поток','Статус','Последняя запись',...(detailed?['Допуск']:[])],rows.slice(0,detailed?300:7).map(x=>[
    item('asset',x.a.id,x.a.netbios||x.a.name),item('source',x.source,names[x.source]),badge(x.status),x.event_id?item('event',x.event_id,t(x.ts,'short')):'—',...(detailed?[n(x.limit/60)+' мин']:[])]))
}
function topology(d,me){
 const visible=Object.entries(me.sites).filter(([key])=>d.zones.some(v=>v.site===key))
 if(!visible.length)return empty('Нет активов в этих зонах')
 return `<div class="topology">${visible.map(([site,info])=>`<div class="site"><div class="sitelabel">${icon('factory')}${esc(info.label)}</div><div class="zones">${['IT','DMZ','OT'].map(zone=>{
   const segments=d.zones.filter(x=>x.site===site&&x.zone===zone)
   return `<div class="zn"><header>${zone}<b>${segments.length?n(segments.reduce((a,r)=>a+r.n,0)):'—'}</b></header>${segments.map(x=>`<button data-action="zone" data-value="${esc(JSON.stringify([site,zone,x.segment]))}"><span>${esc(x.segment)}</span><b>${n(x.n)}</b>${x.critical?prio(1):''}</button>`).join('')||'<small>Нет сведений</small>'}</div>`
 }).join('')}</div></div>`).join('')}<p class="caption">Группировка по реестру активов. Связность проверяется по зарегистрированным сетевым событиям.</p></div>`
}
function assetTable(d){
 return table(['Узел','Площадка','Зона','Сегмент','Критичность','Адрес','Система','Агент','Состояние','Ответственный'],
 d.assets.map(a=>[entry(a.id,a.netbios||a.name,(a.netbios?'NetBIOS · '+(a.name===a.netbios?'':a.name+' · '):a.kind+' · ')+a.id,'asset'),esc(a.site),esc(a.zone),esc(a.segment),prio(a.criticality),esc(a.address||'—'),esc(a.os),esc(a.agent||'—'),badge(a.status),esc(a.owner||'—')]))
}
function accounts(d,t){
 const rows=[]
 for(const s of d.states){
  const snap=s.data
  for(const u of snap.users||[]){
    const status=s.quality!=='ok'?badge(s.quality):u.collection_status==='excluded'?badge('unknown','Исключена'):
      u.enabled===false?badge('disabled','Отключена'):!u.assessed?badge('unknown'):u.threshold_exceeded?badge('stale','Превышен порог'):badge('ok','В пределах порога')
    rows.push([item('asset',s.asset,s.netbios||s.name),entry(u.event_id,u.username||'Нет имени',u.sid||'Без SID'),
      u.age_days==null?'—':n(u.age_days),n(u.threshold_days),esc(text(u.never_expires)),esc(text(u.locked)),esc(text(u.policy_expired_calculated)),status,dateCell(s.ts,t)])
  }
  if(!snap.users?.length)rows.push([item('asset',s.asset,s.netbios||s.name),item('event',s.event_id,'Проверить снимок'),'—','—','—','—','—',badge(s.quality),dateCell(s.ts,t)])
 }
 return table(['Актив','Локальная запись','Возраст, дн.','Порог, дн.','Бессрочный','Блокировка','Истёк по политике','Оценка','Снимок'],rows)
}
function usbSessions(d,t){
 const origins={connected:'Подключение',present_on_start:'При запуске',present_after_gap:'После пропуска'}
 const outcomes={detached:'Отключение',open:'Конец не зафиксирован',interrupted:'Наблюдение прервано'}
 const rows=(d.sessions||[]).map(x=>[item('asset',x.asset),entry(x.start_id,x.model||x.device,x.serial||x.device),
   esc(origins[x.origin]),item('event',x.start_id,t(x.started)),x.end_id?entry(x.end_id,outcomes[x.status],t(x.ended)):esc(outcomes[x.status]),
   x.seconds===null?'—':n(x.seconds)])
 return panel('Сеансы устройств',table(['Узел','Устройство','Первое наблюдение','Начало','Окончание','Длительность, с'],rows,
   empty('Нет наблюдаемых сеансов','Длительность рассчитывается только при наличии подключения и отключения без пропуска.')),
   button('sessions-export','Экспорт','download','link'))
}
function current(d,t){
 const s=d.filters.section
 const data=d.states
 const make=(headers,columns,msg)=>table(['Узел',...headers,'Качество','Снимок'],data.map(x=>[item('asset',x.asset,x.netbios||x.name),...columns(x.data,x),badge(x.quality),item('event',x.event_id,t(x.ts))]),empty(msg))
 if(s==='accounts')return accounts(d,t)
 if(s==='systems')return make(['Агент','Связь','Версия','ОС'],v=>[esc(v.id),badge(v.status),esc(v.version||'—'),esc(v.os?.name||'—')],'Нет данных агентов')
 if(s==='usb')return make(['Модель','Последнее наблюдение','Серийный номер','ID устройства'],v=>[esc(v.model||'—'),esc(({connected:'Подключён',disconnected:'Отключён',present_on_start:'При старте',present_after_gap:'После перерыва',metadata:'Уточнены сведения'})[v.action]),esc(v.serial||'—'),esc(v.device_id)],'Устройства не наблюдались')
 if(s==='integrity')return make(['Файл, политика или уязвимость','Событие','Состояние'],(v,x)=>v.kind==='sca.summary'?[esc(v.policy_id),'Оценка SCA',esc(Number.isFinite(v.score)?v.score.toLocaleString('ru-RU',{maximumFractionDigits:1})+' %':'Нет оценки')]:[esc(x.subject.slice(8)),esc(v.event||v.severity||'—'),esc(v.kind==='vulnerability.resolved'?'Устранено':v.kind==='vulnerability.detected'?'Обнаружено':'Изменение')],'Подтверждённых наблюдений пока нет')
 if(s==='protection')return make(['Устройство','Агент','Продукт','Состояние защиты','Действие'],v=>{
    const state=String(v.protection||'').toLowerCase()
    const label=['on','enabled','protected','включена'].includes(state)?badge('ok','Включена'):
      ['off','disabled','unprotected','отключена'].includes(state)?badge('red','Отключена'):badge('unknown',v.protection||'Нет оценки')
    return [esc(v.device||'—'),esc(v.agent||'—'),esc(v.product||'—'),label,esc(v.action||'—')]
 },'Нет подтверждённых данных о состоянии защиты')
 if(s==='zabbix')return make(['Доступность или поток','Метрики','Проблемы','Последнее измерение'],v=>[v.stream?'Поток · '+esc(v.stream):badge(v.available==null?'unknown':v.available?'active':'disconnected'),n(v.metrics?.length),n(v.problems?.length),v.lastclock?t(v.lastclock*1000):'—'],'Метрики Zabbix не получены')
 return ''
}
function network(d,t){
 return table(['Время','Устройство','Событие','Инициатор','Назначение','Протокол','ACL','Код'],d.events.map(x=>{
 const a=x.fields
 return [dateCell(x.ts,t),item('asset',x.asset),item('event',x.id,x.title),esc(a.src||'—'),esc((a.dst||'—')+(a.dport?':'+a.dport:'')),esc(a.protocol||'—'),esc(a.acl||'—'),esc(a.code||'—')]
 }))
}

function health(d,t){
 const h=d.health
 if(!h)return panel('Охват наблюдения',flowTable(d.assets,t,true))
 const checks=h.worker?.checks||{}
 const data=checks.watchdog?.result||{}
 const q=h.syslog||{}
 const volume=data.volume_bytes
 const cluster=checks.indexer?.result||{}
 const age=data.certificate_days?.edge
 const certs={'edge':'Вход и Syslog','edge-ca':'Центр сертификации входа','ca':'Внутренний УЦ','manager':'Wazuh Manager','indexer':'Wazuh Indexer','dashboard':'Wazuh Dashboard','admin':'Клиент администрирования Indexer'}
 const life=Object.entries(certs).map(([k,name])=>{
   const days=data.certificate_days?.[k]
   const known=Number.isFinite(days)&&h.worker?.fresh
   return [esc(name),known?n(days):'—',!known?badge('unknown'):days<=0?badge('red','Требуется замена'):days<=30?badge('stale','Подготовить замену'):badge('ok','Действует')]
 })
 const proc={netbios:'Имена NetBIOS',agents:'Связь с агентами',inventory:'Инвентаризация ПО',vulnerabilities:'Источники уязвимостей',
   archives:'Чтение архивов',publication:'Публикация в Indexer',indexer:'Кластер Indexer',
   zabbix:'Получение Zabbix',watchdog:'Мониторинг потоков',notifications:'Уведомления',registry:'Реестр активов',retention:'Срок хранения'}
 const rows=Object.entries(checks).map(([k,c])=>[esc(proc[k]||k),badge(!h.worker.fresh?'stale':!c.ok?'red':c.result?.enabled===false?'disabled':c.result?.state==='absent'?'absent':c.result?.state==='partial'?'partial':'ok',c.error||''),t(c.at),n(c.elapsed_ms)+' мс'])
 const counters=[['Поток без тестовых данных',data.eps_60s!=null?n(data.eps_60s)+' EPS':'—'],['Лаг индексирования за минуту',data.mean_lag_s!=null?n(data.mean_lag_s)+' с':'—'],
   ['В ожидании индексатора',n(data.pending)],['Свободно на диске данных',volume?n(data.free_bytes/2**30)+' из '+n(volume/2**30)+' ГиБ':'—'],['Доступно ОЗУ на сервере',data.host_available_mib!=null?n(data.host_available_mib)+' МиБ':'—'],
   ['Срок сертификата входа',age!=null?n(age)+' дн.':'—'],['Последняя копия',h.backup?.at?t(h.backup.at):'Нет сведений'],
   ['Принято Syslog',n(q.accepted)],['В очереди Syslog',n(q.depth)],['Потери в очереди',n(q.dropped)],
   ['Потери UDP до очереди',q.fresh?n(q.udp_socket_drops):'—'],['Буфер UDP, байт',q.fresh?n(q.udp_buffer_bytes):'—'],['В буфере UDP, байт',q.fresh?n(q.udp_unread_bytes):'—'],['Сокет UDP открыт',q.fresh?t(q.udp_started):'—'],
   ['Ошибки декодирования',n(q.decode_errors)],['Ошибки передачи в Wazuh',n(q.mirror_errors)],
   ['Дубликаты',n(h.counters?.duplicates||0)],['Карантин',n(h.counters?.rejected||0)],['Неподтверждённая ротация архивов',n(h.counters?.archive_rotation_unconfirmed||0)]]
 const status=h.worker?.fresh?badge(cluster.status):badge('stale')
 const syslog=!q.fresh?badge('unknown','Нет свежих данных'):
   q.udp_socket_drops>0?badge('red','Были потери UDP'):
   q.udp_socket_drops==null?badge('unknown','Нет счётчика UDP'):badge('current')
 return `<div class="duo">${panel('Службы платформы',table(['Модуль','Состояние','Проверка','Время'],rows),status)}${panel('Ресурсы и очереди','<dl class="counts">'+counters.map(([k,v])=>'<dt>'+esc(k)+'</dt><dd>'+esc(v)+'</dd>').join('')+'</dl>',syslog)}</div>`+
 panel('Сертификаты TLS',table(['Назначение','Осталось дней','Состояние'],life))+
 panel('Контроль источников',flowTable(d.assets,t,true))+
 panel('Журнал администрирования',table(['Дата','Пользователь','Действие','Объект'],h.audit.map(x=>[t(x.moment),esc(x.actor),esc(x.action),esc(x.object_id)])),button('admin','Управление','settings','link'))+
 panel('Публикации правил',table(['Версия от','Способ','SHA-256'],h.rules.map(x=>[t(x.ts),esc(x.actor),esc(x.digest)])),n(h.rules_count)+' правил')+
 panel('Карантин приёма',table(['Время','Источник','Актив','Причина','SHA-256'],h.quarantine.map(x=>[t(x.received),esc(x.source),esc(x.asset),esc(x.reason),esc(x.digest)]),empty('Нет отклонённых записей в журнале','Отклонённые полезные нагрузки не сохраняются.')))
}
function stats(d){
 const c=d.counts
 const f=d.filters
 const cards=[
   ['Активные инциденты',c.active, 'alert','cases','blue',n(c.unclaimed)+' новых'],
   ['Критические',c.critical,'focus','critical','bad','Открытые с приоритетом P1'],
   ['События за период',c.events,'pulse','events','good',n(c.sources??d.sources.length)+' потоков данных'],
   ['Активы в реестре',c.assets,'box','assets','violet',n(c.ot)+' в зоне OT']]
 if(f.section==='accounts' && d.states.length){
   const valid=d.states.filter(x=>x.quality==='ok')
   const total=k=>valid.length?valid.reduce((a,b)=>a+(b.data[k]||0),0):null
   cards.splice(0,2,['Превышен порог',total('exceeded'),'time','current','bad','Оценено записей · '+n(total('assessed'))],
     ['Бессрочные',total('never_expires'),'key','current','warn','По актуальным снимкам страницы'])
 }
 if(f.section==='network'){
   for(const [idx,key,label,col] of [[0,'network.deny','Отказы ACL','warn'],[1,'network.allow','Разрешённые','good']]){
     cards[idx]=[label,c.events?(d.kinds.find(x=>x.kind===key)?.n||0):null,'network','kind|'+key,col,'По журналам устройств']
   }
 }
 if(f.section==='usb'){
   cards[0]=['Подключения',c.events?(d.kinds.find(x=>x.kind==='usb.connected')?.n||0):null,'usb','kind|usb.connected','blue','Без обнаружений при старте']
   cards[1]=['Файловый доступ',c.events?(d.kinds.find(x=>x.kind==='file.access')?.n||0):null,'file','kind|file.access','warn','Только факты обращения']
 }
 return '<div class="stats">'+cards.map(([label,v,ic,action,tone,note])=>`<button class="stat ${tone}" data-action="kpi" data-value="${esc(action)}"><span class="stat-label">${esc(label)}</span><span class="stat-icon">${icon(ic,20)}</span><strong>${n(v)}</strong><small>${esc(note)}</small><span class="stat-arr">${icon('up',14)}</span></button>`).join('')+'</div>'
}
function reportTools(d,me){
 const reports=[['event','Журнал событий','События источников и качество наблюдения','list'],['incident','Реестр инцидентов','Статус, приоритет, ответственный и хронология срабатываний','alert'],['asset','Перечень активов','Текущая инвентаризация по объектам и зонам','box']]
 return panel('Выгрузка по выбранным условиям','<div class="report-tiles">'+reports.map(([key,title,desc,ic])=>`<div>${icon(ic,22)}<h3>${title}</h3><p>${desc}</p><div class="row">${['csv','html','pdf'].map(fmt=>button('download',fmt.toUpperCase(),'download','small',key+'/'+fmt)).join('')}</div></div>`).join('')+'</div><p class="caption">Выберите площадку, источник и период в верхней строке. Для отчёта по процедуре откройте журнал изменений парольной политики.</p>',
     button('policy','Изменения политики','file','link'))+
     (['admin','auditor'].includes(me.role)?panel('Аудит доступа','<p class="caption">Просмотр действий в пределах разрешённых площадок.</p>',button('audit','Открыть журнал','list','link')):'')
}
export function render(d,me){
 const f=d.filters,s=f.section,c=d.counts,t=(v,mode)=>labelsTime(v,me.timezone,mode)
 const chart=panel('Динамика событий',historyGraph(d,t),button('time','Период','time','link'),'curve')
 const feeds=panel('Источники событий',sourcePlot(d),jump('Все','reports'))
 const plots=`<div class="duo">${chart}${feeds}</div>`
 const alerts=panel('Очередь инцидентов',alertTable(d.incidents,t),paged(f,c.incidents))
 const events=panel('Журнал событий',eventsTable(d.events,t),paged(f,c.events),'events')
 const currentView=panel('Последнее известное состояние',current(d,t),button('state-export','Экспорт','download','link'),'current')
 let content=''
 if(f.synthetic)content+='<div class="notice warn">Синтетические данные. События рабочего контура исключены из выборки.</div>'
 if(!c.events&&s!=='assets'&&s!=='incidents')content+='<div class="notice">'+icon('alert')+'За указанный период нет событий. Статус защиты по этой выборке не установлен.</div>'
 content+=stats(d)
 if(['assets','network'].includes(s))content+=connectionBar(d,me)
 if(s==='overview'){
    content+=plots+panel('Инциденты',alertTable(d.incidents.slice(0,6),t,true),jump('Все инциденты','incidents'))+
      '<div class="duo equal">'+panel('Охват источников',flowTable(d.assets,t),jump('Состояние SIEM','health'))+panel('Площадки и зоны',topology(d,me),jump('АСУ ТП','ot'))+'</div>'
    content+=panel('Последние события',eventsTable(d.events.slice(0,8),t),jump('В журнал','reports'),'events')
 } else if(s==='ot')content+=panel('Топология зон',topology(d,me),jump('Реестр','assets'))+panel('Узлы и сегменты',assetTable(d),paged(f,c.assets))+panel('Охват источников',flowTable(d.assets,t,true))+events
 else if(s==='incidents')content+=alerts+plots+events
 else if(s==='assets')content+=panel('Реестр активов',assetTable(d),paged(f,c.assets))+
     panel('Ожидаемые потоки',flowTable(d.assets,t,true),me.native?button('add-asset','Добавить актив','plus','link'):'')+events
 else if(s==='reports')content+=reportTools(d,me)+events+alerts
 else if(s==='health')content+=health(d,t)+events
 else if(s==='network')content+=plots+panel('Сетевые события',network(d,t),paged(f,c.events),'events')+alerts
 else{
   if(s==='usb')content+='<div class="notice">'+icon('eye')+'Первые 120 секунд после запуска сборщик отмечает присутствие СНИ. Файловый доступ не подтверждает завершение копирования.</div>'
   if(s==='accounts')content+='<div class="notice">'+icon('time')+'Порог наблюдения определяется площадкой. Срок по политике показывается отдельно. Неполные и устаревшие снимки исключены из итогов.</div>'
   content+=currentView+(s==='usb'?usbSessions(d,t):'')+plots+events+alerts
 }
 return content
}
