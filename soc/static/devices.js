// Портал показывает только разрешённые сервером изменения и их фактические значения.
import {esc,n,icon,button,empty,labels,list,text} from './common.js'

const actions={
 'intake.update':'Правила подключения изменены',
 'zabbix.link':'Узел Zabbix добавлен',
 'syslog.create':'Новый источник Syslog','wazuh.create':'Новая рабочая станция',
 'syslog.identify':'Уточнён тип устройства','syslog.conflict':'Конфликт источников',
 'wazuh.netbios':'Имя NetBIOS','wazuh.address':'Адрес АРМ','wazuh.conflict':'Конфликт АРМ','wazuh.connect':'Первое подключение АРМ',
 'asset.update':'Карточка изменена','asset.create':'Актив добавлен',
 'package.create':'Пакет АРМ выдан','package.failed':'Проверьте выдачу пакета'
}
const fields={...labels,limit:'Лимит регистраций',agents:'Регистрация АРМ',port_514:'Приём на порту 514',
 source_ip:'Сервер приёма',syslog_udp:'Порт Syslog UDP',syslog_tcp:'Порт Syslog TCP',syslog_tls:'Порт Syslog TLS',synthetic:'Тестовый поток',confirmed_at:'Первая связь',zabbix:'Узел Zabbix',family:'Канал',peer:'Отправитель или ID',adapter:'Адаптер',platform:'Платформа',
 reported:'Заявленное имя',model:'Семейство',first_transport:'Первый транспорт',profile:'Разрешённая сеть',
 enabled:'Приём в SOC',agent:'Агент Wazuh',network:'Сеть',id:'Идентификатор',kind:'Тип',os:'ОС'}
const choices={'modern':'Windows 10, 11 и Server','win7':'Windows 7','xp':'Windows XP','linux':'Linux · RPM x86_64'}

export function notices(z){
 return z.unseen?'Новых устройств · '+n(z.added)+'　Непросмотренных изменений · '+n(z.unseen):'Непросмотренных изменений нет'
}
export function connectionBar(d,me){
 const copy=notices(d.device_changes||{})
 return `<section class="devicebar" aria-label="Подключение устройств">
   <div class="devicebar-summary"><span>${icon('pulse',21)}</span><div><strong>Подключение устройств</strong><small id="device-summary" role="status" aria-live="polite">${esc(copy)}</small></div></div>
   <div class="row wrap">${button('device-changes','Изменения','list','tool')}
   ${me.native?button('connect-device','Подключить','plus','primary'):''}</div></section>`
}

export function arrival(c,dates){
 if(!c)return '<small>Ожидается первое подключение</small>'
 const issue=c.action.endsWith('.failed')||c.action.endsWith('.conflict')
 const label=issue?'Проверить':c.action==='package.create'?'В журнал':'Карточка'
 return `<div><small>${esc(actions[c.action]||c.action)} · ${dates(c.moment)}</small><strong>${esc(c.netbios||c.name)}</strong>${c.netbios&&c.netbios!==c.name?`<small>${esc(c.name)} · ${esc(c.asset)}</small>`:''}</div>
  ${button(issue||c.action==='package.create'?'device-changes':'asset',label,'next','link',c.asset)}`
}

export function registration(c,me,filter,{field,choose}){
 const p=c.policy, allowed=p.profiles.length?p.profiles:Object.keys(me.sites).length===1?
  c.allowed.map(network=>({network,site:Object.keys(me.sites)[0],zone:'IT',segment:'Сеть '+network})):[]
 const port=p.port_514?514:c.ports.syslog_udp
 const sites=Object.fromEntries(Object.entries(me.sites).map(([key,value])=>[key,value.label]))
 const initial=filter.site||allowed[0]?.site||Object.keys(sites)[0]
 const assigned=allowed.find(x=>x.site===initial&&!x.synthetic)
 const details=allowed.map(x=>`<li><code>${esc(x.network)}</code><span>${esc(sites[x.site])} · ${esc(x.zone)} · ${esc(x.segment)}${x.synthetic?' · Тестовый Syslog':''}</span></li>`).join('')
 return `<div class="welcome-device">
 <span class="device-label">${icon('network')} Коммутатор или межсетевой экран</span>
 <p>Укажите адрес SOC в настройках Syslog устройства. После первого корректного сообщения сервер создаст карточку и маршрут приёма.</p>
 <div class="syslog-host">
  <div><small>Сервер Syslog</small><strong>${esc(c.host)}</strong></div>
  ${button('copy-host','','file','tool',c.host,'Скопировать адрес сервера')}
  <div><small>Порт UDP</small><strong>${esc(port)}</strong></div>
 </div>
 ${!p.syslog||!allowed.length?'<p class="device-alert">Автоматический приём не настроен. Проверьте профили сетей и площадок.</p>':''}
 ${me.native?button('advisor-connection','Проверить подключение с ИИ','advisor','advisor-link'):''}
 <details><summary>Разрешённые сети · ${n(allowed.length)}</summary>
 <ul class="device-networks">${details}</ul>
 <p class="subtle">Для сетей с несколькими площадками действует наиболее точный префикс. Явные маршруты имеют приоритет. Для устройств за общим адресом требуется отдельный маршрут.</p>
 ${c.reserved?.length?'<p>Заняты явными маршрутами · '+esc(c.reserved.join(', '))+'</p>':''}
 <p>UDP ${esc([...new Set([port,c.ports.syslog_udp])].join(', '))} · TCP ${esc([...new Set([...(p.port_514?[514]:[]),c.ports.syslog_tcp])].join(', '))} · TLS ${esc(c.ports.syslog_tls)}</p>
 </details>
 <div id="device-live" class="device-live" role="status" aria-live="polite"><small>Проверяем последние подключения…</small></div>
 <form id="network-file">
  <div class="pair">${choose('model','Формат настройки',{ios:'Cisco IOS / IOS XE',asa:'Cisco ASA',generic:'Параметры Syslog'},'ios')}
   <div id="out-interface" hidden>${field('interface','Интерфейс ASA','inside','text','maxlength="48" required')}</div>
  </div>
  <div id="initial-trap">
   <label class="checkbox"><input type="checkbox" name="initial"> Первичная настройка Cisco с уровнем informational</label>
   <small>Уровень влияет на другие серверы Syslog. Для действующей настройки оставьте поле пустым.</small>
  </div>
  <button class="tool" type="submit">${icon('download')}Скачать настройки Syslog</button>
 </form></div>
 <div class="welcome-device">
 <span class="device-label">${icon('monitor')} Рабочая станция</span>
 <p>Установите персональный пакет на одном новом АРМ. Имя NetBIOS сервер получит из Windows при подключении. Для уже зарегистрированного агента карточка появится после подтверждения Wazuh.</p>
 ${!p.agents?'<p class="device-alert">Автоматическая регистрация АРМ выключена.</p>':
 `<form id="arm-file">
   <div class="pair">${choose('platform','Операционная система',choices,'modern')}
     ${field('name','Название в SOC','','text','autocomplete="off" maxlength="64" placeholder="Необязательно"')}</div>
   <div class="pair">${choose('site','Площадка',sites,initial)}${choose('zone','Зона',{IT:'IT',OT:'OT',DMZ:'DMZ'},filter.zone||assigned?.zone||'IT')}</div>
   <div class="pair">${field('segment','Сегмент',filter.segment||assigned?.segment||'АРМ','text','required maxlength="96"')}
     ${field('address','Фиксированный IP','','text','placeholder="Автоматически" maxlength="15" autocomplete="off"')}</div>
   <p class="subtle" id="netbios-hint">На Windows имя NetBIOS появится автоматически при первом сборе данных ОС.</p>
   <p class="subtle" id="media-status"></p>
   <p class="device-alert">Один архив для одного АРМ. Он содержит личный ключ. Сохраните архив в защищённую папку. Повторная выдача этого ключа недоступна.</p>
   <button type="submit" class="primary">${icon('download')}Создать АРМ и скачать ZIP</button>
 </form>`}
 </div>
 <div class="row wrap">${button('device-changes','Журнал изменений','list','link')}${button('device-export','Выгрузить настройки','download','link')}${button('add-asset','Добавить вручную','plus','link')}</div>`
}

export function deviceCard(a,me){
 const b=a.binding
 return `${b?`<section class="device-card">
   <span class="device-label">${icon(b.family==='syslog'?'network':'monitor')}
   ${b.family==='syslog'?'Обнаружено по Syslog':b.first_transport==='package'?'Индивидуальный пакет АРМ':'Обнаружено через Wazuh'}</span>
   ${list({'Приём в SOC':a.enabled?'Включён':'Отключён','Источник':b.family==='syslog'?b.peer:'Wazuh № '+b.peer,
       'Адаптер':b.adapter,'Способ регистрации':b.first_transport==='package'?'Пакет АРМ':b.first_transport.toUpperCase(),
       ...(b.first_transport==='package'?{'Первая связь':b.confirmed_at?new Date(b.confirmed_at).toLocaleString('ru-RU',{timeZone:me.timezone}):'Ожидается подключение'}:{}),
       [b.family==='wazuh'?'Имя агента':'Имя источника']:b.reported||'—','Сеть регистрации':b.profile||'—'})}
   ${b.synthetic?'<p class="device-alert">Тестовый поток Syslog. Исключён из рабочих показателей и Zabbix.</p>':''}
   ${b.family==='syslog'?'<p class="subtle">Привязка по сетевому адресу. Имя из сообщения не подтверждает личность отправителя.</p>':''}
   </section>`:''}
   <div class="row wrap">${button('device-changes','История','list','tool',a.id)}
   ${button('device-config','Конфигурация JSON','download','tool',a.id)}
   ${me.native&&b?button('toggle-device',a.enabled?'Отключить приём':'Возобновить приём','pulse','tool',JSON.stringify([a.id,!a.enabled])):''}</div>`
}

function comparison(row){
 const name=row.path.split('/').at(-1)
 const label=row.path.startsWith('/asset/expected/')?'Допуск потока, с':fields[name]||name
 const value=v=>v==null||v===''?'<span class="subtle">—</span>':esc(text(v))
 return `<tr><td>${esc(label)}<code>${esc(row.path)}</code></td><td>${value(row.before)}</td><td>${value(row.after)}</td></tr>`
}

export function historyPanel(data,query,me,dates){
 const rows=data.items.map((c,i)=>{
   const warn=c.action.endsWith('.conflict')||c.action.endsWith('.failed')
   return `<article class="device-log ${warn?'issue':''} ${c.seen?'seen':''}" data-seq="${c.seq}">
    <div class="log-meta"><strong>${esc(actions[c.action]||c.action)}</strong><small>№ ${c.seq} · ${dates(c.moment)}</small></div>
    <h3>${esc(c.name)}</h3>
    <small>${c.action==='intake.update'?'Все площадки':esc(me.sites[c.site]?.label||c.site)+' · '+esc(c.zone)} · ${esc(c.actor)} · ${esc(c.origin)}</small>
    <p>${esc(c.reason)}${warn?' Конфигурация сохранена без изменений.':''}</p>
    ${c.diff.length?`<details ${i===0?'open':''}><summary>Изменения конфигурации · ${n(c.diff.length)}</summary>
    <table class="diff"><thead><tr><th>Поле</th><th>Было</th><th>Стало</th></tr></thead><tbody>${c.diff.map(comparison).join('')}</tbody></table></details>`:''}
    <div class="row wrap">
     ${!c.seen?button('device-seen','Отметить просмотренным','view','tool',c.seq):'<small>Просмотрено · '+dates(c.seen)+'</small>'}
     ${c.asset&&!warn?button('asset','Карточка','next','link',c.asset):''}
    </div>
   </article>`
 }).join('')
 return `<div class="review-head">
   <strong>Без отметки · ${n(data.unseen)}</strong>
   <div class="row wrap">${button('review-filter',query.unseen?'Показать все':'Непросмотренные','filter','tool')}
    ${button('review-refresh','','refresh','tool','','Обновить журнал')}</div>
   </div>
   ${query.asset?`<div class="row wrap">${esc(query.asset)} ${button('device-changes','Все устройства','close','link')}</div>`:''}
   <p class="subtle">Регистрация выполняется автоматически. Отметка о просмотре видна только вам. Журнал охватывает все доступные площадки за всё время.</p>
   <div id="review-update" class="device-alert" role="status" aria-live="polite" hidden data-asset="${esc(query.asset||'')}" data-unseen="${data.unseen}" data-latest="${data.latest||0}">
    Журнал обновился. ${button('review-first','Показать изменения','refresh','link')}
   </div>
   <div id="device-history">${rows||empty('Нет изменений для просмотра','Здесь появятся новые устройства, изменения параметров и конфликты.')}</div>
   <div class="row wrap">${query.before?button('review-first','К началу','up','tool'):''}
   ${data.more?button('review-next','Ранее','next','tool',data.items.at(-1).seq):''}</div>`
}
