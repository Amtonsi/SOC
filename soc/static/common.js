// Текст источников попадает в DOM только после экранирования.
export const esc = value => String(value ?? '').replace(/[&<>"']/g, c =>
  ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))
export const $ = s => document.querySelector(s)
export const n = value => value==null?'—':new Intl.NumberFormat('ru-RU',{maximumFractionDigits:2}).format(value)
export const sections = {
  overview:['Обзор SOC','grid'],ot:['АСУ ТП','factory'],incidents:['Инциденты','alert'],assets:['Активы','box'],
  systems:['Windows и Linux','monitor'],accounts:['Учётные записи','people'],usb:['СНИ и USB','usb'],
  network:['Cisco и сети','network'],protection:['Kaspersky','shield'],integrity:['Целостность и уязвимости','scan'],
  zabbix:['Zabbix','pulse'],health:['Состояние SIEM','server'],reports:['Отчётность','file']
}
export const groups = {overview:'Мониторинг',systems:'Источники',health:'Управление'}
export const roles = {admin:'Администратор',analyst:'Аналитик SOC',ot:'Специалист АСУ ТП',auditor:'Аудитор',operator:'Оператор'}
export const names = {agent:'Агенты Wazuh',windows:'Windows',linux:'Linux',usb:'СНИ и USB',password:'Аудит паролей',policy:'Парольная политика',cisco:'Cisco',syslog:'Syslog',kaspersky:'Kaspersky',json:'Прочие события',soc:'Контур SIEM',integrity:'Целостность',ot:'Датчики АСУ ТП',zabbix:'Zabbix'}
export const statuses = {new:'Новый',investigating:'В работе',waiting:'Ожидание',contained:'Локализован',closed:'Закрыт',false_positive:'Ложное срабатывание'}
export const qualities = {current:'Актуально',ok:'Получено',receipt_time:'Время приёма',unknown:'Нет оценки',gap:'Пропуск',stale:'Устарело',disabled:'Отключён',partial:'Неполные',future:'Из будущего',delayed:'Задержка',missing:'Нет данных',active:'На связи',disconnected:'Нет связи',pending:'Ожидание',never_connected:'Нет подключения',green:'В норме',yellow:'Есть замечания',red:'Недоступно',absent:'Нет источника'}
export const labels = {source:'Источник',title:'Описание',subject:'Объект',site:'Площадка',segment:'Сегмент',asset:'Актив',name:'Имя',netbios:'Имя NetBIOS',zone:'Зона',status:'Статус',owner:'Ответственный',criticality:'Критичность',kind:'Тип',os:'ОС',address:'IP-адрес',agent:'ID агента',zabbix:'Zabbix · ID',kaspersky:'Идентификатор САЗ',action:'Действие',model:'Модель',volume:'Том',serial:'Серийный номер',quality:'Состояние данных',src:'Источник трафика',dst:'Назначение',port:'Порт',dport:'Порт назначения',sport:'Порт источника',code:'Код',priority:'Приоритет',rule:'Правило',created:'Создано',updated:'Изменено',first_seen:'Начало',last_seen:'Последнее событие',occurrences:'Срабатывания',ts:'Время события',received:'Время приёма',indexed:'Индексирование',digest:'SHA-256',sender:'Отправитель',transport:'Канал',role:'Роль',id:'ID',comment:'Комментарий',event:'Событие',evidence:'Свидетельств',policy:'Версия правил',user:'Пользователь',severity:'Уровень',protocol:'Протокол',device_id:'Идентификатор устройства',observed_by:'Наблюдатель',device:'Устройство',acl:'Список доступа',message:'Сообщение',threat:'Угроза',protection:'Защита',product:'Продукт',claim:'Интерпретация',enabled:'Включена',locked:'Блокировка',never_expires:'Бессрочный',age_seconds:'Возраст, с',age_days:'Возраст, дней',username:'Учётная запись',record:'Запись журнала',provider:'Поставщик',channel:'Журнал',event_id:'Событие',path:'Путь',approved:'Согласовано',change:'Изменение',approver:'Согласовавший',operator:'Исполнитель',object:'Объект',network:'Сеть',vlan:'VLAN',detail:'Описание',changes:'Изменения'}
const icons={
 grid:'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
 factory:'M3 21V10l6 3V9l6 4V4h4l2 17H3ZM7 17h1m3 0h1m3 0h1',
 alert:'M10.4 4.2 2.5 18A2 2 0 0 0 4.3 21h15.4a2 2 0 0 0 1.8-3L13.6 4.2a1.8 1.8 0 0 0-3.2 0ZM12 9v5m0 3h.01',
 box:'M3 7l9-5 9 5v10l-9 5-9-5zM3 7l9 5 9-5m-9 5v10M7 5l9 5',
 monitor:'M3 4h18v13H3zM8 21h8m-4-4v4',
 people:'M8 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8ZM2 21v-2a5 5 0 0 1 5-5h2a5 5 0 0 1 5 5v2m1-17a4 4 0 0 1 0 8m2 2a5 5 0 0 1 5 5v2',
 usb:'M7 8h10v9a4 4 0 0 1-4 4h-2a4 4 0 0 1-4-4zM9 8V3h6v5m-5 4h4',
 network:'M9 3h6v5H9zm3 5v5m-7 4v-4h14v4M2 17h6v4H2zm14 0h6v4h-6z',
 shield:'M12 2 3.5 5v6c0 5 4 9 8.5 11 4.5-2 8.5-6 8.5-11V5zM8 12l3 3 5-6',
 scan:'M3 8V4h5m8 0h5v4m0 8v4h-5M8 20H3v-4m0-4h18M8 8h8m-8 8h4',
 pulse:'M2 12h5l3-9 4 18 3-9h5',
 server:'M3 4h18v6H3zm0 10h18v6H3zM6 7h.1M6 17h.1m4-10h6m-6 10h6',
 file:'M5 3h9l5 5v13H5ZM14 3v6h5M9 13h6m-6 4h6',
 search:'M18 10.5A7.5 7.5 0 1 1 3 10.5a7.5 7.5 0 1 1 15 0ZM16 16l5 5',
 moon:'M20.5 14A9 9 0 0 1 10 3a9.3 9.3 0 1 0 10.5 11Z',
 sun:'M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0ZM12 2v2m0 16v2M2 12h2m16 0h2M5 5l1 1m12 12 1 1M5 19l1-1M18 6l1-1',
 view:'M6 3h12v18l-6-4-6 4z',close:'M5 5l14 14M5 19 19 5',menu:'M3 5h18M3 12h18M3 19h18',
 up:'M5 19 19 5M6 5h13v13',next:'M9 5l7 7-7 7',prev:'M15 5l-7 7 7 7',down:'m6 9 6 6 6-6',
 download:'M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5',settings:'M3 7h4m4 0h10M3 17h9m5 0h4M7 5h4v4H7zm5 10h5v4h-5z',
 time:'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0ZM12 6v6l4 2',
 refresh:'M20 11a8 8 0 1 0-1.8 6M20 5v6h-6',
 filter:'M3 5h18l-7 8v6l-4 2v-8z',plus:'M4 12h16m-8-8v16',
 eye:'M2 12q10-16 20 0-10 16-20 0ZM15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0Z',
 check:'m4 12 5 5L20 6',focus:'M3 3h18v18H3zM12 7v6m0 3h.01',
 logout:'M11 3H4v18h7m-2-9h12m-4-4 4 4-4 4',
 bars:'M5 20v-7m7 7V4m7 16V9',
 list:'M3 5h2m3 0h13M3 12h2m3 0h13M3 19h2m3 0h13',
 bell:'M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9M10 21h4',
 key:'M12 9a5 5 0 1 0-3 4.6L12 17h3v3h5v-4l-8-7Z',
 lock:'M5 10h14v11H5zm3 0V7a4 4 0 0 1 8 0v3m-4 4v3',
 advisor:'M4 3h16a2 2 0 0 1 2 2v11a2 2 0 0 1-2 2H9l-5 4v-4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2Zm8 3 1.3 3.2 3.2 1.3-3.2 1.3L12 15l-1.3-3.2-3.2-1.3 3.2-1.3Z',
}
export function icon(k,size=18){return '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.75" width="'+size+'" height="'+size+'" aria-hidden="true"><path d="'+(icons[k]||icons.grid)+'"/></svg>'}
export const button=(action,label,ic='',cls='',value='',title='')=>'<button type="button" data-action="'+action+'" data-value="'+esc(value)+'" class="'+cls+'" '+(title?'title="'+esc(title)+'" aria-label="'+esc(title)+'"':'')+'>'+(ic?icon(ic):'')+esc(label)+'</button>'
export const opts=(dict,current,placeholder)=> (placeholder!=null?'<option value="">'+esc(placeholder)+'</option>':'')+Object.entries(dict).map(([k,v])=>'<option value="'+esc(k)+'" '+(String(current)===k?'selected':'')+'>'+esc(v)+'</option>').join('')
export function tone(state){
 if(['ok','current','active','closed','green'].includes(state))return 'good'
 if(['gap','stale','partial','yellow','waiting','pending','never_connected','delayed','new','future'].includes(state))return 'warn'
 if(['red','disconnected'].includes(state))return 'bad'
 if(['investigating','contained'].includes(state))return 'blue'
 return 'dim'
}
export const badge=(state,title)=>'<span class="badge '+tone(state)+'"><i></i>'+esc(title||statuses[state]||qualities[state]||state||'Нет данных')+'</span>'
export const priorities=['','Критический','Высокий','Средний','Низкий']
export const prio=(p,full=false)=>'<span class="priority p'+Number(p)+'" title="'+esc(priorities[p])+'"><i></i>P'+Number(p)+(full?' · '+esc(priorities[p]):'')+'</span>'
export const item=(type,id,title,cls='link')=>button(type,String(title??id),'',cls,id)
export const empty=(msg='По выбранным условиям нет данных',text='Проверьте период, фильтры и поступление сведений от источника.')=>'<div class="empty">'+icon('scan',26)+'<strong>'+esc(msg)+'</strong><span>'+esc(text)+'</span></div>'
export const table=(headers,rows,alt='')=>rows.length?'<div class="tablebox" tabindex="0"><table><thead><tr>'+headers.map(x=>'<th>'+esc(x)+'</th>').join('')+'</tr></thead><tbody>'+rows.map(cs=>'<tr>'+cs.map(x=>'<td>'+x+'</td>').join('')+'</tr>').join('')+'</tbody></table></div>':(alt||empty())
export const panel=(title,inner,action='',classes='')=>'<section class="panel '+classes+'"><div class="ph"><h2>'+esc(title)+'</h2>'+action+'</div>'+inner+'</section>'
export const text=(v)=>v==null?'—':typeof v==='boolean'?v?'Да':'Нет':typeof v==='object'?JSON.stringify(v):String(v)
export const list=(v)=>'<dl class="facts">'+Object.entries(v).map(([k,x])=>'<dt>'+esc(labels[k]||k)+'</dt><dd>'+esc(text(x))+'</dd>').join('')+'</dl>'
export const code=v=>'<pre>'+esc(JSON.stringify(v,null,2))+'</pre>'
