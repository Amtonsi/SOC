// Состояние разбора существует только в открытой панели. Тексты API не являются разметкой.
const via={reference:'Справка SOC',policy:'Фильтр запросов',guard:'Проверка запроса',model:'Модель выбрала тему'}
const errors={
 403:'Нет доступа к этой проверке. Проверьте сеанс и права учётной записи.',
 404:'Запись недоступна. Закройте панель и обновите выборку.',
 409:'Для этого инцидента пока нет разбора. Можно выбрать справку по правилу.',
 422:'Проверьте поля и формулировку вопроса. Следующий вопрос начнёт новый разбор.',
 429:'Достигнут лимит вопросов. Повторите позже.'
}
function problem({status,message}){
 if(status===503){
   if(message==='Локальный помощник не подключён.')return 'ИИ-помощник не подключён. Остальные разделы SOC доступны.'
   if(message==='Помощник занят. Повторите вопрос чуть позже.')return 'Помощник занят. Повторите запрос через несколько секунд.'
 }
 return errors[status]||'ИИ-помощник временно недоступен. Остальные разделы SOC доступны.'
}
function node(tag,text,cls){
 const el=document.createElement(tag)
 if(text!=null)el.textContent=text
 if(cls)el.className=cls
 return el
}

function answer(result,question){
 const card=node('article')
 const refused=result.intent==='refuse'
 card.append(node('p',refused?'Запрос отклонён':question,'advisor-sent'))
 const info=[result.focus,result.source].filter(Boolean).join(' · ')
 if(info)card.append(node('p',info,'advisor-origin'))
 if(result.title&&!refused)card.append(node('h3',result.title))
 if(!result.sections?.length)throw Error()
 for(const {heading,items} of result.sections){
   const part=node('section')
   part.append(node('h4',heading))
   if(items.length===1)part.append(node('p',items[0]))
   else{
     const list=node('ol')
     for(const message of items)list.append(node('li',message))
     part.append(list)
   }
   card.append(part)
 }
 for(const diff of result.diffs||[]){
   const delta=node('section',null,'advisor-diff')
   delta.append(node('h4',diff.field),node('p','Сейчас · '+diff.old),
      node('p','Предложение · '+diff.new),node('small',diff.warning))
   card.append(delta)
 }
 card.append(node('p',[result.reference,via[result.via],'Настройки не изменены'].filter(Boolean).join(' · '),'advisor-source'))
 return card
}

export function createAdvisor(dialog,api){
 let pending=null
 function cancel(){
   pending?.abort()
   pending=null
 }
 function close(){
   cancel()
   if(dialog.open)dialog.close()
   dialog.replaceChildren()
 }
 dialog.addEventListener('close',()=>{if(!dialog.open)close()})
 dialog.addEventListener('cancel',event=>{event.preventDefault();close()})
 dialog.addEventListener('click',event=>{
   if(event.target===dialog&&event.clientX<dialog.getBoundingClientRect().left)close()
 })

 // Одна операция на панель. Смена контекста отменяет и чтение настроек, и ожидание модели.
 async function request(path,body,success,failure){
   cancel()
   const op=pending=new AbortController()
   const timer=setTimeout(()=>op.abort(),body?58000:12000)
   try{
     const result=await api(path,body?'POST':'GET',body,op.signal)
     if(pending===op&&dialog.open)success(result)
   }catch(error){
     if(pending!==op||!dialog.open)return
     // После отзыва доступа в панели не остаются даже заголовки и адреса.
     if(error.status===403||(body&&error.status===404)){
       const notice=node('p',errors[error.status])
       notice.setAttribute('role','alert')
       dialog.querySelector('#advisor-scroll').replaceChildren(notice)
       dialog.querySelector('#advisor-compose').remove()
       dialog.querySelector('#advisor-close').focus()
     }else failure(error.status,problem(error))
   }finally{
     clearTimeout(timer)
     if(pending===op)pending=null
   }
 }

 function open({id,title,incidents=[],connection=false}={}){
   close()
   dialog.append(document.getElementById('advisor-ui').content.cloneNode(true))
   const get=key=>dialog.querySelector('#advisor-'+key)
   const field=key=>dialog.querySelector('[name="'+key+'"]')
   const modes=dialog.querySelectorAll('[data-mode]')
   const question=get('question'),error=get('error'),status=get('status'),thread=get('thread')
   const caption=get('caption'),prompts=get('prompts'),network=get('connection')
   const rule=field('rule'),incident=field('incident_id'),channel=field('channel')
   let mode,rules,ports,previous='none'
   const agent=()=>['windows','linux'].includes(channel.value)

   function busy(message=''){
     status.textContent=message
     question.readOnly=Boolean(message)
     get('ask').disabled=Boolean(message)
     for(const b of prompts.querySelectorAll('button'))b.disabled=Boolean(message)
   }
   function reset(keepDraft=false){
     cancel()
     previous='none'
     thread.replaceChildren()
     error.textContent=''
     if(!keepDraft)question.value=''
     busy()
   }
   function suggestions(){
     const questions=mode==='connection'?
       ['Проверь настройки подключения','Что нельзя подтвердить?','Предложи правку']:
       [...(mode==='rule'&&rule.value==='usb-access'?
         ['Это доказывает копирование?','Какие журналы сверить?']:
         ['Что означает этот сигнал?','Что проверить сначала?']),
        'Что можно предложить?','Что передать дежурному?']
     const choices=prompts.querySelector('div')
     choices.replaceChildren()
     for(const text of questions){
       const b=node('button',text)
       b.type='button'
       b.onclick=()=>{error.textContent='';question.value=text;question.focus()}
       choices.append(b)
     }
     prompts.hidden=false
   }
   function setChannel(){
     const isAgent=agent()
     field('adapter').parentElement.hidden=isAgent
     field('adapter').disabled=isAgent
     field('enroll').parentElement.hidden=!isAgent
     field('enroll').disabled=!isAgent
     field('target').value=ports[isAgent?'agent':'syslog_'+channel.value]??''
     field('enroll').value=isAgent?ports.enroll??'':''
   }
   function defaults(settings){
     ports={...settings?.ports}
     if(settings?.policy?.port_514)ports.syslog_udp=ports.syslog_tcp=514
     field('destination').value=settings?.host||''
     setChannel()
     network.disabled=false
     busy()
     caption.textContent=(settings?'Сверьте адрес и порты с настройками устройства. ':'Введите адрес и порты вручную. ')+
       'Проверка сравнивает параметры и не подключается к устройству.'
   }
   function context(){
     reset()
     suggestions()
     if(mode==='rule'){
       caption.textContent=rules[rule.value].match
     }else if(mode==='incident'){
       caption.textContent='Помощник объяснит срабатывание и подскажет, что проверить перед передачей смены. Черновик комментария остаётся у вас.'
     }else{
       network.disabled=true
       busy('Читаю параметры приёма SOC…')
       request('/api/onboarding',undefined,defaults,()=>defaults(null))
     }
   }
   function choose(next){
     if(mode===next)return
     mode=next
     for(const b of modes){
       const active=b.dataset.mode===mode
       b.setAttribute('aria-pressed',String(active))
       get(b.dataset.mode).hidden=!active
     }
     // Не переносим адреса источника из предыдущего разбора.
     for(const input of network.querySelectorAll('input'))input.value=''
     for(const select of network.querySelectorAll('select'))select.selectedIndex=0
     ports={}
     network.disabled=true
     caption.textContent=''
     get('help').hidden=mode!=='rule'
     context()
   }
   function target(){
     if(mode==='rule')return {rule:rule.value}
     if(mode==='incident')return {incident_id:incident.value}
     for(const input of network.querySelectorAll('input')){
       if(input.disabled)continue
       if(input.type==='text'){
         const parts=input.value.trim().split('.')
         const valid=parts.length===4&&parts.every(x=>/^(0|[1-9]\d{0,2})$/.test(x)&&Number(x)<256)
         input.setCustomValidity(valid?'':'Введите IPv4 из четырёх чисел от 0 до 255.')
       }
       if(!input.reportValidity())return null
     }
     const data={channel:channel.value,expected:field('expected').value,
       adapter:agent()?channel.value:field('adapter').value,sender:field('sender').value.trim(),
       destination:field('destination').value.trim(),target:field('target').valueAsNumber}
     if(agent())data.enroll=field('enroll').valueAsNumber
     return {connection:data}
   }

   function send(){
     if(pending||get('ask').disabled)return
     error.textContent=''
     const data=target()
     if(!data)return
     const text=question.value.trim().replace(/ +/g,' ')
     if(!/^[А-Яа-яЁёA-Za-z0-9 .,!?\-]{3,220}$/.test(text)||
       /[\wа-яё]+\.[\wа-яё]+|\d{6}|(?:\d+[. ]){3}\d+|(?:[0-9a-f]{4}-){2}|[a-z]{20}/i.test(text)){
       error.textContent='Задайте вопрос в одну строку от 3 до 220 знаков без адресов и специальных символов.'
       question.focus()
       return
     }
     question.focus({preventScroll:true})
     busy('Разбираю вопрос. Это может занять до минуты…')
     request('/api/advisor/ask',{...data,question:text,previous},result=>{
       const card=answer(result,text)
       previous=result.previous||'none'
       question.value=''
       busy()
       get('help').hidden=true
       if(thread.childElementCount>=6)thread.firstElementChild.remove()
       thread.append(card)
       card.scrollIntoView({block:'start'})
       question.focus({preventScroll:true})
     },(code,message)=>{
       if(code===409||code===422){
         previous='none'
         thread.replaceChildren()
       }
       busy()
       error.textContent=message
       question.focus({preventScroll:true})
     })
   }

   function load(){
     get('heading').focus({preventScroll:true})
     get('loading').textContent='Загружаю правила SOC…'
     get('retry').hidden=true
     request('/api/advisor/catalog',undefined,catalog=>{
       rules=catalog.rules
       const entries=Object.entries(rules)
       if(!entries.length)throw Error()
       for(const [key,entry] of entries)rule.add(new Option(entry.title,key))
       const cases=id?[{id,title}]:incidents
       for(const item of cases)incident.add(new Option(item.id.slice(0,8).toUpperCase()+' · '+item.title,item.id))
       for(const b of modes){
         b.hidden=(b.dataset.mode==='incident'&&!cases.length)||(b.dataset.mode==='connection'&&catalog.connection!==true)
         b.onclick=()=>choose(b.dataset.mode)
       }
       dialog.querySelector('.advisor-modes').hidden=!cases.length&&!catalog.connection
       get('loading').hidden=true
       get('context').hidden=get('compose').hidden=false
       choose(id?'incident':connection&&catalog.connection?'connection':'rule')
     },(_,message)=>{
       get('loading').textContent=message
       get('retry').hidden=false
     })
   }
   get('close').onclick=close
   get('retry').onclick=load
   get('ask').onclick=send
   question.onkeydown=event=>{
     if(event.key==='Enter'&&(event.ctrlKey||event.metaKey)&&!event.isComposing){
       event.preventDefault()
       send()
     }
   }
   network.oninput=event=>{
     reset(true)
     if(event.target===channel)setChannel()
   }
   rule.onchange=incident.onchange=context
   dialog.showModal()
   load()
 }
 return {open,close,get visible(){return dialog.open}}
}
