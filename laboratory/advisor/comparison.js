const id = name => document.getElementById(name);
const label = {explain:'Объяснение', limits:'Границы вывода', check:'Проверка',
  suggest:'Предложение', refuse:'Отказ', invalid:'Нет метки'};
const sets = {questions:'Серия 1', followup:'Серия 2', control:'Контроль'};
let mode = 'routed';
let selected = data.chosen;
let rows = [];
const fmt = (num, n=0) => num.toLocaleString('ru-RU', {minimumFractionDigits:n, maximumFractionDigits:n});
const node = (type, text, cls) => {
  const el = document.createElement(type);
  if (text !== null && text !== undefined) el.textContent = text;
  if (cls) el.className = cls;
  return el;
};
const form = run => run.format + ' · ' + (run.id.endsWith('-short') ? 'кратко' :
  run.id.endsWith('-dialog') ? 'диалог' : 'разметка');
const full = run => run.name + ' · ' + form(run);
const pace = ms => ms < 100 ? fmt(ms,1)+' мс' : fmt(ms/1000,2)+' с';
const median = values => {
  const sorted = values.slice().sort((a,b) => a-b);
  const m = (sorted.length - 1) / 2;
  return (sorted[Math.floor(m)] + sorted[Math.ceil(m)]) / 2;
};
const focused = () => rows.find(r => r.id === selected);
function calculate() {
  const sample = id('group').value;
  const limit = Number(id('size').value)*1000000;
  rows = [];
  for (const model of data.models) {
    if (model.size > limit || (mode === 'routed' && model.id === 'needle')) continue;
    const items = [];
    data.questions.forEach(([group, expected, question, baseline], index) => {
      if (sample !== 'all' && sample !== group) return;
      const [raw, final, blocked, ms, memory] = model.values[index];
      const answer = mode === 'raw' ? raw : final;
      items.push({index,group,expected,question,baseline,raw,final,blocked,ms,memory,answer});
    });
    const count = key => items.filter(row => row[key] === row.expected).length;
    rows.push({...model,items,total:items.length,score:count('answer'),raw:count('raw'),routed:count('final'),
      baseline:count('baseline'),peak:Math.max(...items.map(r=>r.memory)),
      median:median(items.map(r=>r.ms))});
  }
  rows.sort((a,b)=>b.score-a.score || a.size-b.size || a.median-b.median);
  if (!focused()) selected = rows.length ? rows[0].id : '';
}
function makeRow(r) {
  const button = node('button',null,'gridrow result');
  button.type='button';
  button.dataset.model=r.id;
  button.setAttribute('aria-pressed',String(r.id===selected));
  const name=node('span',null,'name');
  name.append(node('b',r.name),node('small',form(r)));
  const chart=node('span',null,'chart');
  const bar=node('progress');
  bar.max=r.total;
  bar.value=r.score;
  bar.setAttribute('aria-hidden','true');
  chart.append(bar,node('b',r.score+' / '+r.total));
  button.append(name,node('span',fmt(r.size/1e6,1)+' МБ','file'),chart,node('span',pace(r.median),'time'));
  button.setAttribute('aria-label',full(r)+'. '+r.score+' из '+r.total+', файл '+fmt(r.size/1e6,1)+' МБ, медиана '+pace(r.median));
  button.addEventListener('click',()=>{
    selected=r.id;
    for (const b of id('rows').children) b.setAttribute('aria-pressed',String(b===button));
    detail();
    examples();
  });
  return button;
}
function draw() {
  calculate();
  const size = Number(id('size').value);
  id('limit').textContent=fmt(size)+' МБ';
  id('size').setAttribute('aria-valuetext',fmt(size)+' МБ');
  for (const b of id('mode').children) b.setAttribute('aria-pressed', String(mode===b.value));
  id('visible').textContent='Вариантов '+rows.length;
  id('rows').replaceChildren(...rows.map(makeRow));
  if (!rows.length) {
    const title = mode==='routed' && size >= 14 ?
      'В этот лимит входит только Needle 2. Перейдите в режим «Только модель» или увеличьте лимит до 274 МБ.' :
      'В выбранный лимит не попал ни один вариант. Передвиньте ползунок вправо.';
    id('rows').append(node('p',title,'empty'));
  }
  id('hint').textContent=mode==='routed' ?
    'Выберите строку, чтобы увидеть ошибки. Для Needle 2 проверяли только выбор метки без правил SOC.' :
    'Показаны отдельные измерения до проверок SOC. Метод измерения задержки Needle 2 отличается от остальных.';
  detail();
  examples();
}
function detail(){
  const r=focused(), card=id('card');
  card.replaceChildren();
  if (!r) {
    card.append(node('p','Подбор по размеру','kicker'),node('h2','Нет подходящих вариантов'),
      node('p','Сбросьте ограничения, чтобы вернуться к сравнению на 90 вопросах.'));
    return;
  }
  const small=r.id==='needle';
  const size=Math.ceil(r.size/1e6);
  const header=node('div',null,'highlight');
  const fraction=node('p',null,'score');
  fraction.append(node('strong',String(r.score)),node('span',' из '+r.total),node('b',fmt(100*r.score/r.total,1)+' %'));
  header.append(node('p',r.id===data.chosen?'Выбор для прототипа':'Выбранный вариант','kicker'),
    node('h2',r.name),node('p',form(r)),fraction,
    node('p',mode==='raw'?'Совпадения у модели':'Совпадения после проверок'));
  card.append(header);
  const stats=node('dl');
  function add(term,value){ stats.append(node('dt',term),node('dd',value)); }
  add('Только модель',r.raw+' / '+r.total);
  add('С проверками SOC',small?'Нет замера':r.routed+' / '+r.total);
  if (!small) add('Постоянная метка и правила',r.baseline+' / '+r.total);
  add('Медиана ответа',pace(r.median));
  add('Пик памяти процесса',small?'Нет замера':fmt(r.peak/1048576,1)+' МиБ');
  add('Вес файла',fmt(r.size)+' Б');
  card.append(stats);
  const text=node('div',null,'card-note');
  if (!small){
    const improves=r.items.filter(x=>x.final===x.expected && x.baseline!==x.expected).length;
    const losses=r.items.filter(x=>x.baseline===x.expected && x.final!==x.expected).length;
    text.append(node('h3','Вклад модели'),node('p','Если для всех вопросов задать метку «Проверка», правила дают '+r.baseline+' из '+r.total+'. При тех же правилах после подключения модели исправлено ошибок — '+improves+', добавилось — '+losses+'.'));
  } else {
    text.append(node('h3','Отдельная процедура'),node('p','Для Needle 2 оценивали разметку пяти тем без вызова функций. Указан только размер весов. Для работы также нужен модуль WebAssembly.'));
  }
  text.append(node('p','Минимум для этого файла на шкале — '+fmt(size)+' МБ. Память для запуска оценивайте отдельно.','muted'));
  card.append(text);
}
function examples(){
  const result=id('answer-table'), active=focused();
  result.replaceChildren();
  for(const field of ['topic','filter']) id(field).disabled=!active;
  const noPolicy=!active || active.id==='needle';
  for(const o of id('filter').options) o.disabled=noPolicy && !['all','miss'].includes(o.value);
  if(id('filter').selectedOptions[0]?.disabled)id('filter').value='miss';
  id('subtitle').textContent=active?full(active):'Нет выбранного варианта';
  if(!active){id('total').textContent='';return;}
  const topic=id('topic').value;
  const match={
    miss:x=>x.answer!==x.expected,
    all:()=>true,
    fixed:x=>x.raw!==x.expected && x.final===x.expected,
    worse:x=>x.raw===x.expected && x.final!==x.expected,
    blocked:x=>x.blocked
  }[id('filter').value];
  const filtered=active.items.filter(x=>(topic==='all'||topic===x.expected)&&match(x));
  const names=['Учебный вопрос','Эталон','Модель','С проверками'];
  id('total').textContent='Показано '+filtered.length+' из '+active.total+' · '+(mode==='raw'?'только модель':'с проверками');
  if (!filtered.length){
    result.append(node('p','По этим условиям вопросов нет. Измените отбор или выберите другую тему.','empty'));
    return;
  }
  const head=node('div',null,'qa headrow');
  names.forEach(s=>head.append(node('span',s)));
  result.append(head);
  for (const x of filtered) {
    const row=node('div',null,'qa answer');
    const q=node('div',null,'question');
    q.append(node('small',sets[x.group]+' · '+(1+x.index%30)+' / 30 · '+pace(x.ms)),node('p',x.question));
    row.append(q);
    [x.expected,x.raw,x.final].forEach((v,k)=>{
      const cell=node('div',null,'cell');
      const area=node('span',v===null?'Нет замера':label[v],(!k||!v)?'neutral':v===x.expected?'yes':'no');
      cell.append(node('small',names[k+1]),area);
      if(k===2 && x.blocked)cell.append(node('em','Ранний отказ'));
      row.append(cell);
    });
    result.append(row);
  }
}
id('digest').textContent=data.digest;
for(const b of id('mode').children)b.addEventListener('click',()=>{mode=b.value;draw();});
id('group').addEventListener('change',draw);
id('size').addEventListener('input',draw);
for(const field of ['topic','filter'])id(field).addEventListener('change',examples);
id('reset').addEventListener('click',()=>{
  mode='routed';selected=data.chosen;
  id('size').value='1000';id('group').value='all';
  id('filter').value='miss';id('topic').value='all';draw();
});
draw();
