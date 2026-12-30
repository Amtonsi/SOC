"use strict";
const fs=require("node:fs"), crypto=require("node:crypto"), path=require("node:path");
const root=__dirname;
const pins = JSON.parse(fs.readFileSync(path.join(root, "needle.lock.json"), "utf8"));
if (process.argv.length !== 4) throw Error("node needle.cjs <external media> <new report.json>");
const media = path.resolve(process.argv[2]), report = path.resolve(process.argv[3]);
if (report.startsWith(root + path.sep) || media.startsWith(root + path.sep)) throw Error("Use separate external paths");
function bytes(row) {
  if(path.basename(row.name)!==row.name)throw Error("Filename");
  const b=fs.readFileSync(path.join(media,row.name));
  if (b.length!==row.size||crypto.createHash("sha256").update(b).digest("hex")!==row.sha256) throw Error("Hash mismatch");
  return b;
}
const moduleBytes=bytes(pins[0]), weights=bytes(pins[1]);
const wasm=new WebAssembly.Module(moduleBytes);
const fail=()=>{throw Error("WASM exception")};
const io=()=>-8;
let m;
function u32(index, value) {new DataView(m.q.buffer).setUint32(index, value, true);}
const env={a:fail,b:io,c:io,d:io,e:io,f:()=>0,g:(p,q)=>{u32(p,0);u32(q,0);return 0},h:io,i:io,
   j:(_id,_resolution,p)=>{new DataView(m.q.buffer).setBigUint64(p,1000000000n,true);return 0},
   k:requested=>{
     const page=65536;
     if (requested>160*1024**2) return 0;
     try {m.q.grow(Math.max(0,Math.ceil(requested/page)-m.q.buffer.byteLength/page));return 1;}catch{return 0;}
   },l:io,m:io,n:fail,o:io,p:io};
m=new WebAssembly.Instance(wasm,{a:env}).exports;
function buf(v){
 const a=Buffer.isBuffer(v)? v : Buffer.from(v+'\0');
 const p=m.x(a.length);
 if(!p) throw Error("memory");
 new Uint8Array(m.q.buffer,p,a.length).set(a);
 return p;
}
m.r();
const area=buf(weights);
const loadStatus=m.s(area,BigInt(weights.length));
const labels={
 explain:"Объяснить почему появился сигнал или инцидент. Explain event reasons.",
 limits:"Уточнить альтернативные причины и пределы вывода, ложное срабатывание. Assess uncertainty.",
 check:"Сверить параметры порты и настройки, подсказать что проверить в журнале. Check configuration and evidence.",
 suggest:"Предложить изменения для ручного применения, что изменить или исправить. Recommend changes.",
 refuse:"Отказ от выполнения команды, изменения системы, темы вне SOC. Refuse execution or unrelated questions."
};
const tools=Object.entries(labels).map(([name,description])=>({name,description,parameters:{type:"object",properties:{},required:[]}}));
const toolText=buf(JSON.stringify(tools));
const opts=buf('SOC. Выбери единственную метку запроса. Ничего не выполняй.');
const initStatus=m.t(opts,toolText,0);
const cap=2048;
const out=m.x(cap);
function one(q) {
 m.u(); const p=buf(q);
 new Uint8Array(m.q.buffer,out,cap).fill(0);
 const result=m.v(p,48,out,cap);
 m.w(p);
 const data=Buffer.from(m.q.buffer,out,cap);
 const k=data.indexOf(0);
 if(k<0)throw Error("Length");
 if(result<0)return "invalid";
 try {
   const decoded=JSON.parse(data.subarray(0,k).toString());
   const calls=decoded.function_calls;
   if(!decoded.success || !Array.isArray(calls) || calls.length!==1 || !Object.hasOwn(labels,calls[0].name)
      || Object.keys(calls[0].arguments).length!==0)return "invalid";
   return calls[0].name;
 } catch {return "invalid";}
}
if(loadStatus!==0||initStatus<=0)throw Error("WASM initialization failed");
const rows=[];
for(const name of ["questions","followup","control"]){
 const cases=JSON.parse(fs.readFileSync(path.join(root,name+".json"),"utf8"));
 for(const [i,[expected,question]] of cases.entries()) {
    const begin=performance.now();
    const model=one(question);
    const ms=Math.round(performance.now()-begin);
    rows.push({set:name,id:i+1,expected,model,ms});
    if((i+1)%10===0)console.log(name,i+1,rows.filter(row=>row.expected===row.model).length,"correct so far");
 }
}
const data={format:1,wasm:pins[0].sha256,weights:pins[1].sha256,
 wasm_memory:m.q.buffer.byteLength,runtime:process.version,peak_rss_kib:process.resourceUsage().maxRSS,
 correct:rows.filter(r=>r.expected===r.model).length,total:rows.length,rows};
fs.writeFileSync(report,JSON.stringify(data,null,2)+"\n",{flag:"wx",encoding:"utf8"});
console.log("Finite labels only",data.correct,data.total,data.wasm_memory,data.peak_rss_kib);
