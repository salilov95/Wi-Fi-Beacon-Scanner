'use strict';
const assert = require('node:assert/strict');
const docs = require('../wifi_beacon_scanner/web/static/doc.js');
{
  const escape = s => String(s).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');
  const ie = {id:221,len:1,hex:'af',name:'<tag>',fields:[['payload','<script>']],summary:''};
  const b = {bssid:'aa',ssid:'<script>',ie_len:9,ie_tree:[ie,ie],rssi:-60};
  const raw = {bssid:'aa',ssid_hex:'',ie_hex:'dd01afdd01af2d03aa',capability:0,rssi:-60};
  const data = {bss:[b],taken_at:'t'};
  const render = (rows,t='t') => docs.beacon(data,b,{taken_at:t,bss:rows},[],x=>x,escape,'en');
  const report = render([raw]);
  assert.match(report,/Incomplete IE at 0x0006/);
  assert.match(report,/DD 01 AF DD 01 AF 2D 03 AA/);
  assert.equal(report.split('<article ').length,3);
  assert.doesNotMatch(report,/<script>|<tag>/);
  assert.throws(()=>render([raw,raw]));
  assert.throws(()=>render([raw],'other'));
  assert.throws(()=>render([{...raw,ie_hex:'dd01bedd01af2d03aa'}]));
  b.ie_tree=[]; b.ie_len=0;
  assert.match(render([{...raw,ie_hex:''}]),/No complete IEs/);
}
const lab = require('../wifi_beacon_scanner/web/static/lab.js');
const {parse} = require('../wifi_beacon_scanner/web/static/cap.js');
const measurement = require('../wifi_beacon_scanner/web/static/measurement.js');
const first = {revision:1, bss:[{bssid:'a'}], now:100, backend:'windows', last_scan_ms:500,
  measurement:{mode:'confirmed', received:[98], cached:1}};
const next = measurement.merge(first, {revision:1, partial:true, now:110});
assert.equal(next.bss, first.bss);
assert.throws(()=>measurement.merge(first, {revision:2, partial:true}));
assert.equal(measurement.merge(first, {bss:[]}).measurement, undefined);
const lines = measurement.describe(next, 'a', 'sessions', true, 'en').flat().join(' ');
assert.match(lines,/12 s/);
assert.doesNotMatch(measurement.describe({...first, last_scan_ms:null},'a','conn',false,'ru')[0][0],/null/);
assert.match(lines,/Cached rows skipped/);
assert.match(lines,/Pause auto-scan/);
assert.match(measurement.describe({...first, error:'error', taken_at:'x'},'a','conn',false,'ru')[0][0],/предыдущий/);
const valid = {type:'13',validation:'true',names:'radius.example.org',match:'true',roots:1};
assert.deepEqual(lab.trustNotes(valid),[]);
assert.match(lab.trustNotes({...valid,validation:'false'})[0],/отключена/);
assert.match(lab.trustNotes({...valid,validation:'0'})[0],/отключена/);
assert.doesNotMatch(lab.trustNotes({type:'13'})[0],/отключена/);
assert.deepEqual(lab.trustNotes({type:'25'}),[]);
const ie = (id,hex) => ({id,hex,len:hex.split(' ').length,fields:[]});
const row = {band:'5',channel:161,width:20,akm:['FT-802.1X'],ie_tree:[
  ie(59,'76 00'),ie(54,'34 12 01'),ie(70,'02 00 00 00 00'),ie(127,'00 00 08')]};
const rsn = flags => ie(48,'01 00 00 0f ac 04 01 00 00 0f ac 04 01 00 00 0f ac 08 '+flags+' 00');
const audit = (flags,band,akm) => lab.audit({akm,band,ie_tree:[rsn(flags)]});
assert.deepEqual(audit('80','5',['SAE','PSK']).issues,[]);
assert.deepEqual(audit('c0','6',['OWE']).issues,[]);
assert.match(audit('80','6',['OWE']).issues[0],/MFPR/);
assert.match(audit('40','5',['SAE']).issues[0],/MFPC/);
assert.match(audit('00','5',['OWE']).issues[0],/MFPC/);
const missing = lab.audit({band:'6',pmf:'no',ie_tree:[ie(48,'01 00 00')]});
assert.equal(missing.pmf,null);
assert.equal(missing.ft,null);
assert.deepEqual(missing.issues,[]);
const x = lab.audit(row);
assert.equal(x.domain,'0x1234');
assert.ok(x.ft && x.ds && x.nr && x.btm);
assert.match(x.issues[0],/118/);
assert.equal(lab.audit({...row,channel:52}).issues.length,0);
assert.equal(lab.audit({...row,akm:['802.1X']}).ft,false);
assert.equal(lab.audit({ie_tree:[ie(70,'02')]}).nr,null);
assert.equal(lab.explain(ie(195,'00 fc')).fields[0][1],'-2 dBm');
assert.equal(lab.explain(ie(127,'04 00 08 02 00 00 48 40')).fields[0][1],'2, 19, 25, 51, 54, 62');
assert.equal(lab.explain(ie(255,'26 01 00 a4 08 20 a4 08 40 43 08 60 32 08')).fields.length,4);
const he = lab.explain(ie(255,'23 04 00 08 00 00 00 00 20 04 80 02 00 00 00 00 00 00 fa ff fa ff'));
assert.ok(he.fields.find(([k])=>k.endsWith('responder'))[1].startsWith('1'));
assert.ok(he.fields.find(([k])=>k.endsWith('LDPC'))[1].startsWith('1'));
assert.ok(he.fields.find(([k])=>k.endsWith('STBC RX ≤80 MHz'))[1].startsWith('0'));
const s = {result:'ok',bssid:'b',bssid_from:'a',t_start:2,total_ms:12};
assert.deepEqual(lab.metrics([s,{...s,bssid:'a',bssid_from:'b',t_start:5,total_ms:32},
  {...s,result:'fail',total_ms:99}]),{ok:2,returns:1,n:2,p95:32,max:32,mean:22});
assert.equal(lab.metrics([]).n,0);
const back = {...s,bssid:'A',bssid_from:'B',t_start:6};
assert.equal(lab.metrics([s,back]).returns,1);
assert.equal(lab.metrics([s,back],[s,{kind:'connect'},back]).returns,0);
assert.equal(lab.metrics([s,back],[s,back],[{t:4,kind:'disconnected'}]).returns,0);
assert.equal(lab.metrics([s,back],[s,back],[{t:7,kind:'disconnected'}]).returns,1);
assert.match(measurement.describe({...first,loaded_file:true,measurement:null,adapter:'offline'},'a','lab',false,'en')[0][0],/from file/);
assert.match(measurement.describe({...first,taken_at:'x',measured_interface:1,adapter:'USB'},'a','lab',false,'ru',0)[0][0],/другого адаптера/);

function pcap(link, packets, big=false) {
  const view = new DataView(new ArrayBuffer(24+packets.reduce((a,b)=>a+16+b.length,0)));
  const put = (i,x)=>view.setUint32(i,x,!big);
  put(0,0xa1b2c3d4); put(20,link);
  let i = 24;
  for (const [j,p] of packets.entries()) {
    put(i,j); put(i+8,p.length); put(i+12,p.length);
    new Uint8Array(view.buffer,i+16,p.length).set(p);
    i += 16+p.length;
  }
  return view.buffer;
}
const mgmt = (fc,...payload) => [fc,...Array(23).fill(0),...payload];
const frames = [
  mgmt(208,5,4,91),mgmt(208,5,5,91,52,13,2,0,0,0,0,1,0,0,0,0,125,161,9),
  mgmt(208,10,7,5,0,0,0,0),mgmt(208,10,8,5,7,0),
  mgmt(176,2,0,2,0,0,0),mgmt(48,0,0,0,0,0,0,54,3,1,0,1,55,82,...Array(82).fill(0)),
  mgmt(128,...Array(12).fill(0),59,2,125,0,61,1,161)];
for (const big of [false,true]) {
  const result = parse(pcap(105,frames,big));
  assert.equal(result.rows.length,7);
  assert.equal(result.rows[1].pair,'#1 → #2 · 1000 ms');
  assert.match(result.rows[1].detail,/class 125 ch 161/);
  assert.match(result.rows[3].detail,/status 7/);
  assert.match(result.rows[4].name,/FT Authentication/);
  assert.match(result.rows[5].detail,/FTIE/);
  assert.equal(result.rows[6].name,'Beacon');
}
const protectedFrame = frames[0].slice(); protectedFrame[1]=64;
assert.equal(parse(pcap(105,[protectedFrame])).rows.length,0);
assert.equal(parse(pcap(127,[[0,0,8,0,0,0,0,0,...frames[0]]])).rows.length,1);
const eth = Array(12).fill(0);
const eap = [...eth,136,142,2,0,0,6,1,4,0,6,13,32];
assert.match(parse(pcap(1,[eap])).rows[0].detail,/EAP-TLS/);
const echo = (t,i) => [...eth,8,0,69,0,0,28,0,0,0,0,64,1,0,0,192,0,2,t?1:2,192,0,2,t?2:1,t,0,0,0,0,7,0,i];
const stats = parse(pcap(1,[echo(8,1),echo(0,1),echo(8,2),echo(8,3),echo(0,3)])).probes[0];
assert.equal(stats.sent,3); assert.equal(stats.replies,2); assert.equal(stats.gap,3000);
const ng = new Uint32Array([0x0a0d0d0a,28,0x1a2b3c4d,1,0xffffffff,0xffffffff,28,
  1,20,1,65535,20, 6,56,0,0,1000000,24,24,0,0,0,0,0,0,56]);
new Uint8Array(ng.buffer,76,24).set(eap);
assert.equal(parse(ng.buffer).rows[0].time,1);
ng[ng.length-1]=0;
assert.throws(()=>parse(ng.buffer));
assert.throws(()=>parse(pcap(105,frames).slice(0,-1)));
assert.throws(()=>parse(new ArrayBuffer(0)));
// 802.1X reconstruction. Test both XML spellings and missing outcomes.
const {collect} = require('../wifi_beacon_scanner/web/static/eap.js');
const evt = (id,t,cid='1',fields={},ssid='Office')=>({id,t,ssid,
  data:{ConnectionId:cid,DeviceGuid:'nic',...fields}});
const sequence = [
  evt(8000,10),evt(12011,10.3,'1',{EapType:'13'}),evt(12014,10.34),
  evt(12011,11,'2',{EapType:'25'}),evt(12012,12,'2'),evt(12012,13,'1',{DeviceGuid:'other'}),
  evt(12012,20.6),evt(8001,20.65),evt(8003,152),evt(12011,180,'3',{EAPType:'13'}),
  evt(12013,182,'3'),evt(12011,200,'4',{EapType:'13'}),evt(12012,201,'4',{},'Guest')];
const log = {events:sequence.slice().reverse(),tls_times:[20.596]};
const stat = collect(log,'Office');
assert.equal(stat.ok,1);
assert.equal(stat.failed,1);
assert.equal(stat.open,1);
assert.equal(stat.restarts,1);
const early = collect({events:[evt(12011,5,'1',{EapType:13}),evt(12014,4.999,'1',{EapType:13})]},'Office');
assert.equal(early.restarts,1);
assert.equal(early.unpaired,1);
assert.equal(early.rows[0].restarts.length,0);
assert.equal(collect({events:[evt(12014,2),evt(12011,1,'1',{EapType:25})]},'Office').restarts,0);
assert.equal(stat.p95,10300);
assert.equal(stat.rows[2].total,10650);
assert.equal(stat.rows[2].ras,20.596);
assert.equal(stat.rows[2].disconnect,152);
assert.equal(collect({...log,tls_times:[20.59,20.61]},'Office').rows[2].ras,undefined);
assert.equal(collect({...log,events:[evt(12012,20.9,'9',{},'other'),...log.events]},'Office').rows[2].ras,undefined);
assert.equal(collect(log,'').rows.length,0);
assert.equal(collect({events:[evt(12012,2),evt(12011,1,'1',{EapType:13,VendorID:7})]},'Office').ok,0);
assert.equal(collect({events:[evt(12012,400),evt(12011,1,'1',{EapType:13})]},'Office').open,1);
const fs = require('node:fs');
const vm = require('node:vm');
const context = vm.createContext({LANG:'en'});
for (const part of ['eap','doc','lab']) {
  vm.runInContext(fs.readFileSync(require.resolve('../wifi_beacon_scanner/web/static/'+part+'.js'),'utf8'),context);
}
const escaped = s=>String(s??'').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');
const fake = {ssid:'Office',bssid:'<script>bad</script>',ie_tree:[],akm:[]};
const state = {data:{bss:[fake]},sel:fake.bssid,winlog:{events:log.events.map(e=>({...e,
  message:'DO_NOT_EXPORT',data:{...e.data,Identity:'DO_NOT_EXPORT'}}))}};
const labView = vm.runInContext('WbsLab',context);
for (let i=0;i<5;i++) {
  labView.action(String(i),()=>{});
  const view = labView.render(state,escaped,String);
  assert.equal(view.match(/aria-pressed="true"/g).length,1);
  assert.ok(view.includes('data-lab="'+i+'" aria-pressed="true"'));
  assert.doesNotMatch(view,/<script/);
}
const html = vm.runInContext('WbsLab.report',context)(state,escaped);
assert.equal(html.match(/<section /g).length,5);
assert.match(html,/10300/);
assert.match(html,/&lt;script&gt;/);
assert.doesNotMatch(html,/<script|<button|DO_NOT_EXPORT/);
assert.equal(vm.runInContext('WbsLab.report',context)({...state,sel:null},escaped),'');
console.log('AP validation checks passed');
