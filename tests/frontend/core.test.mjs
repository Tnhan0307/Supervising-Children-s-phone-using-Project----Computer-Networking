import test from 'node:test';
import assert from 'node:assert/strict';
import {ApiClient, escapeHTML, duration, dateRange, reportCSV} from '../../dashboard/static/core.js';

test('escape HTML, duration and inclusive date ranges',()=>{
  assert.equal(escapeHTML('<img onerror="x">'), '&lt;img onerror=&quot;x&quot;&gt;');
  assert.equal(duration(4440),'1h 14p');
  assert.deepEqual(dateRange('2026-12-10',7),{start_day:'2026-12-04',end_day:'2026-12-10'});
});
test('CSV protects spreadsheet formula injection',()=>{
  const csv=reportCSV({child_id:'id',timezone:'UTC',days:[],top_apps:[{subject:'=HYPERLINK("bad")',duration_sec:60}],top_domains:[]});
  assert.ok(csv.startsWith('\ufeff'));
  assert.ok(csv.includes("'=HYPERLINK"));
});
test('write retry preserves idempotency key and sends CSRF',async()=>{
  const calls=[];
  const api=new ApiClient(async(url,options)=>{calls.push(options);if(calls.length===1)throw new TypeError('offline');return {ok:true,json:async()=>({completed:true})};});
  api.csrf='fixture';
  await api.request('/x',{method:'POST',body:{x:1}});
  assert.equal(calls.length,2);
  assert.equal(calls[0].headers['Idempotency-Key'],calls[1].headers['Idempotency-Key']);
  assert.equal(calls[0].headers['X-CSRF-Token'],'fixture');
});
