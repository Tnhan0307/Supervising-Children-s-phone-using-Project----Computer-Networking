import test from 'node:test';
import assert from 'node:assert/strict';
import {ApiClient, escapeHTML, duration, dateRange, reportCSV, initialPolicy} from '../../dashboard/static/core.js';
import {groupUsageByWeek} from '../../dashboard/static/charts.js';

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

test('first policy has independent schedules and all six categories', () => {
  const policy = initialPolicy();
  assert.equal(policy.schedule.allowed.length, 7);
  assert.ok(policy.schedule.allowed.every(day => day.length === 48));
  assert.equal(new Set(policy.category_rules.map(rule => rule.category)).size, 6);
  assert.equal(policy.schedule.allowed[0][14], true);
  policy.schedule.allowed[0][14] = false;
  assert.equal(policy.schedule.allowed[1][14], true);
  assert.equal(initialPolicy().schedule.allowed[0][14], true);
});
test('weekly totals split on Monday and keep the selected dates across years', () => {
  const rows = [
    {day: '2026-12-27', active_sec: 60, blocked_count: 1},
    {day: '2026-12-28', active_sec: 180, blocked_count: 0},
    {day: '2026-12-31', active_sec: 120, blocked_count: 2},
    {day: '2027-01-01', active_sec: 240, blocked_count: 3},
    {day: '2027-01-04', active_sec: 0, blocked_count: 0},
  ];
  assert.deepEqual(groupUsageByWeek(rows), [
    {day: '2026-12-27', end_day: '2026-12-27', active_sec: 60, blocked_count: 1},
    {day: '2026-12-28', end_day: '2027-01-01', active_sec: 540, blocked_count: 5},
    {day: '2027-01-04', end_day: '2027-01-04', active_sec: 0, blocked_count: 0},
  ]);
  assert.deepEqual(groupUsageByWeek([]), []);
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
