import test from 'node:test';
import assert from 'node:assert/strict';
import {ApiClient, escapeHTML, duration, dateRange, reportCSV, initialPolicy, startCodeCountdown} from '../../dashboard/static/core.js';
import {groupUsageByWeek} from '../../dashboard/static/charts.js';

test('escape HTML, duration and inclusive date ranges',()=>{
  assert.equal(escapeHTML('<img onerror="x">'), '&lt;img onerror=&quot;x&quot;&gt;');
  assert.equal(duration(4440),'1h 14p');
  assert.deepEqual(dateRange('2026-12-10',7),{start_day:'2026-12-04',end_day:'2026-12-10'});
});

test('code countdown catches up after tab suspension and expires at the server deadline', () => {
  let now = Date.parse('2026-12-26T00:00:00Z');
  let tick, cancelled = 0, expired = 0, text;
  const stop = startCodeCountdown('2026-12-26T00:10:00Z', value => { text = value; },
    () => { expired++; }, {
      now: () => now,
      schedule: callback => { tick = callback; return 42; },
      cancel: id => { assert.equal(id, 42); cancelled++; }
    });
  assert.equal(text, '10:00');
  now += 530500;
  tick();
  assert.equal(text, '01:10');
  now += 69500;
  tick();
  assert.equal(text, '00:00');
  assert.equal(expired, 1);
  assert.equal(cancelled, 1);
  stop();
  assert.equal(cancelled, 1);
});

test('closing a countdown cancels it; expired or invalid codes never start a timer', () => {
  let cancelled = 0;
  const stop = startCodeCountdown('2026-12-26T00:10:00Z', () => {}, () => {}, {
    now: () => Date.parse('2026-12-26T00:00:00Z'),
    schedule: () => 7, cancel: () => { cancelled++; }
  });
  stop(); stop();
  assert.equal(cancelled, 1);
  for (const expires of ['invalid', '2026-12-25T00:00:00Z']) {
    let text, expired = 0;
    startCodeCountdown(expires, value => { text = value; }, () => { expired++; }, {
      now: () => Date.parse('2026-12-26T00:00:00Z'),
      schedule: () => { assert.fail('Expired codes must not start an interval'); }
    });
    assert.equal(text, '00:00');
    assert.equal(expired, 1);
  }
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
