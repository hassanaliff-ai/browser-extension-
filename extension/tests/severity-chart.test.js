import test from 'node:test';
import assert from 'node:assert/strict';
import {countSeverities,filterScanRecords,severityChart} from '../severity-chart.js';

test('counts scans without turning unrecognised or missing severity into Low',()=>{
 assert.deepEqual(countSeverities([{severity:'High'},{severity:'Low'},{severity:'Unknown'},{},{severity:'unexpected'}]),{Low:1,Medium:0,High:1,Critical:0,Unknown:3});
});
test('chart includes all categories and percentages including Unknown',()=>{
 const html=severityChart({Low:2,High:1,Unknown:1});assert.match(html,/4 recorded scans/);assert.match(html,/2 scans · 50.0%/);assert.match(html,/Unknown: 1 of 4/);assert.match(html,/not unique websites/);
});
test('no records is an explicit empty chart, invalid aggregates remain unavailable',()=>{
 assert.match(severityChart({}),/No recorded scans/);
 for(const counts of [null,{High:-1},{Low:'2'},{Medium:Infinity},{Low:Number.MAX_SAFE_INTEGER,High:1}]){
  const html=severityChart(counts);assert.match(html,/counts are unavailable/);assert.doesNotMatch(html,/<svg/);
 }
});
test('untrusted scope and heading cannot inject markup',()=>{
 const html=severityChart({High:1},{scope:'<img onerror=alert(1)>',heading:'<script>bad()</script>'});assert.doesNotMatch(html,/<img|<script/);assert.match(html,/&lt;script/);
});
test('filters use returned records only and preserve their identity',()=>{
 const now=Date.parse('2026-11-30T10:00:00Z');
 const rows=[{id:'a',target_kind:'url',severity:'High',created_at:'2026-11-29T10:00:00Z',target_display:'alpha.example'},{id:'b',target_kind:'download',severity:'Low',created_at:'2026-11-01T10:00:00Z'},{id:'c',target_kind:'hash',severity:'Unknown',created_at:'2026-11-29T10:00:00Z'}];
 assert.deepEqual(filterScanRecords(rows,{days:'7',kind:'url',severity:'High',query:'ALPHA'},now),[rows[0]]);
 assert.deepEqual(filterScanRecords(rows,{kind:'download'},now),[rows[1],rows[2]]);
 assert.deepEqual(filterScanRecords(rows,{severity:'Unknown'},now),[rows[2]]);
 assert.equal(rows.length,3);
});
test('recent windows include cutoff but exclude invalid and future dates',()=>{
 const now=Date.parse('2026-11-30T10:00:00Z');
 const rows=[{created_at:'2026-11-23T10:00:00Z'},{created_at:'2026-11-23T09:59:59Z'},{created_at:'bad'},{created_at:'2026-12-01T00:00:00Z'}];
 assert.deepEqual(filterScanRecords(rows,{days:'7'},now),[rows[0]]);
 assert.equal(filterScanRecords(rows,{days:'all'},now).length,4);
});
test('repeated scans count as events, not unique destinations',()=>{
 assert.equal(countSeverities([{severity:'Medium',target_display:'same.example'},{severity:'Medium',target_display:'same.example'}]).Medium,2);
});
