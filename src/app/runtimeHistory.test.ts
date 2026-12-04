import test from 'node:test';
import assert from 'node:assert/strict';
import { appendRuntimeSample, formatUptime, formatMemory, MAX_RUNTIME_SAMPLES, type RuntimeSample } from './runtimeHistory';
const reading={uptimeSec:10,rssMb:100,heapUsedMb:25};
test('runtime history retains only bounded valid samples',()=>{
  let history:RuntimeSample[]=[];
  for(let i=1;i<=40;i++)history=appendRuntimeSample(history,{...reading,uptimeSec:i},i*1000);
  assert.equal(history.length,MAX_RUNTIME_SAMPLES);
  assert.equal(history[0].at,11000);
  assert.deepEqual(appendRuntimeSample(history,{...reading,rssMb:NaN},41000),history);
  assert.deepEqual(appendRuntimeSample(history,{...reading,heapUsedMb:-1},41000),history);
});
test('runtime history resets after process restart or clock reversal',()=>{
  const history=appendRuntimeSample([],reading,2000);
  assert.equal(appendRuntimeSample(history,{...reading,uptimeSec:1},3000).length,1);
  assert.equal(appendRuntimeSample(history,reading,1000).length,1);
  assert.equal(history.length,1);
});
test('runtime labels do not fabricate unavailable metrics',()=>{
  assert.equal(formatUptime(90061),'1d 1h 1m');
  assert.equal(formatUptime(125),'2m 5s');
  assert.equal(formatUptime(-1),'Unavailable');
  assert.equal(formatMemory(12.34),'12.3 MB');
  assert.equal(formatMemory(Infinity),'Unavailable');
});
