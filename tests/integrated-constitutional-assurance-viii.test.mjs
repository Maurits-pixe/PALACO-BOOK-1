import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {checkPortableAssuranceBinding,buildIntegratedAssuranceVIII,reverifyIntegratedAssuranceVIII} from '../scripts/integrated-constitutional-assurance-viii.mjs';
import {encodePortableEvidence,verifyPortableEvidence} from '../scripts/cross-platform-evidence-compatibility.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
test('phase 270 portable binding rejects independently signed but unrelated evidence',()=>{
  const base={digest:'a'.repeat(64),encoded:'original assurance VII'},report='canonical crash report',crash='b'.repeat(64);
  const {publicKey,privateKey}=generateKeyPairSync('ed25519'),der=publicKey.export({format:'der',type:'spki'}),signer=sha(der);
  const row=(kind,id,body)=>[kind,id,sha(body),Buffer.from(body).toString('base64')];
  const rows=[row('ASSURANCE',base.digest,base.encoded),row('CRASH_REPORT',crash,report)];
  function bundle(entries){
    const encoded=encodePortableEvidence(1,base.digest,signer,entries);
    return verifyPortableEvidence(encoded,sha(encoded),1,base.digest,signer,der.toString('hex'),sign(null,Buffer.from(encoded),privateKey).toString('hex'));
  }
  assert.doesNotThrow(()=>checkPortableAssuranceBinding(bundle(rows),base,report,crash));
  for(const changed of [[rows[0]],[rows[0],row('CRASH_REPORT',crash,'unrelated report')],
    [row('ASSURANCE',base.digest,'unrelated assurance'),rows[1]],
    [rows[0],row('CRASH_REPORT','c'.repeat(64),report)],
    [...rows,row('NONCE_ISSUANCE','d'.repeat(64),'extra')]])
    assert.throws(()=>checkPortableAssuranceBinding(bundle(changed),base,report,crash),/portable content binding mismatch/);
});
test('phase 270 rejects invalid capture and context before network access',async()=>{
  const run=input=>buildIntegratedAssuranceVIII('missing','missing','missing','missing',input,'a'.repeat(64));
  await assert.rejects(run(new Proxy({},{})),/Invalid VIII input/);
  const getter={};Object.defineProperty(getter,'vii',{enumerable:true,get(){throw Error('must not invoke');}});
  await assert.rejects(run(getter),/Missing VIII input/);
  const cycle={};cycle.self=cycle;
  await assert.rejects(run(cycle),/Invalid VIII input/);
  await assert.rejects(run({oversize:'x'.repeat(12*1024*1024+1)}),/VIII field limit/);
  const nonce='a'.repeat(64),marker='b'.repeat(64);
  const input={vii:{operational:{base:{storage:Array(4).fill('x'),revocation:Array(4).fill('x'),registry:Array(6).fill('x')},freshness:['x','y',nonce,1000]},
    crash:Array(10).fill('x'),markerDigest:marker},crashReport:'report',
    nonceHistory:[[],[],'x','x',1,'x','x','x','x'],monitoring:[[],'x',2000,300000],
    portable:Array(7).fill('x'),incidentPins:[],cgroup:'/palaco'};
  await assert.rejects(run(input),/trusted time mismatch/);
  input.monitoring[2]=1000;
  await assert.rejects(run(input),/nonce history binding mismatch/);
  await assert.rejects(reverifyIntegratedAssuranceVIII('x','0'.repeat(64)),/commitment mismatch/);
});

test('phase 271 bounds object keys and rejects malformed cross-layer tuples before I/O',async()=>{
  const nonce='a'.repeat(64),marker='b'.repeat(64);
  const input={vii:{operational:{base:{storage:Array(4).fill('x'),revocation:Array(4).fill('x'),registry:Array(6).fill('x')},freshness:['x','y',nonce,1000]},
    crash:Array(10).fill('x'),markerDigest:marker},crashReport:'report',
    nonceHistory:[[[nonce,'x','x',marker]],[['x','x','x','x','x',Array(18).fill('x')]],'x','x',1,'x','x','x','x'],
    monitoring:[[],'x',1000,300000],portable:Array(7).fill('x'),incidentPins:[],cgroup:'/palaco'};
  const run=(v=input,root='missing')=>buildIntegratedAssuranceVIII(root,'missing','missing','missing',v,'a'.repeat(64));
  await assert.rejects(run({...input,['x'.repeat(129)]:1}),/Invalid VIII object key/);
  await assert.rejects(run({...input,[Symbol('hidden')]:1}),/Invalid VIII object key/);
  await assert.rejects(run({...input,['__proto__']:1}),/Invalid VIII object key/);
  const hidden={...input};Object.defineProperty(hidden,'secret',{get(){throw Error('must not invoke');}});
  await assert.rejects(run(hidden),/Missing VIII input/);
  await assert.rejects(run(input,''),/Invalid VIII root/);
  await assert.rejects(run({...input,vii:{...input.vii,operational:{...input.vii.operational,freshness:[]}}}),/Invalid VIII tuple/);
  const bad=[...input.nonceHistory];bad[0]=[null];
  await assert.rejects(run({...input,nonceHistory:bad}),/Invalid VIII tuple/);
  const many=[...input.nonceHistory];many[0]=Array(65).fill(bad[0]);many[1]=Array(65).fill(input.nonceHistory[1][0]);
  await assert.rejects(run({...input,nonceHistory:many}),/VIII nonce history limit/);
});
