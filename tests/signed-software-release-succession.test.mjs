import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {encodeReleaseCheckpoint,verifyReleaseSuccession} from '../scripts/signed-software-release-succession.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519'),der=publicKey.export({format:'der',type:'spki'});
  return {fp:sha(der),key:der.toString('hex'),privateKey};
}
const sig=(body,p)=>[p.fp,sign(null,Buffer.from(body),p.privateKey).toString('hex')];
test('phase 294 historical release succession enforces dual authorization and permanent retirement',()=>{
  const a=pair(),b=pair(),c=pair(),z='0'.repeat(64),ctx='a'.repeat(64);
  const c1='1'.repeat(40),c2='2'.repeat(40),m1='1'.repeat(64),m2='2'.repeat(64),s1='3'.repeat(64),s2='4'.repeat(64);
  const first=encodeReleaseCheckpoint(1,z,ctx,c1,m1,s1,[a.key,b.key],[]);
  const second=encodeReleaseCheckpoint(2,sha(first),ctx,c2,m2,s2,[b.key,c.key],[a.fp]);
  const r1=[first,[],[sig(first,a),sig(first,b)]],r2=[second,[sig(second,a),sig(second,b)],[sig(second,b),sig(second,c)]];
  const check=(history=[r1,r2],head=sha(second),manifest=m2,source=s2,initial=[a.fp,b.fp])=>verifyReleaseSuccession(history,initial,head,2,ctx,c2,manifest,source);
  const report=check();
  assert.equal(report.generation,2);assert.deepEqual(report.retired,[a.fp]);
  assert.equal(report.authorization,'DENY');assert.equal(report.releasePublication,'NOT_PERFORMED');
  assert.equal(report.distributionBytes,'NOT_VERIFIED_BY_HISTORY');
  assert.throws(()=>check([r1]),/Invalid release tuple/);
  assert.throws(()=>check([r2,r1]),/succession mismatch/);
  assert.throws(()=>check([r1,r2],sha(first)),/external head mismatch/);
  assert.throws(()=>check([r1,r2],sha(second),m1),/content binding mismatch/);
  assert.throws(()=>check([r1,r2],sha(second),m2,s1),/content binding mismatch/);
  assert.throws(()=>check([r1,r2],sha(second),m2,s2,[a.fp,c.fp]),/genesis mismatch/);
  assert.throws(()=>check([r1,[second,[sig(second,a),sig(second,a)],r2[2]]]),/Distinct release signatures/);
  assert.throws(()=>check([r1,[second,r2[1],[sig(second,b),[c.fp,'0'.repeat(128)]]]]),/Invalid release signature/);
  const missing=encodeReleaseCheckpoint(2,sha(first),ctx,c2,m2,s2,[b.key,c.key],[]);
  assert.throws(()=>check([r1,[missing,[sig(missing,a),sig(missing,b)],[sig(missing,b),sig(missing,c)]]],sha(missing)),/retirement continuity/);
  assert.throws(()=>encodeReleaseCheckpoint(3,sha(second),ctx,c2,m2,s2,[a.key,c.key],[a.fp,b.fp]),/revocation overlap/);
  const repeat=encodeReleaseCheckpoint(2,sha(first),ctx,c2,m1,s2,[b.key,c.key],[a.fp]);
  assert.throws(()=>check([r1,[repeat,[sig(repeat,a),sig(repeat,b)],[sig(repeat,b),sig(repeat,c)]]],sha(repeat)),/Repeated release manifest/);
  assert.throws(()=>check(new Proxy([r1,r2],{})),/Invalid release list/);
});
