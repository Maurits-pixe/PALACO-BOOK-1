import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { encodeExternalAnchorRegistry } from '../scripts/external-trust-anchor-registry.mjs';
import { encodeSignerIndependence, verifySignerIndependence } from '../scripts/signer-independence.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(role){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  const der=publicKey.export({format:'der',type:'spki'});
  return {privateKey,entry:{role,fingerprint:sha(der),publicKeyHex:der.toString('hex')}};
}
const signature=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
test('phase 235 verifies complete signed control-domain declarations without claiming real-world independence',()=>{
  const authority=pair('CUSTODY'), assessor=pair('CUSTODY'), cp=pair('CHECKPOINT'), custody=pair('CUSTODY');
  const registry=encodeExternalAnchorRegistry(1,[cp.entry,custody.entry]);
  const rd=sha(registry),rs=signature(registry,authority);
  const a='a'.repeat(64),b='b'.repeat(64),c='c'.repeat(64),d='d'.repeat(64);
  const entries=[{fingerprint:cp.entry.fingerprint,controlDomain:c},{fingerprint:custody.entry.fingerprint,controlDomain:d}];
  const make=(rows=entries,ad=a,sd=b,fp=assessor.entry.fingerprint)=>encodeSignerIndependence(rd,1,fp,ad,sd,rows);
  const encoded=make();
  const check=(body=encoded,sig=signature(body,assessor),id=sha(body),key=assessor.entry.publicKeyHex,fp=assessor.entry.fingerprint)=>
    verifySignerIndependence(body,id,sig,key,fp,registry,rd,1,authority.entry.publicKeyHex,authority.entry.fingerprint,rs);
  const result=check();
  assert.equal(result.authorization,'DENY');
  assert.equal(result.independence,'UNVERIFIED_IN_REAL_WORLD');
  assert.equal(result.domainSeparation,'ATTESTED_DISTINCT');
  assert.ok(Object.isFrozen(result.entries[0]));
  assert.equal(make([...entries].reverse()),encoded);
  assert.throws(()=>make(entries,a,a),/Overlapping control/);
  assert.throws(()=>make([entries[0],{...entries[1],controlDomain:c}]),/Overlapping control/);
  assert.throws(()=>make([{...entries[0],controlDomain:a},entries[1]]),/Overlapping control/);
  assert.throws(()=>make([entries[0],{...entries[1],fingerprint:entries[0].fingerprint}]),/Overlapping signer/);
  assert.throws(()=>check(make([entries[0]])),/registry mismatch/);
  assert.throws(()=>check(make([entries[0],{...entries[1],fingerprint:'0'.repeat(64)}])),/coverage mismatch/);
  assert.throws(()=>check(encoded,'0'.repeat(128)),/signature/);
  assert.throws(()=>check(encoded,signature(encoded,assessor),'0'.repeat(64)),/commitment/);
  assert.throws(()=>check(encoded,signature(encoded,assessor),sha(encoded),cp.entry.publicKeyHex),/Untrusted/);
  assert.throws(()=>check(encoded,signature(encoded,assessor),sha(encoded),cp.entry.publicKeyHex,cp.entry.fingerprint),/overlap/);
  assert.throws(()=>make(new Proxy(entries,{})),/entries/);
});
