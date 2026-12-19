import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { encodeExternalAnchorRegistry, verifyExternalAnchorRegistry } from '../scripts/external-trust-anchor-registry.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(role){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  const der=publicKey.export({format:'der',type:'spki'});
  return {privateKey,entry:{role,publicKeyHex:der.toString('hex'),fingerprint:sha(der)}};
}
test('phase 232 verifies a canonical externally pinned registry and rejects substitutions',()=>{
  const authority=pair('CUSTODY'), checkpoint=pair('CHECKPOINT'), transition=pair('TRANSITION');
  const entries=[checkpoint.entry,transition.entry];
  const encoded=encodeExternalAnchorRegistry(1,entries);
  assert.equal(encodeExternalAnchorRegistry(1,[...entries].reverse()),encoded);
  const digest=sha(encoded), signature=sign(null,Buffer.from(encoded),authority.privateKey).toString('hex');
  const check=(body=encoded,id=digest,generation=1,key=authority.entry.publicKeyHex,fp=authority.entry.fingerprint,sig=signature)=>
    verifyExternalAnchorRegistry(body,id,generation,key,fp,sig);
  const result=check();
  assert.equal(result.authorization,'DENY');
  assert.equal(result.independence,'UNVERIFIED');
  assert.ok(Object.isFrozen(result.entries[0]));
  assert.throws(()=>check(encoded,digest,2),/generation/);
  assert.throws(()=>check(encoded,'0'.repeat(64)),/commitment/);
  assert.throws(()=>check(encoded,digest,1,checkpoint.entry.publicKeyHex),/authority/);
  assert.throws(()=>check(encoded,digest,1,authority.entry.publicKeyHex,authority.entry.fingerprint,'0'.repeat(128)),/signature/);
  assert.throws(()=>encodeExternalAnchorRegistry(1,[checkpoint.entry,{...checkpoint.entry,role:'TIME'}]),/overlapping/);
  assert.throws(()=>encodeExternalAnchorRegistry(1,[{...checkpoint.entry,role:'UNKNOWN'}]),/role/);
  assert.throws(()=>encodeExternalAnchorRegistry(1,[{...checkpoint.entry,fingerprint:'0'.repeat(64)}]),/fingerprint/);
  const overlap=encodeExternalAnchorRegistry(1,[authority.entry]);
  assert.throws(()=>check(overlap,sha(overlap),1,authority.entry.publicKeyHex,authority.entry.fingerprint,sign(null,Buffer.from(overlap),authority.privateKey).toString('hex')),/overlap/);
  const getter={...checkpoint.entry};Object.defineProperty(getter,'role',{get(){throw Error('getter executed');}});
  assert.throws(()=>encodeExternalAnchorRegistry(1,[getter]),/property/);
  assert.throws(()=>encodeExternalAnchorRegistry(1,new Proxy(entries,{})),/entries/);
});
