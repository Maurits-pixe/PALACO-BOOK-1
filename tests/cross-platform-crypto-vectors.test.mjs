import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,createPublicKey,verify} from 'node:crypto';
import {encodePortableEvidence} from '../scripts/cross-platform-evidence-compatibility.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
// RFC 8032 public test vector, never a production key.
test('phase 279 fixed cross-platform cryptographic vectors',()=>{
  const key='302a300506032b6570032100'+'d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a';
  const sig='e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155'+'5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b';
  assert.equal(verify(null,Buffer.alloc(0),createPublicKey({key:Buffer.from(key,'hex'),format:'der',type:'spki'}),Buffer.from(sig,'hex')),true);
  const bytes=Buffer.from('00ff0d0a80','hex'),fp=sha(Buffer.from(key,'hex')),id='a'.repeat(64),ctx='b'.repeat(64);
  const encoded=encodePortableEvidence(1,ctx,fp,[['ASSURANCE',id,sha(bytes),'AP8NCoA=']]);
  const expected='PALACO-BOOK1-PORTABLE-EVIDENCE-V1\n'+JSON.stringify([1,1,ctx,fp,[['ASSURANCE',id,sha(bytes),'AP8NCoA=']]]);
  assert.equal(encoded,expected);
  assert.equal(Buffer.from(encoded).includes(13),false);
  assert.equal(sha('abc'),'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});
