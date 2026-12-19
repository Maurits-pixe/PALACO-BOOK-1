import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync, unlinkSync, mkdirSync, readFileSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { encodeExternalAnchorRegistry } from '../scripts/external-trust-anchor-registry.mjs';
import { encodeHistoricalCheckpoint } from '../scripts/signed-historical-checkpoint.mjs';
import { candidateQuarantineCheckpoint } from '../scripts/quarantine-history.mjs';
import { createRecoveryChallengeRegistry } from '../scripts/recovery-challenge-registry.mjs';
import { encodeGovernanceReviewEnvelope, digestGovernanceReviewEnvelope } from '../scripts/run-tests-bounded.mjs';
import { encodeChallengeIssuance, verifyChallengeIssuance } from '../scripts/challenge-issuance-custody.mjs';
import { persistIssuanceEvidence, readIssuanceEvidence } from '../scripts/durable-issuance-evidence.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(role){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  const der=publicKey.export({format:'der',type:'spki'});
  return {privateKey,entry:{role,fingerprint:sha(der),publicKeyHex:der.toString('hex')}};
}
const signature=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
test('phase 246 publishes signed issuance exclusively and independently reverifies persisted evidence',()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-issuance-'));
  try{
    const authority=pair('CUSTODY'),checkpointSigner=pair('CHECKPOINT'),custodian=pair('CUSTODY');
    const registry=encodeExternalAnchorRegistry(1,[checkpointSigner.entry,custodian.entry]);
    const rd=sha(registry),rs=signature(registry,authority);
    const previousDigest='1'.repeat(64),firstDigest='a'.repeat(64),secondDigest='b'.repeat(64),generation=2;
    const comparisonDigest=createHash('sha256').update('PALACO-BOOK1-GOVERNANCE-COMPARISON-SHA256-V1\0'+
      'previous='+previousDigest+'\ngeneration=2\nfirst='+firstDigest+'\nsecond='+secondDigest+'\n').digest('hex');
    const body=encodeGovernanceReviewEnvelope({generation,previousDigest,firstDigest,secondDigest,
      comparisonDigest,selectedNextDigest:firstDigest,observedDigest:previousDigest,lockPresent:true});
    const incident=digestGovernanceReviewEnvelope(body);
    const path=join(root,incident+'.quarantine');
    writeFileSync(path,body);
    const history=[incident],anchor=candidateQuarantineCheckpoint(history);
    const prev=encodeHistoricalCheckpoint(1,'0'.repeat(64),0,'0'.repeat(64),rd,checkpointSigner.entry.fingerprint);
    const pin=sha(prev),next=encodeHistoricalCheckpoint(2,pin,1,anchor.head,rd,checkpointSigner.entry.fingerprint);
    const ns=signature(next,checkpointSigner);
    const challenge=createRecoveryChallengeRegistry().register(root,history,1,anchor.head,incident);
    const make=(cp=sha(next),signer=custodian.entry.fingerprint)=>encodeChallengeIssuance(challenge.id,incident,anchor.head,1,challenge.nonce,cp,rd,signer);
    const encoded=make();
    const check=(e=encoded,sig=signature(e,custodian),digest=sha(e),checkpointSig=ns)=>
      verifyChallengeIssuance(e,digest,sig,root,history,prev,pin,next,checkpointSig,registry,rd,1,authority.entry.publicKeyHex,authority.entry.fingerprint,rs);
    const result=check();
    assert.equal(result.id,challenge.id);
    assert.equal(result.authorization,'DENY');
    assert.equal(result.recoveryExecution,'BLOCKED');
    assert.equal(result.independence,'UNVERIFIED');
    assert.throws(()=>check(encoded,'0'.repeat(128)),/signature/);
    assert.throws(()=>check(encoded,signature(encoded,custodian),'0'.repeat(64)),/commitment/);
    assert.throws(()=>check(make('0'.repeat(64))),/checkpoint mismatch/);
    const wrong=make(sha(next),checkpointSigner.entry.fingerprint);
    assert.throws(()=>check(wrong,signature(wrong,checkpointSigner)),/not registered/);
    assert.throws(()=>check(encoded,signature(encoded,custodian),sha(encoded),'0'.repeat(128)),/checkpoint signature/);
    assert.throws(()=>encodeChallengeIssuance(challenge.id,incident,anchor.head,1,'0'.repeat(64),sha(next),rd,custodian.entry.fingerprint),/challenge commitment/);
    const store=join(root,'issuance-store');mkdirSync(store);
    const args=[history,prev,pin,next,ns,registry,rd,1,authority.entry.publicKeyHex,authority.entry.fingerprint,rs];
    const saved=persistIssuanceEvidence(store,root,encoded,sha(encoded),signature(encoded,custodian),...args);
    const target=join(store,challenge.id+'.issuance');
    const original=readFileSync(target);
    const read=()=>readIssuanceEvidence(store,root,challenge.id,saved.storageDigest,...args);
    assert.equal(read().storageDigest,saved.storageDigest);
    assert.equal(read().authorization,'DENY');
    assert.throws(()=>persistIssuanceEvidence(store,root,encoded,sha(encoded),signature(encoded,custodian),...args),/EEXIST/);
    assert.deepEqual(readFileSync(target),original);
    writeFileSync(target,'tampered');
    assert.throws(read,/commitment mismatch/);
    writeFileSync(target,original);
    assert.throws(()=>readIssuanceEvidence(store,root,challenge.id,'0'.repeat(64),...args),/commitment mismatch/);
    unlinkSync(target);symlinkSync(path,target);
    assert.throws(read);
    unlinkSync(target);writeFileSync(target,original);
    unlinkSync(path);
    assert.throws(read);
    assert.throws(()=>check());
  }finally{rmSync(root,{recursive:true,force:true});}
});
