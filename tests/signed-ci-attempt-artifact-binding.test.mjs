import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {encodeCIArtifactProvenance,verifyCIArtifactProvenance} from '../scripts/ci-artifact-provenance.mjs';
import {encodeCIAttemptArtifactBinding,verifyCIAttemptArtifactBinding} from '../scripts/signed-ci-attempt-artifact-binding.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519'),der=publicKey.export({format:'der',type:'spki'});
  return {fp:sha(der),key:der.toString('hex'),privateKey};
}
const sig=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
test('phase 274 rejects cross-attempt and cross-job artifact substitution',()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-attempt-'));
  try{
    const original=pair(),observer=pair(),other=pair();
    const artifact=Buffer.from('synthetic attempt-specific artifact'),path=join(root,'artifact');
    writeFileSync(path,artifact);
    const expected={repository:'Maurits-pixe/PALACO-BOOK-1',repositoryId:1,commit:'a'.repeat(40),
      workflowId:2,runId:3,attempt:2,artifactId:4,artifactDigest:sha(artifact),size:artifact.length,signer:original.fp};
    const provenance=encodeCIArtifactProvenance(...Object.values(expected));
    expected.provenanceDigest=sha(provenance);
    const ps=sig(provenance,original);
    const proof=verifyCIArtifactProvenance(provenance,ps,original.key,expected,path);
    const job=5,body=encodeCIAttemptArtifactBinding(proof,ps,job,observer.fp),pin=sha(body);
    const signature=sig(body,observer);
    const check=(b=body,p=pin,s=signature,k=observer.key,o=observer.fp,j=job,pe=expected)=>
      verifyCIAttemptArtifactBinding(b,p,s,k,o,j,provenance,ps,original.key,pe,path);
    const result=check();
    assert.equal(result.attempt,2);
    assert.equal(result.jobId,5);
    assert.equal(result.artifactAttemptBinding,'VERIFIED_SIGNED_OBSERVER_CLAIM');
    assert.equal(result.providerAttemptBinding,'UNVERIFIED');
    assert.equal(result.authorization,'DENY');
    assert.equal(result.recoveryExecution,'BLOCKED');
    assert.throws(()=>check(body,'0'.repeat(64)),/commitment mismatch/);
    assert.throws(()=>check(body,pin,'0'.repeat(128)),/signature/);
    assert.throws(()=>check(body,pin,signature,other.key),/Untrusted attempt observer/);
    assert.throws(()=>check(body,pin,signature,observer.key,observer.fp,6),/identity mismatch/);
    assert.throws(()=>check(body,pin,signature,observer.key,observer.fp,job,{...expected,attempt:1}),/Provenance commitment mismatch/);
    assert.throws(()=>encodeCIAttemptArtifactBinding(proof,ps,job,original.fp),/Distinct attempt observer/);
    assert.throws(()=>encodeCIAttemptArtifactBinding(proof,ps,0,observer.fp),/Invalid attempt job/);
    assert.throws(()=>encodeCIAttemptArtifactBinding({...proof,attempt:1},ps,job,observer.fp),/provenance commitment mismatch/);
    const substituted=encodeCIAttemptArtifactBinding(proof,'0'.repeat(128),job,observer.fp);
    assert.throws(()=>check(substituted,sha(substituted),sig(substituted,observer)),/identity mismatch/);
    assert.throws(()=>encodeCIAttemptArtifactBinding(new Proxy(proof,{}),ps,job,observer.fp),/Invalid attempt binding object/);
    writeFileSync(path,Buffer.alloc(artifact.length,65));
    assert.throws(()=>check(),/Artifact digest mismatch/);
  }finally{rmSync(root,{recursive:true,force:true});}
});
