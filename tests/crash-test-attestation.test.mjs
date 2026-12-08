import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync,writeFileSync,rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash,generateKeyPairSync,sign } from 'node:crypto';
import { encodeCIArtifactProvenance } from '../scripts/ci-artifact-provenance.mjs';
import { encodeCrashTestAttestation,verifyCrashTestAttestation } from '../scripts/crash-test-attestation.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  const der=publicKey.export({format:'der',type:'spki'});
  return {privateKey,key:der.toString('hex'),fp:sha(der)};
}
const sig=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
test('phase 253 binds exact crash scenario declarations to pinned CI artifact provenance',()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-crash-attestation-'));
  try{
    const observer=pair(),attestor=pair(),other=pair();
    const artifact=Buffer.from('synthetic crash evidence'),path=join(root,'artifact');
    writeFileSync(path,artifact);
    const fields=['repository','repositoryId','commit','workflowId','runId','attempt','artifactId','artifactDigest','size','signer'];
    const values=['Maurits-pixe/PALACO-BOOK-1',1,'a'.repeat(40),2,3,1,4,sha(artifact),artifact.length,observer.fp];
    const provenance=encodeCIArtifactProvenance(...values);
    const expected=Object.fromEntries(fields.map((k,i)=>[k,values[i]]));
    expected.provenanceDigest=sha(provenance);
    const body=encodeCrashTestAttestation(sha(provenance),sha(artifact),values[2],attestor.fp);
    const check=(encoded=body,p=attestor,digest=sha(encoded),signature=sig(encoded,p),pins=expected,ps=sig(provenance,observer))=>
      verifyCrashTestAttestation(encoded,digest,signature,p.key,p.fp,provenance,ps,observer.key,pins,path);
    const result=check();
    assert.deepEqual(result.scenarios,['BEFORE_LINK','AFTER_LINK','AFTER_DIRECTORY_SYNC']);
    assert.equal(result.scenarioStatus,'ATTESTED_PASS');
    assert.equal(result.artifactScenarioSemantics,'NOT_PARSED');
    assert.equal(result.independentExecution,'UNVERIFIED');
    assert.equal(result.authorization,'DENY');
    assert.equal(result.recoveryExecution,'BLOCKED');
    assert.throws(()=>check(body,attestor,'0'.repeat(64)),/commitment mismatch/);
    assert.throws(()=>check(body,attestor,sha(body),'0'.repeat(128)),/signature/);
    assert.throws(()=>check(body,other),/scenario or provenance mismatch/);
    const overlap=encodeCrashTestAttestation(sha(provenance),sha(artifact),values[2],observer.fp);
    assert.throws(()=>check(overlap,observer),/key overlap/);
    assert.throws(()=>check(body.replace('AFTER_LINK','OTHER_LINK')),/scenario or provenance mismatch/);
    assert.throws(()=>check(body.replace('"PASS"','"FAIL"')),/scenario or provenance mismatch/);
    assert.throws(()=>check(body.replace('PROCESS_TERMINATION_ONLY','POWER_LOSS')),/scenario or provenance mismatch/);
    assert.throws(()=>check(encodeCrashTestAttestation(sha(provenance),sha(artifact),'b'.repeat(40),attestor.fp)),/scenario or provenance mismatch/);
    assert.throws(()=>check(body,attestor,sha(body),sig(body,attestor),{...expected,attempt:2}),/Provenance commitment mismatch/);
    assert.throws(()=>check(body,attestor,sha(body),sig(body,attestor),expected,'0'.repeat(128)),/provenance signature/);
    writeFileSync(path,Buffer.alloc(artifact.length,65));
    assert.throws(()=>check(),/Artifact digest mismatch/);
  }finally{rmSync(root,{recursive:true,force:true});}
});
