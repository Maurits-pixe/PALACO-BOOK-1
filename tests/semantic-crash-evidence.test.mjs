import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync,writeFileSync,rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash,generateKeyPairSync,sign } from 'node:crypto';
import { encodeCIArtifactProvenance } from '../scripts/ci-artifact-provenance.mjs';
import { encodeCrashTestAttestation } from '../scripts/crash-test-attestation.mjs';
import { encodeSemanticCrashReport,verifySemanticCrashEvidence } from '../scripts/semantic-crash-evidence.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519'),der=publicKey.export({format:'der',type:'spki'});
  return {key:der.toString('hex'),fp:sha(der),privateKey};
}
const sig=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
test('phase 263 validates all crash report fields and binds semantics to the exact signed artifact',()=>{
  const rows=['BEFORE_LINK','AFTER_LINK','AFTER_DIRECTORY_SYNC'].map((point,i)=>[point,'SIGKILL',true,i!==0,true,i===0?null:true,true]);
  const report=encodeSemanticCrashReport(rows);
  const root=mkdtempSync(join(tmpdir(),'palaco-semantic-crash-'));
  try{
    const observer=pair(),attestor=pair(),path=join(root,'artifact'),commit='a'.repeat(40);
    function fixture(body){
      writeFileSync(path,body);
      const fields=['repository','repositoryId','commit','workflowId','runId','attempt','artifactId','artifactDigest','size','signer'];
      const values=['Maurits-pixe/PALACO-BOOK-1',1,commit,2,3,1,4,sha(body),Buffer.byteLength(body),observer.fp];
      const provenance=encodeCIArtifactProvenance(...values);
      const expected=Object.fromEntries(fields.map((k,i)=>[k,values[i]]));expected.provenanceDigest=sha(provenance);
      const att=encodeCrashTestAttestation(sha(provenance),sha(body),commit,attestor.fp);
      return [att,sha(att),sig(att,attestor),attestor.key,attestor.fp,provenance,sig(provenance,observer),observer.key,expected,path];
    }
    const args=fixture(report),result=verifySemanticCrashEvidence(report,...args);
    assert.equal(result.artifactScenarioSemantics,'VERIFIED_CANONICAL_REPORT');
    assert.equal(result.scenarioStatus,'REPORTED_PASS');
    assert.equal(result.independentExecution,'UNVERIFIED');
    assert.equal(result.authorization,'DENY');
    assert.equal(result.recoveryExecution,'BLOCKED');
    assert.throws(()=>encodeSemanticCrashReport(rows.slice(1)),/row/);
    assert.throws(()=>encodeSemanticCrashReport([rows[1],rows[0],rows[2]]),/semantic mismatch/);
    for(let i=0;i<3;i++)for(let j=1;j<7;j++){
      const changed=rows.map(r=>[...r]);changed[i][j]='INVALID';
      assert.throws(()=>encodeSemanticCrashReport(changed),/semantic mismatch/);
    }
    assert.throws(()=>verifySemanticCrashEvidence(report+' ',...args),/Noncanonical/);
    assert.throws(()=>verifySemanticCrashEvidence(report.replace('PROCESS_TERMINATION_ONLY','POWER_LOSS'),...args),/Noncanonical/);
    assert.throws(()=>verifySemanticCrashEvidence(report,...fixture('unrelated signed artifact')),/artifact digest mismatch/);
    assert.throws(()=>encodeSemanticCrashReport(new Proxy(rows,{})),/Invalid crash report row/);
  }finally{rmSync(root,{recursive:true,force:true});}
});
