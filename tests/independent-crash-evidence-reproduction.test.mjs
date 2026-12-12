import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {encodeSemanticCrashReport} from '../scripts/semantic-crash-evidence.mjs';
import {encodeCIArtifactProvenance} from '../scripts/ci-artifact-provenance.mjs';
import {encodeCrashTestAttestation} from '../scripts/crash-test-attestation.mjs';
import {parseReproducedCrashReport,verifyIndependentCrashReproduction} from '../scripts/independent-crash-evidence-reproduction.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const report=encodeSemanticCrashReport(['BEFORE_LINK','AFTER_LINK','AFTER_DIRECTORY_SYNC'].map((p,i)=>[p,'SIGKILL',true,i!==0,true,i===0?null:true,true]));
const line='# PHASE_263_CRASH_REPORT_BASE64 '+Buffer.from(report).toString('base64');
const tap=[line,'# tests 1','# pass 1','# fail 0','# cancelled 0','# skipped 0','# todo 0'].join('\n');
test('phase 275 rejects missing, duplicate and malformed crash reproduction output',()=>{
  assert.equal(parseReproducedCrashReport(tap),report);
  assert.throws(()=>parseReproducedCrashReport(tap.replace(line,'')),/Missing or duplicate/);
  assert.throws(()=>parseReproducedCrashReport(tap+'\n'+line),/Missing or duplicate/);
  assert.throws(()=>parseReproducedCrashReport(tap.replace(line,line+'!')),/base64/);
  assert.throws(()=>parseReproducedCrashReport(tap.replace('# pass 1','# pass 0')),/Incomplete/);
  assert.throws(()=>parseReproducedCrashReport(tap.replace('# skipped 0','# skipped 1')),/Incomplete/);
  assert.throws(()=>parseReproducedCrashReport('x'.repeat(131073)),/output limit/);
});
function pair(){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519'),der=publicKey.export({format:'der',type:'spki'});
  return {fp:sha(der),key:der.toString('hex'),privateKey};
}
const sig=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
test('phase 275 reproduces actual crash scenarios and binds the canonical report',{timeout:45000,skip:process.platform!=='linux'},()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-reproduction-'));
  try{
    const observer=pair(),attestor=pair(),path=join(root,'artifact');
    writeFileSync(path,report);
    const pins={repository:'Maurits-pixe/PALACO-BOOK-1',repositoryId:1,commit:'a'.repeat(40),workflowId:2,runId:3,attempt:1,artifactId:4,artifactDigest:sha(report),size:Buffer.byteLength(report),signer:observer.fp};
    const provenance=encodeCIArtifactProvenance(...Object.values(pins));pins.provenanceDigest=sha(provenance);
    const att=encodeCrashTestAttestation(sha(provenance),sha(report),pins.commit,attestor.fp);
    const args=[att,sha(att),sig(att,attestor),attestor.key,attestor.fp,provenance,sig(provenance,observer),observer.key,pins,path];
    const result=verifyIndependentCrashReproduction(report,...args);
    assert.equal(result.execution,'LOCAL_SUBPROCESS_REPRODUCED');
    assert.equal(result.reportDigest,sha(report));
    assert.equal(result.sourceCommitBinding,'UNVERIFIED');
    assert.equal(result.authorization,'DENY');
    assert.equal(result.recoveryExecution,'BLOCKED');
    writeFileSync(path,Buffer.alloc(Buffer.byteLength(report),65));
    assert.throws(()=>verifyIndependentCrashReproduction(report,...args),/Artifact digest mismatch/);
  }finally{rmSync(root,{recursive:true,force:true});}
});
