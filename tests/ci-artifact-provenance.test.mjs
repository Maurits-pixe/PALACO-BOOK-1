import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync,writeFileSync,rmSync,symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash,generateKeyPairSync,sign } from 'node:crypto';
import { encodeCIArtifactProvenance,verifyCIArtifactProvenance } from '../scripts/ci-artifact-provenance.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
test('phase 252 binds signed CI provenance to externally pinned metadata and exact artifact bytes',()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-provenance-'));
  try{
    const {publicKey,privateKey}=generateKeyPairSync('ed25519');
    const der=publicKey.export({format:'der',type:'spki'});
    const artifact=Buffer.from('synthetic CI artifact'),path=join(root,'artifact');
    writeFileSync(path,artifact);
    const fields=['repository','repositoryId','commit','workflowId','runId','attempt','artifactId','artifactDigest','size','signer'];
    const values=['Maurits-pixe/PALACO-BOOK-1',1,'a'.repeat(40),2,3,1,4,sha(artifact),artifact.length,sha(der)];
    const encoded=encodeCIArtifactProvenance(...values);
    const expected=Object.fromEntries(fields.map((k,i)=>[k,values[i]]));
    expected.provenanceDigest=sha(encoded);
    const signature=sign(null,Buffer.from(encoded),privateKey).toString('hex');
    const check=(pins=expected,sig=signature,key=der.toString('hex'),file=path)=>verifyCIArtifactProvenance(encoded,sig,key,pins,file);
    const result=check();
    assert.equal(result.integrity,'VERIFIED_AGAINST_PINNED_ATTESTATION');
    assert.equal(result.liveProviderVerification,'NOT_PERFORMED');
    assert.equal(result.authorization,'DENY');
    assert.equal(result.recoveryExecution,'BLOCKED');
    for(const [key,value] of [['repository','other/repo'],['repositoryId',2],['commit','b'.repeat(40)],['workflowId',3],['runId',4],['attempt',2],['artifactId',5],['artifactDigest','0'.repeat(64)],['size',artifact.length+1],['provenanceDigest','0'.repeat(64)]])
      assert.throws(()=>check({...expected,[key]:value}),/commitment mismatch/);
    assert.throws(()=>check(expected,'0'.repeat(128)),/signature/);
    const other=generateKeyPairSync('ed25519').publicKey.export({format:'der',type:'spki'}).toString('hex');
    assert.throws(()=>check(expected,signature,other),/Untrusted provenance signer/);
    writeFileSync(path,Buffer.alloc(artifact.length,65));assert.throws(()=>check(),/Artifact digest mismatch/);
    writeFileSync(path,'short');assert.throws(()=>check(),/size or type mismatch/);
    writeFileSync(path,artifact);
    const link=join(root,'link');symlinkSync(path,link);assert.throws(()=>check(expected,signature,undefined,link));
    assert.throws(()=>check(new Proxy(expected,{})),/Invalid provenance expectation/);
    const accessor={...expected};Object.defineProperty(accessor,'runId',{get(){throw Error('must not invoke');}});
    assert.throws(()=>check(accessor),/Invalid provenance expectation field/);
    assert.throws(()=>encodeCIArtifactProvenance(...values.slice(0,8),16777217,values[9]),/size limit/);
    assert.equal(check().digest,expected.provenanceDigest);
  }finally{rmSync(root,{recursive:true,force:true});}
});
