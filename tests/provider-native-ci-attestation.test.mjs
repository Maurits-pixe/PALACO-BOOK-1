import test from 'node:test';
import assert from 'node:assert/strict';
import {resolve,join} from 'node:path';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {createHash} from 'node:crypto';
import {nativeVerificationArguments,verifyNativeCIAttestation} from '../scripts/provider-native-ci-attestation.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
test('phase 284 fixes native verification policy and rejects malformed identities',()=>{
  const paths=['artifact','bundle.jsonl','trusted_root.jsonl'].map(p=>resolve(p));
  const repo='Maurits-pixe/PALACO-BOOK-1',workflow='.github/workflows/ci.yml',commit='a'.repeat(40);
  const args=nativeVerificationArguments(...paths,repo,workflow,commit);
  assert.deepEqual(args,['attestation','verify',paths[0],'--repo',repo,'--bundle',paths[1],'--custom-trusted-root',paths[2],
    '--signer-workflow',repo+'/'+workflow,'--source-digest',commit,'--predicate-type','https://slsa.dev/provenance/v1',
    '--deny-self-hosted-runners','--format','json']);
  assert.throws(()=>nativeVerificationArguments(...paths,'--owner',workflow,commit),/Invalid native repository/);
  assert.throws(()=>nativeVerificationArguments(...paths,repo,'../ci.yml',commit),/Invalid native workflow/);
  assert.throws(()=>nativeVerificationArguments(...paths,repo,workflow,'main'),/Invalid native attestation pin/);
  assert.throws(()=>nativeVerificationArguments('relative',...paths.slice(1),repo,workflow,commit),/Invalid native attestation path/);
});
test('phase 284 refuses mismatched native binary and artifact before execution',{skip:process.platform!=='linux'},()=>{
  const dir=mkdtempSync(join(tmpdir(),'palaco-native-test-'));
  try{
    const paths=['gh','artifact','bundle','root'].map(p=>join(dir,p));
    const data=['not a trusted executable','artifact bytes','bundle bytes','root bytes'];
    paths.forEach((p,i)=>writeFileSync(p,data[i]));
    const inputs=paths.flatMap((p,i)=>[p,sha(data[i])]);
    const run=a=>verifyNativeCIAttestation(...a,'Maurits-pixe/PALACO-BOOK-1','.github/workflows/ci.yml','a'.repeat(40));
    for(const i of [1,3,5,7]){
      const wrong=[...inputs];wrong[i]='0'.repeat(64);
      assert.throws(()=>run(wrong),/digest mismatch/);
    }
    assert.throws(()=>run(inputs),/Native attestation verification failed/);
  }finally{rmSync(dir,{recursive:true,force:true});}
});
