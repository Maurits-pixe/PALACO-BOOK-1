// Phase 248: subprocess crash fault injection against actual issuance publisher.
// Instrument Node's built-in fs exports only inside the isolated test child.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync,mkdirSync,rmSync,writeFileSync,readFileSync,readdirSync,existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHash,generateKeyPairSync,sign } from 'node:crypto';
import { encodeExternalAnchorRegistry } from '../scripts/external-trust-anchor-registry.mjs';
import { encodeHistoricalCheckpoint } from '../scripts/signed-historical-checkpoint.mjs';
import { candidateQuarantineCheckpoint } from '../scripts/quarantine-history.mjs';
import { createRecoveryChallengeRegistry } from '../scripts/recovery-challenge-registry.mjs';
import { encodeGovernanceReviewEnvelope,digestGovernanceReviewEnvelope } from '../scripts/run-tests-bounded.mjs';
import { encodeChallengeIssuance } from '../scripts/challenge-issuance-custody.mjs';
import { readIssuanceEvidence,persistIssuanceEvidence } from '../scripts/durable-issuance-evidence.mjs';
import { encodeSemanticCrashReport } from '../scripts/semantic-crash-evidence.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(role){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  const der=publicKey.export({format:'der',type:'spki'});
  return {privateKey,entry:{role,fingerprint:sha(der),publicKeyHex:der.toString('hex')}};
}
const sig=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
const publisher=new URL('../scripts/durable-issuance-evidence.mjs',import.meta.url).href;
const child=`
import fs from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
const input=JSON.parse(fs.readFileSync(0,'utf8'));
const link=fs.linkSync,flush=fs.fsyncSync;
const stop=()=>process.kill(process.pid,'SIGKILL');
fs.linkSync=(...args)=>{
  if(String(args[1]).endsWith('.issuance')){
    if(input.point==='BEFORE_LINK')stop();
    const out=link(...args);
    if(input.point==='AFTER_LINK')stop();
    return out;
  }
  return link(...args);
};
fs.fsyncSync=(fd)=>{
  const stat=fs.fstatSync(fd);
  const out=flush(fd);
  if(stat.isDirectory()&&input.point==='AFTER_DIRECTORY_SYNC')stop();
  return out;
};
syncBuiltinESMExports();
const {persistIssuanceEvidence}=await import(input.publisher);
persistIssuanceEvidence(...input.args);
process.exit(0);
`;
test('phase 248 actual publisher survives controlled child termination without overwriting evidence',{timeout:20000},()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-crash-fixture-'));
  try{
    const evidence=join(root,'evidence');mkdirSync(evidence);
    const authority=pair('CUSTODY'),checkpointSigner=pair('CHECKPOINT'),custodian=pair('CUSTODY');
    const registry=encodeExternalAnchorRegistry(1,[checkpointSigner.entry,custodian.entry]),rd=sha(registry);
    const previousDigest='1'.repeat(64),firstDigest='a'.repeat(64),secondDigest='b'.repeat(64),zero='0'.repeat(64);
    const comparisonDigest=sha('PALACO-BOOK1-GOVERNANCE-COMPARISON-SHA256-V1\0'+'previous='+previousDigest+'\ngeneration=2\nfirst='+firstDigest+'\nsecond='+secondDigest+'\n');
    const body=encodeGovernanceReviewEnvelope({generation:2,previousDigest,firstDigest,secondDigest,comparisonDigest,selectedNextDigest:firstDigest,observedDigest:previousDigest,lockPresent:true});
    const incident=digestGovernanceReviewEnvelope(body);writeFileSync(join(evidence,incident+'.quarantine'),body);
    const history=[incident],anchor=candidateQuarantineCheckpoint(history);
    const prev=encodeHistoricalCheckpoint(1,zero,0,zero,rd,checkpointSigner.entry.fingerprint);
    const next=encodeHistoricalCheckpoint(2,sha(prev),1,anchor.head,rd,checkpointSigner.entry.fingerprint);
    const challenge=createRecoveryChallengeRegistry().register(evidence,history,1,anchor.head,incident);
    const encoded=encodeChallengeIssuance(challenge.id,incident,anchor.head,1,challenge.nonce,sha(next),rd,custodian.entry.fingerprint);
    const signature=sig(encoded,custodian);
    const args=[history,prev,sha(prev),next,sig(next,checkpointSigner),registry,rd,1,authority.entry.publicKeyHex,authority.entry.fingerprint,sig(registry,authority)];
    const expected=JSON.stringify([1,encoded,sha(encoded),signature]);
    const digest=sha('PALACO-BOOK1-DURABLE-ISSUANCE-V1\0'+expected);
    const observations=[];
    for(const point of ['BEFORE_LINK','AFTER_LINK','AFTER_DIRECTORY_SYNC']){
      const store=join(root,point);mkdirSync(store);
      const childArgs=[store,evidence,encoded,sha(encoded),signature,...args];
      const run=spawnSync(process.execPath,['--input-type=module','-e',child],{input:JSON.stringify({point,publisher,args:childArgs}),encoding:'utf8',timeout:5000,maxBuffer:65536});
      assert.ifError(run.error);
      assert.equal(run.signal,'SIGKILL',run.stderr);
      const target=join(store,challenge.id+'.issuance');
      assert.equal(existsSync(target),point!=='BEFORE_LINK');
      const staging=readdirSync(store).filter(n=>n.startsWith('.palaco-issuance-'));
      assert.equal(staging.length,1);
      assert.equal(readFileSync(join(store,staging[0],'receipt'),'utf8'),expected);
      if(point==='BEFORE_LINK'){
        assert.throws(()=>readIssuanceEvidence(store,evidence,challenge.id,digest,...args),/ENOENT/);
      }else{
        assert.equal(readFileSync(target,'utf8'),expected);
        const receipt=readIssuanceEvidence(store,evidence,challenge.id,digest,...args);
        assert.equal(receipt.authorization,'DENY');
        assert.equal(receipt.recoveryExecution,'BLOCKED');
        assert.throws(()=>persistIssuanceEvidence(...childArgs),/EEXIST/);
        assert.equal(readFileSync(target,'utf8'),expected);
      }
      assert.equal(readFileSync(join(evidence,incident+'.quarantine'),'utf8'),body);
      // Emit only after all scenario assertions have passed.
      observations.push([point,run.signal,true,existsSync(target),true,point==='BEFORE_LINK'?null:true,true]);
    }
    const report=encodeSemanticCrashReport(observations);
    console.log('PHASE_263_CRASH_REPORT_BASE64 '+Buffer.from(report).toString('base64'));
  }finally{rmSync(root,{recursive:true,force:true});}
});
