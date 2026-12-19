import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { encodeExternalAnchorRegistry } from '../scripts/external-trust-anchor-registry.mjs';
import { encodeHistoricalCheckpoint } from '../scripts/signed-historical-checkpoint.mjs';
import { encodeRevocationSnapshot } from '../scripts/historical-revocation-continuity.mjs';
import { encodeSignerIndependence } from '../scripts/signer-independence.mjs';
import { encodeChallengeIssuance } from '../scripts/challenge-issuance-custody.mjs';
import { encodeStorageCheckpoint } from '../scripts/storage-rollback-checkpoint.mjs';
import { candidateQuarantineCheckpoint } from '../scripts/quarantine-history.mjs';
import { createRecoveryChallengeRegistry } from '../scripts/recovery-challenge-registry.mjs';
import { consumeRecoveryChallenge } from '../scripts/recovery-challenge-replay.mjs';
import { encodeSignedTransition } from '../scripts/signed-governance-transition.mjs';
import { persistFullState } from '../scripts/durable-full-state.mjs';
import { encodeGovernanceReviewEnvelope, digestGovernanceReviewEnvelope } from '../scripts/run-tests-bounded.mjs';
import { buildIntegratedAssurance } from '../scripts/integrated-constitutional-assurance.mjs';
import { buildIntegratedAssuranceV, reverifyIntegratedAssuranceV } from '../scripts/integrated-constitutional-assurance-v.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(role){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  const der=publicKey.export({format:'der',type:'spki'});
  return {privateKey,entry:{role,fingerprint:sha(der),publicKeyHex:der.toString('hex')}};
}
const signature=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
test('phase 240 reproduces integrated original evidence and refuses missing or substituted issuance',()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-assurance-v-'));
  try{
    const authority=pair('CUSTODY'),cp=pair('CHECKPOINT'),custody=pair('CUSTODY'),transition=pair('TRANSITION'),witness=pair('CUSTODY'),assessor=pair('CUSTODY');
    const entries=[cp.entry,custody.entry,transition.entry,witness.entry];
    const registry=encodeExternalAnchorRegistry(1,entries),rd=sha(registry),zero='0'.repeat(64);
    const previousDigest='1'.repeat(64),firstDigest='a'.repeat(64),secondDigest='b'.repeat(64);
    const comparisonDigest=sha('PALACO-BOOK1-GOVERNANCE-COMPARISON-SHA256-V1\0'+'previous='+previousDigest+'\ngeneration=2\nfirst='+firstDigest+'\nsecond='+secondDigest+'\n');
    const body=encodeGovernanceReviewEnvelope({generation:2,previousDigest,firstDigest,secondDigest,comparisonDigest,selectedNextDigest:firstDigest,observedDigest:previousDigest,lockPresent:true});
    const incident=digestGovernanceReviewEnvelope(body);
    writeFileSync(join(root,incident+'.quarantine'),body);
    const history=[incident],anchor=candidateQuarantineCheckpoint(history),fp=transition.entry.fingerprint;
    const prev=encodeHistoricalCheckpoint(1,zero,0,zero,rd,cp.entry.fingerprint);
    const next=encodeHistoricalCheckpoint(2,sha(prev),1,anchor.head,rd,cp.entry.fingerprint);
    const revPrev=encodeRevocationSnapshot(1,zero,rd,[]),revNext=encodeRevocationSnapshot(2,sha(revPrev),rd,[]);
    const ind=encodeSignerIndependence(rd,1,assessor.entry.fingerprint,'1'.repeat(64),'2'.repeat(64),
      entries.map((e,i)=>({fingerprint:e.fingerprint,controlDomain:String(i+3).repeat(64)})));
    const local=createRecoveryChallengeRegistry(),challenge=local.register(root,history,1,anchor.head,incident);
    const spent=consumeRecoveryChallenge(root,local,challenge.id);
    const msg=encodeSignedTransition(incident,anchor.head,1,challenge.id,spent.digest,firstDigest,fp);
    const bundle=persistFullState(root,local,history,1,anchor.head,challenge.id,firstDigest,transition.entry.publicKeyHex,fp,signature(msg,transition));
    const issuance=encodeChallengeIssuance(challenge.id,incident,anchor.head,1,challenge.nonce,sha(next),rd,custody.entry.fingerprint);
    const bundles=[bundle.bundleDigest],spentIds=[challenge.id];
    const oldReport=buildIntegratedAssurance(root,history,1,anchor.head,fp,bundles,spentIds);
    const storage=encodeStorageCheckpoint(2,rd,sha(revNext),anchor.head,oldReport.digest,witness.entry.fingerprint);
    const input={registry:[registry,rd,1,authority.entry.publicKeyHex,authority.entry.fingerprint,signature(registry,authority)],
      checkpoint:[prev,sha(prev),next,signature(next,cp)],revocation:[revPrev,sha(revPrev),revNext,signature(revNext,authority)],
      independence:[ind,sha(ind),signature(ind,assessor),assessor.entry.publicKeyHex,assessor.entry.fingerprint],
      storage:[storage,sha(storage),2,signature(storage,witness)],history,bundles,spent:spentIds,transitionFingerprint:fp,
      issuance:[[issuance,sha(issuance),signature(issuance,custody)]]};
    const report=buildIntegratedAssuranceV(root,input);
    assert.equal(report.authorization,'DENY');
    assert.equal(report.recoveryExecution,'BLOCKED');
    assert.equal(report.certification,'NOT_CERTIFIED');
    assert.equal(report.issuanceCount,1);
    assert.equal(reverifyIntegratedAssuranceV(report.encoded,report.digest,root,input).reproduction,'VERIFIED');
    assert.throws(()=>buildIntegratedAssuranceV(root,{...input,issuance:[]}),/coverage mismatch/);
    assert.throws(()=>buildIntegratedAssuranceV(root,{...input,issuance:[[issuance,sha(issuance),'0'.repeat(128)]]}),/signature/);
    assert.throws(()=>reverifyIntegratedAssuranceV(report.encoded,zero,root,input),/commitment mismatch/);
    unlinkSync(join(root,challenge.id+'.spent'));
    assert.throws(()=>reverifyIntegratedAssuranceV(report.encoded,report.digest,root,input),/inventory mismatch/);
  }finally{rmSync(root,{recursive:true,force:true});}
});
