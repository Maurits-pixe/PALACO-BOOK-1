import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync, unlinkSync, mkdirSync } from 'node:fs';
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
import { encodeAuthorityRotation } from '../scripts/registry-authority-rotation.mjs';
import { encodeAssessorRoster } from '../scripts/assessor-revocation-continuity.mjs';
import { encodeAnchorFreshness } from '../scripts/external-anchor-freshness.mjs';
import { encodeWitnessCheckpoint } from '../scripts/multi-witness-checkpoint.mjs';
import { persistIssuanceEvidence } from '../scripts/durable-issuance-evidence.mjs';
import { observeEvidenceSnapshot } from '../scripts/evidence-snapshot-verification.mjs';
import { buildIntegratedAssuranceVI,reverifyIntegratedAssuranceVI } from '../scripts/integrated-constitutional-assurance-vi.mjs';
import { encodeAssessorMigration } from '../scripts/cross-authority-assessor-migration.mjs';
import { encodeRevocationFreshness,consumeRevocationFreshness } from '../scripts/external-revocation-freshness.mjs';
import { encodeRegisterObservation } from '../scripts/independent-split-view-detection.mjs';
import { encodeCIArtifactProvenance } from '../scripts/ci-artifact-provenance.mjs';
import { encodeCrashTestAttestation } from '../scripts/crash-test-attestation.mjs';
import { buildIntegratedAssuranceVII,reverifyIntegratedAssuranceVII } from '../scripts/integrated-constitutional-assurance-vii.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(role){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  const der=publicKey.export({format:'der',type:'spki'});
  return {privateKey,entry:{role,fingerprint:sha(der),publicKeyHex:der.toString('hex')}};
}
const signature=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
test('phase 260 replays integrated original evidence and quarantines conflicting observations',()=>{
  if(process.platform!=='linux')return;
  const root=mkdtempSync(join(tmpdir(),'palaco-assurance-v-'));
  try{
    const oldAuthority=pair('CUSTODY'),clock=pair('TIME'),authority=pair('CUSTODY'),cp=pair('CHECKPOINT'),custody=pair('CUSTODY'),transition=pair('TRANSITION'),witness=pair('CUSTODY'),assessor=pair('CUSTODY');
    const entries=[cp.entry,custody.entry,transition.entry,witness.entry,clock.entry];
    const registry=encodeExternalAnchorRegistry(2,entries),rd=sha(registry),zero='0'.repeat(64);
    const previousDigest='1'.repeat(64),firstDigest='a'.repeat(64),secondDigest='b'.repeat(64);
    const comparisonDigest=sha('PALACO-BOOK1-GOVERNANCE-COMPARISON-SHA256-V1\0'+'previous='+previousDigest+'\ngeneration=2\nfirst='+firstDigest+'\nsecond='+secondDigest+'\n');
    const body=encodeGovernanceReviewEnvelope({generation:2,previousDigest,firstDigest,secondDigest,comparisonDigest,selectedNextDigest:firstDigest,observedDigest:previousDigest,lockPresent:true});
    const incident=digestGovernanceReviewEnvelope(body);
    writeFileSync(join(root,incident+'.quarantine'),body);
    const history=[incident],anchor=candidateQuarantineCheckpoint(history),fp=transition.entry.fingerprint;
    const prev=encodeHistoricalCheckpoint(1,zero,0,zero,rd,cp.entry.fingerprint);
    const next=encodeHistoricalCheckpoint(2,sha(prev),1,anchor.head,rd,cp.entry.fingerprint);
    const oldRegistry=encodeExternalAnchorRegistry(1,entries),oldRd=sha(oldRegistry);
    const oldPrev=encodeRevocationSnapshot(1,zero,oldRd,[]),oldNext=encodeRevocationSnapshot(2,sha(oldPrev),oldRd,[]);
    const revPrev=encodeRevocationSnapshot(3,sha(oldNext),rd,[oldAuthority.entry.fingerprint]),revNext=encodeRevocationSnapshot(4,sha(revPrev),rd,[oldAuthority.entry.fingerprint]);
    const ind=encodeSignerIndependence(rd,2,assessor.entry.fingerprint,'1'.repeat(64),'2'.repeat(64),
      entries.map((e,i)=>({fingerprint:e.fingerprint,controlDomain:String(i+3).repeat(64)})));
    const local=createRecoveryChallengeRegistry(),challenge=local.register(root,history,1,anchor.head,incident);
    const spent=consumeRecoveryChallenge(root,local,challenge.id);
    const msg=encodeSignedTransition(incident,anchor.head,1,challenge.id,spent.digest,firstDigest,fp);
    const bundle=persistFullState(root,local,history,1,anchor.head,challenge.id,firstDigest,transition.entry.publicKeyHex,fp,signature(msg,transition));
    const issuance=encodeChallengeIssuance(challenge.id,incident,anchor.head,1,challenge.nonce,sha(next),rd,custody.entry.fingerprint);
    const bundles=[bundle.bundleDigest],spentIds=[challenge.id];
    const oldReport=buildIntegratedAssurance(root,history,1,anchor.head,fp,bundles,spentIds);
    const storage=encodeStorageCheckpoint(2,rd,sha(revNext),anchor.head,oldReport.digest,witness.entry.fingerprint);
    const input={registry:[registry,rd,2,authority.entry.publicKeyHex,authority.entry.fingerprint,signature(registry,authority)],
      checkpoint:[prev,sha(prev),next,signature(next,cp)],revocation:[revPrev,sha(revPrev),revNext,signature(revNext,authority)],
      independence:[ind,sha(ind),signature(ind,assessor),assessor.entry.publicKeyHex,assessor.entry.fingerprint],
      storage:[storage,sha(storage),2,signature(storage,witness)],history,bundles,spent:spentIds,transitionFingerprint:fp,
      issuance:[[issuance,sha(issuance),signature(issuance,custody)]]};
    const store=join(root,'issuance-store');mkdirSync(store);
    const saved=persistIssuanceEvidence(store,root,issuance,sha(issuance),signature(issuance,custody),history,...input.checkpoint,...input.registry);
    const rotationBody=encodeAuthorityRotation(oldRd,rd,1,2,oldAuthority.entry.fingerprint,authority.entry.fingerprint,sha(oldNext),sha(revPrev));
    const oldRosterPrev=encodeAssessorRoster(1,zero,oldRd,[assessor.entry.fingerprint],[]);
    const oldRosterNext=encodeAssessorRoster(2,sha(oldRosterPrev),oldRd,[assessor.entry.fingerprint],[]);
    const rosterPrev=encodeAssessorRoster(3,sha(oldRosterNext),rd,[assessor.entry.fingerprint],[]);
    const rosterNext=encodeAssessorRoster(4,sha(rosterPrev),rd,[assessor.entry.fingerprint],[]);
    const nonce='d'.repeat(64),fresh=encodeAnchorFreshness(sha(storage),2,rd,sha(revNext),nonce,1000,301000,clock.entry.fingerprint);
    const quorumBody=encodeWitnessCheckpoint(sha(storage),2,rd,sha(revNext),sha(ind),2);
    const operational={base:input,rotation:[sha(rotationBody),signature(rotationBody,oldAuthority),signature(rotationBody,authority),
      [oldRegistry,oldRd,1,oldAuthority.entry.publicKeyHex,oldAuthority.entry.fingerprint,signature(oldRegistry,oldAuthority)],
      [oldPrev,sha(oldPrev),oldNext,signature(oldNext,oldAuthority)],revPrev,signature(revPrev,authority)],
      roster:[rosterPrev,sha(rosterPrev),rosterNext,sha(rosterNext),signature(rosterNext,authority)],
      freshness:[fresh,signature(fresh,clock),nonce,1000],quorum:[2,[[custody.entry.fingerprint,signature(quorumBody,custody)],[witness.entry.fingerprint,signature(quorumBody,witness)]]],
      issuancePins:[[challenge.id,saved.storageDigest]],snapshotDigest:observeEvidenceSnapshot(root,store).digest};
    const migrationBody=encodeAssessorMigration(sha(rotationBody),sha(oldRosterNext),sha(rosterPrev),oldAuthority.entry.fingerprint,authority.entry.fingerprint);
    const migration=[sha(migrationBody),signature(migrationBody,oldAuthority),signature(migrationBody,authority),
      [oldRosterPrev,sha(oldRosterPrev),oldRosterNext,sha(oldRosterNext),signature(oldRosterNext,oldAuthority)]];
    const revFreshBody=encodeRevocationFreshness(rd,2,sha(revNext),4,sha(fresh),nonce,custody.entry.fingerprint);
    const revocationFreshness=[revFreshBody,sha(revFreshBody),signature(revFreshBody,custody),sha(revNext),4,custody.entry.fingerprint];
    const nonceDirectory=join(root,'nonce-store');mkdirSync(nonceDirectory);
    const consumed=consumeRevocationFreshness(nonceDirectory,...revocationFreshness,[...operational.freshness,...input.storage,...input.revocation,...input.registry]);
    const observe=(head,p)=>[head,p.entry.fingerprint,signature(encodeRegisterObservation(rd,2,sha(revNext),4,nonce,head,p.entry.fingerprint),p)];
    const observations=[observe(sha(revNext),custody),observe(sha(revNext),witness),nonce];
    const observer=pair('CUSTODY'),attestor=pair('CUSTODY'),expectedCommit='a'.repeat(40);
    const artifact=Buffer.from('synthetic crash evidence'),artifactPath=join(root,'ci-artifact');writeFileSync(artifactPath,artifact);
    const provenanceFields=['repository','repositoryId','commit','workflowId','runId','attempt','artifactId','artifactDigest','size','signer'];
    const values=['Maurits-pixe/PALACO-BOOK-1',1,expectedCommit,2,3,1,4,sha(artifact),artifact.length,observer.entry.fingerprint];
    const provenance=encodeCIArtifactProvenance(...values);
    const expected=Object.fromEntries(provenanceFields.map((k,i)=>[k,values[i]]));expected.provenanceDigest=sha(provenance);
    const crashBody=encodeCrashTestAttestation(sha(provenance),sha(artifact),expectedCommit,attestor.entry.fingerprint);
    const crash=[crashBody,sha(crashBody),signature(crashBody,attestor),attestor.entry.publicKeyHex,attestor.entry.fingerprint,
      provenance,signature(provenance,observer),observer.entry.publicKeyHex,expected,artifactPath];
    const all={operational,migration,revocationFreshness,observations,crash,markerDigest:consumed.markerDigest,expectedCommit};
    const report=buildIntegratedAssuranceVII(root,store,nonceDirectory,all);
    assert.equal(report.disposition,'NO_CONFLICT_OBSERVED');
    assert.equal(report.authorization,'DENY');
    assert.equal(report.recoveryExecution,'BLOCKED');
    assert.equal(report.kernel.limitsVerified,true);
    assert.equal(report.durability.length,3);
    assert.equal(reverifyIntegratedAssuranceVII(report.encoded,report.digest,root,store,nonceDirectory,all).reproduction,'VERIFIED');
    const conflicting={...all,observations:[observations[0],observe(zero,witness),nonce]};
    assert.equal(buildIntegratedAssuranceVII(root,store,nonceDirectory,conflicting).disposition,'QUARANTINE_REQUIRED');
    assert.throws(()=>buildIntegratedAssuranceVII(root,store,nonceDirectory,{...all,markerDigest:zero}),/marker anchor mismatch/);
    assert.throws(()=>buildIntegratedAssuranceVII(root,store,nonceDirectory,{...all,expectedCommit:'b'.repeat(40)}),/CI commit binding mismatch/);
    assert.throws(()=>reverifyIntegratedAssuranceVII(report.encoded,zero,root,store,nonceDirectory,all),/commitment mismatch/);
  }finally{rmSync(root,{recursive:true,force:true});}
});
