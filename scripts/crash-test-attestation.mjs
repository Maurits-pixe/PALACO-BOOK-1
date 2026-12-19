// Phase 253: signed crash test evidence, bound to verified CI provenance.
// The attestor asserts observations; this is not independent execution or power-loss proof.
import { createHash,createPublicKey,verify } from 'node:crypto';
import { verifyCIArtifactProvenance } from './ci-artifact-provenance.mjs';
const DOMAIN='PALACO-BOOK1-CRASH-TEST-ATTESTATION-V1\n';
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v,n=64){
  if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw new Error('Invalid crash attestation field');
}
const SCENARIOS=Object.freeze(['BEFORE_LINK','AFTER_LINK','AFTER_DIRECTORY_SYNC']);
export function encodeCrashTestAttestation(provenance,artifact,commit,signer){
  hex(provenance);hex(artifact);hex(commit,40);hex(signer);
  return DOMAIN+JSON.stringify([1,provenance,artifact,commit,signer,
    SCENARIOS.map((point,i)=>[point,'SIGKILL','PASS',true,i!==0,true,i!==0,i!==0]),'PROCESS_TERMINATION_ONLY']);
}
// Pins for the crash attestor and provenance observer must be independently retained.
// Distinct key fingerprints are required, not assumed to imply independent operators.
export function verifyCrashTestAttestation(encoded,expectedDigest,signature,keyHex,trustedSigner,
  provenanceEncoded,provenanceSignature,provenanceKeyHex,provenanceExpected,artifactPath){
  hex(expectedDigest);hex(signature,128);hex(keyHex,88);hex(trustedSigner);
  if(typeof encoded!=='string'||encoded.length>2048||sha(encoded)!==expectedDigest)
    throw new Error('Crash attestation commitment mismatch');
  const der=Buffer.from(keyHex,'hex'),key=createPublicKey({key:der,format:'der',type:'spki'});
  if(key.asymmetricKeyType!=='ed25519'||!key.export({format:'der',type:'spki'}).equals(der)||sha(der)!==trustedSigner)
    throw new Error('Untrusted crash attestor');
  if(!verify(null,Buffer.from(encoded),key,Buffer.from(signature,'hex')))throw new Error('Invalid crash attestation signature');
  const provenance=verifyCIArtifactProvenance(provenanceEncoded,provenanceSignature,provenanceKeyHex,provenanceExpected,artifactPath);
  if(provenance.signer===trustedSigner)throw new Error('Crash attestor key overlap');
  if(encoded!==encodeCrashTestAttestation(provenance.digest,provenance.artifactDigest,provenance.commit,trustedSigner))
    throw new Error('Crash attestation scenario or provenance mismatch');
  return Object.freeze({digest:expectedDigest,provenanceDigest:provenance.digest,artifactDigest:provenance.artifactDigest,
    commit:provenance.commit,runId:provenance.runId,attempt:provenance.attempt,signer:trustedSigner,
    scenarios:SCENARIOS,scenarioStatus:'ATTESTED_PASS',artifactIntegrity:provenance.integrity,
    independentExecution:'UNVERIFIED',artifactScenarioSemantics:'NOT_PARSED',powerLossDurability:'UNVERIFIED',
    signerIndependence:'UNVERIFIED_IN_REAL_WORLD',freshness:'UNVERIFIED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
