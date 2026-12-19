// Phase 274: independently pinned attempt-specific artifact attestation.
// This is a signed observer claim, not a native provider attestation.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {types} from 'node:util';
import {verifyCIArtifactProvenance,encodeCIArtifactProvenance} from './ci-artifact-provenance.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v,n=64){
  if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw Error('Invalid attempt binding field');
  return v;
}
function own(o,k){
  if(!o||typeof o!=='object'||types.isProxy(o))throw Error('Invalid attempt binding object');
  const d=Object.getOwnPropertyDescriptor(o,k);
  if(!d||!Object.hasOwn(d,'value'))throw Error('Invalid attempt binding property');
  return d.value;
}
const fields=Object.freeze(['repository','repositoryId','commit','workflowId','runId','attempt','artifactId','artifactDigest','size','signer']);
export function encodeCIAttemptArtifactBinding(provenance,provenanceSignature,jobId,observer){
  const values=fields.map(k=>own(provenance,k)),digest=hex(own(provenance,'digest'));
  const original=encodeCIArtifactProvenance(...values);
  if(sha(original)!==digest)throw Error('Attempt provenance commitment mismatch');
  hex(provenanceSignature,128);hex(observer);
  if(!Number.isSafeInteger(jobId)||jobId<1)throw Error('Invalid attempt job identity');
  if(observer===values[9])throw Error('Distinct attempt observer required');
  return 'PALACO-BOOK1-CI-ATTEMPT-ARTIFACT-BINDING-V1\n'+JSON.stringify([1,digest,provenanceSignature,...values,jobId,observer,'ATTESTED_PRODUCED_IN_ATTEMPT']);
}
// All expected values must be independently retained, including the job ID,
// observer fingerprint, and exact binding digest. Never trust a detached report.
export function verifyCIAttemptArtifactBinding(encoded,pin,signature,keyHex,observer,jobId,
  provenanceEncoded,provenanceSignature,provenanceKeyHex,provenanceExpected,artifactPath){
  hex(pin);hex(signature,128);hex(keyHex,88);hex(observer);
  if(typeof encoded!=='string'||encoded.length>4096||sha(encoded)!==pin)
    throw Error('Attempt binding commitment mismatch');
  const provenance=verifyCIArtifactProvenance(provenanceEncoded,provenanceSignature,provenanceKeyHex,provenanceExpected,artifactPath);
  const canonical=encodeCIAttemptArtifactBinding(provenance,provenanceSignature,jobId,observer);
  if(encoded!==canonical)throw Error('Attempt artifact identity mismatch');
  const der=Buffer.from(keyHex,'hex'),key=createPublicKey({key:der,format:'der',type:'spki'});
  if(key.asymmetricKeyType!=='ed25519'||!key.export({format:'der',type:'spki'}).equals(der)||sha(der)!==observer)
    throw Error('Untrusted attempt observer');
  if(!verify(null,Buffer.from(encoded),key,Buffer.from(signature,'hex')))throw Error('Invalid attempt binding signature');
  return Object.freeze({digest:pin,provenanceDigest:provenance.digest,repository:provenance.repository,
    repositoryId:provenance.repositoryId,commit:provenance.commit,workflowId:provenance.workflowId,
    runId:provenance.runId,attempt:provenance.attempt,artifactId:provenance.artifactId,
    artifactDigest:provenance.artifactDigest,size:provenance.size,jobId,observer,
    artifactAttemptBinding:'VERIFIED_SIGNED_OBSERVER_CLAIM',providerAttemptBinding:'UNVERIFIED',
    observerIndependence:'UNVERIFIED',jobExecution:'UNVERIFIED',externalCustody:'UNVERIFIED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
