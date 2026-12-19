// Phase 263: canonical crash report semantics bound to signed artifact bytes.
import { createHash } from 'node:crypto';
import { verifyCrashTestAttestation } from './crash-test-attestation.mjs';
import { types } from 'node:util';
const DOMAIN='PALACO-BOOK1-CRASH-REPORT-V1\n';
const sha=v=>createHash('sha256').update(v).digest('hex');
const points=Object.freeze(['BEFORE_LINK','AFTER_LINK','AFTER_DIRECTORY_SYNC']);
function row(v,n){
  if(types.isProxy(v)||!Array.isArray(v)||v.length!==n)throw Error('Invalid crash report row');
  return Array.from({length:n},(_,i)=>{
    const d=Object.getOwnPropertyDescriptor(v,String(i));
    if(!d||!Object.hasOwn(d,'value'))throw Error('Invalid crash report entry');
    return d.value;
  });
}
// Fields: point, signal, staging receipt intact, target present,
// target read verified (or absence verified), duplicate rejected (null if N/A),
// original quarantine intact.
export function encodeSemanticCrashReport(rows){
  const captured=row(rows,3).map(v=>row(v,7));
  for(let i=0;i<3;i++){
    const expected=[points[i],'SIGKILL',true,i!==0,true,i===0?null:true,true];
    if(captured[i].some((v,j)=>v!==expected[j]))throw Error('Crash scenario semantic mismatch');
  }
  return DOMAIN+JSON.stringify([1,captured,'PROCESS_TERMINATION_ONLY']);
}
export function verifySemanticCrashEvidence(report,...attestationInputs){
  if(typeof report!=='string'||report.length>4096||!report.startsWith(DOMAIN))
    throw Error('Invalid semantic crash report');
  const parsed=JSON.parse(report.slice(DOMAIN.length));
  if(!Array.isArray(parsed)||parsed.length!==3||parsed[0]!==1||
    encodeSemanticCrashReport(parsed[1])!==report)throw Error('Noncanonical crash report');
  const proof=verifyCrashTestAttestation(...attestationInputs);
  if(sha(report)!==proof.artifactDigest)throw Error('Semantic crash artifact digest mismatch');
  return Object.freeze({...proof,artifactScenarioSemantics:'VERIFIED_CANONICAL_REPORT',
    reportDigest:sha(report),scenarioStatus:'REPORTED_PASS',
    independentExecution:'UNVERIFIED',powerLossDurability:'UNVERIFIED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
