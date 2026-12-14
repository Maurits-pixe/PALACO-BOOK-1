// Phase 334: signed append-only evidence checkpoint transitions.
// External anchor and roster pins are trust inputs; no global fork detection.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {types} from 'node:util';
import {encodeEvidenceWitnessRoster} from './independent-evidence-witnesses.mjs';
const sha=b=>createHash('sha256').update(b).digest('hex');
function pin(v,n=64){if(typeof v!=='string'||v.length!==n||/[^a-f0-9]/.test(v))throw Error('Invalid checkpoint pin');return v;}
function rev(v,min=1){if(!Number.isSafeInteger(v)||v<min)throw Error('Invalid checkpoint revision');return v;}
function tuple(v,n){
 if(types.isProxy(v)||!Array.isArray(v)||v.length!==n||Reflect.ownKeys(v).length!==n+1)throw Error('Invalid checkpoint tuple');
 const out=[];
 for(let i=0;i<n;i++){const d=Object.getOwnPropertyDescriptor(v,String(i));if(!d||!Object.hasOwn(d,'value'))throw Error('Invalid checkpoint field');out.push(d.value);}
 return out;
}
function list(v,min,max){if(types.isProxy(v)||!Array.isArray(v)||v.length<min||v.length>max)throw Error('Invalid checkpoint list');return tuple(v,v.length);}
function identity(v){if(typeof v!=='string'||!/^[A-Z][A-Z0-9_-]{0,63}$/.test(v))throw Error('Invalid checkpoint witness identity');return v;}
function key(raw){return createPublicKey({key:Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),Buffer.from(pin(raw),'hex')]),format:'der',type:'spki'});}
// Checkpoint row: context, sequence, previous checkpoint pin, commit, origin,
// diagnostic, witness-review, roster pin, roster revision.
export function encodeEvidenceCheckpoint(input){
 const a=tuple(input,9);
 pin(a[0]);rev(a[1]);pin(a[2]);pin(a[3],40);for(const i of [4,5,6,7])pin(a[i]);rev(a[8]);
 if((a[1]===1)!==(a[2]==='0'.repeat(64)))throw Error('Invalid checkpoint genesis binding');
 const encoded=JSON.stringify([1,...a,'CHECKPOINT_REVIEW_ONLY','HOLD','DENY','BLOCKED']);
 return Object.freeze({encoded,digest:sha('PALACO-BOOK1-EVIDENCE-CHECKPOINT-V1\0'+encoded)});
}
export function encodeCheckpointWitnessStatement(checkpointPin,rosterPin,witnessId){
 pin(checkpointPin);pin(rosterPin);identity(witnessId);
 return 'PALACO-BOOK1-CHECKPOINT-WITNESS-V1\0'+JSON.stringify([1,checkpointPin,rosterPin,witnessId,'HOLD','DENY','BLOCKED']);
}
// Anchor: [context, previous sequence, previous digest, previous roster pin, previous roster revision].
// V1 intentionally disallows roster transitions; a separately verified succession protocol is required.
export function verifySignedEvidenceCheckpoint(input,anchor,expectedAnchorPin,rosterEntries,expectedRosterPin,minimumRosterRevision,signatures){
 const a=tuple(input,9),p=tuple(anchor,5);
 pin(expectedAnchorPin);pin(expectedRosterPin);rev(minimumRosterRevision);
 pin(p[0]);rev(p[1],0);pin(p[2]);pin(p[3]);rev(p[4]);
 if((p[1]===0)!==(p[2]==='0'.repeat(64)))throw Error('Invalid checkpoint anchor');
 const anchorDigest=sha('PALACO-BOOK1-CHECKPOINT-ANCHOR-V1\0'+JSON.stringify([1,...p]));
 if(anchorDigest!==expectedAnchorPin)throw Error('Checkpoint anchor pin mismatch');
 const checkpoint=encodeEvidenceCheckpoint(a);
 if(p[1]===Number.MAX_SAFE_INTEGER||a[0]!==p[0]||a[1]!==p[1]+1||a[2]!==p[2])throw Error('Checkpoint history mismatch');
 if(a[7]!==p[3]||a[8]!==p[4]||a[7]!==expectedRosterPin||a[8]<minimumRosterRevision)throw Error('Checkpoint roster continuity mismatch');
 const roster=encodeEvidenceWitnessRoster(a[8],rosterEntries);
 if(roster.digest!==expectedRosterPin)throw Error('Checkpoint roster pin mismatch');
 const byId=new Map(JSON.parse(roster.encoded)[2].map(r=>[r[0],r]));
 const seen=new Set(),operators=new Set(),accepted=[];
 for(const raw of list(signatures,2,64)){
  const [name,sig]=tuple(raw,2);identity(name);pin(sig,128);
  const row=byId.get(name);
  if(!row||row[3]!=='ACTIVE'||seen.has(name)||operators.has(row[1]))throw Error('Checkpoint witness eligibility mismatch');
  const message=encodeCheckpointWitnessStatement(checkpoint.digest,roster.digest,name);
  if(!verify(null,Buffer.from(message,'utf8'),key(row[2]),Buffer.from(sig,'hex')))throw Error('Invalid checkpoint signature');
  seen.add(name);operators.add(row[1]);accepted.push([name,row[1],sha(Buffer.from(sig,'hex'))]);
 }
 accepted.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 const encoded=JSON.stringify([1,expectedAnchorPin,checkpoint.digest,roster.digest,minimumRosterRevision,accepted,'SAME_ROSTER_CONTIGUOUS_TRANSITION','NOT_CERTIFIED','HOLD','DENY','BLOCKED']);
 const nextAnchor=Object.freeze([a[0],a[1],checkpoint.digest,a[7],a[8]]);
 return Object.freeze({encoded,digest:sha('PALACO-BOOK1-SIGNED-EVIDENCE-CHECKPOINT-V1\0'+encoded),checkpointDigest:checkpoint.digest,sequence:a[1],context:a[0],commit:a[3],originDigest:a[4],diagnosticDigest:a[5],witnessReviewDigest:a[6],rosterDigest:a[7],witnessCount:accepted.length,nextAnchor,nextAnchorDigest:sha('PALACO-BOOK1-CHECKPOINT-ANCHOR-V1\0'+JSON.stringify([1,...nextAnchor])),signatureVerification:'ED25519_VERIFIED',history:'SAME_ROSTER_CONTIGUOUS_TRANSITION',globalForkDetection:'UNVERIFIED',rosterSuccession:'NOT_SUPPORTED',originalEvidenceReplay:'NOT_PERFORMED',organizationalIndependence:'UNVERIFIED',certification:'NOT_CERTIFIED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
