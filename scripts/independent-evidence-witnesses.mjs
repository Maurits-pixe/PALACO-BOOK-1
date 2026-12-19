// Phase 333: offline Ed25519 witness verification for pinned origin reports.
// Distinct registered keys and declared operators are not proof of organizational independence.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {types} from 'node:util';
const sha=b=>createHash('sha256').update(b).digest('hex');
function pin(v,n=64){if(typeof v!=='string'||v.length!==n||/[^a-f0-9]/.test(v))throw Error('Invalid witness pin');return v;}
function id(v){if(typeof v!=='string'||!/^[A-Z][A-Z0-9_-]{0,63}$/.test(v))throw Error('Invalid witness identity');return v;}
function tuple(v,n){
 if(types.isProxy(v)||!Array.isArray(v)||v.length!==n||Reflect.ownKeys(v).length!==n+1)throw Error('Invalid witness tuple');
 const out=[];
 for(let i=0;i<n;i++){const d=Object.getOwnPropertyDescriptor(v,String(i));if(!d||!Object.hasOwn(d,'value'))throw Error('Invalid witness field');out.push(d.value);}
 return out;
}
function list(v,min,max){
 if(types.isProxy(v)||!Array.isArray(v)||v.length<min||v.length>max)throw Error('Invalid witness list');
 return tuple(v,v.length);
}
function revision(v){if(!Number.isSafeInteger(v)||v<1)throw Error('Invalid witness revision');return v;}
function key(raw){
 pin(raw,64);
 const der=Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),Buffer.from(raw,'hex')]);
 const k=createPublicKey({key:der,format:'der',type:'spki'});
 if(k.asymmetricKeyType!=='ed25519'||!k.export({format:'der',type:'spki'}).equals(der))throw Error('Invalid witness public key');
 return k;
}
export function encodeEvidenceWitnessRoster(rosterRevision,entries){
 revision(rosterRevision);
 const ids=new Set(),keys=new Set();
 const rows=list(entries,2,64).map(entry=>{
  const [name,operator,raw,state]=tuple(entry,4);
  id(name);id(operator);key(raw);
  if(!['ACTIVE','REVOKED'].includes(state)||ids.has(name)||keys.has(raw))throw Error('Invalid or duplicate witness registration');
  ids.add(name);keys.add(raw);return [name,operator,raw,state];
 });
 rows.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 const encoded=JSON.stringify([1,rosterRevision,rows]);
 return Object.freeze({encoded,digest:sha('PALACO-BOOK1-EVIDENCE-WITNESS-ROSTER-V1\0'+encoded)});
}
export function encodeEvidenceWitnessStatement(context,commit,originPin,diagnosticPin,rosterPin,rosterRevision,witnessId){
 pin(context);pin(commit,40);pin(originPin);pin(diagnosticPin);pin(rosterPin);revision(rosterRevision);id(witnessId);
 return 'PALACO-BOOK1-EVIDENCE-WITNESS-STATEMENT-V1\0'+JSON.stringify([1,context,commit,originPin,diagnosticPin,rosterPin,rosterRevision,witnessId,'DIAGNOSTIC_REVIEW_ONLY','HOLD','DENY','BLOCKED']);
}
export function verifyEvidenceWitnesses(context,commit,originPin,diagnosticPin,rosterRevision,entries,expectedRosterPin,minimumRevision,signatures){
 pin(context);pin(commit,40);pin(originPin);pin(diagnosticPin);pin(expectedRosterPin);revision(minimumRevision);
 const roster=encodeEvidenceWitnessRoster(rosterRevision,entries);
 if(roster.digest!==expectedRosterPin)throw Error('Witness roster pin mismatch');
 if(rosterRevision<minimumRevision)throw Error('Witness roster rollback');
 const byId=new Map(JSON.parse(roster.encoded)[2].map(r=>[r[0],r]));
 const seen=new Set(),operators=new Set(),accepted=[];
 for(const entry of list(signatures,2,64)){
  const [name,signature]=tuple(entry,2);id(name);pin(signature,128);
  const row=byId.get(name);
  if(!row||row[3]!=='ACTIVE'||seen.has(name)||operators.has(row[1]))throw Error('Witness eligibility or independence mismatch');
  const message=encodeEvidenceWitnessStatement(context,commit,originPin,diagnosticPin,roster.digest,rosterRevision,name);
  if(!verify(null,Buffer.from(message,'utf8'),key(row[2]),Buffer.from(signature,'hex')))throw Error('Invalid witness signature');
  seen.add(name);operators.add(row[1]);accepted.push([name,row[1],sha(Buffer.from(signature,'hex'))]);
 }
 accepted.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 const encoded=JSON.stringify([1,context,commit,originPin,diagnosticPin,roster.digest,rosterRevision,minimumRevision,accepted,'DISTINCT_REGISTERED_KEYS_AND_DECLARED_OPERATORS','NOT_CERTIFIED','HOLD','DENY','BLOCKED']);
 return Object.freeze({encoded,digest:sha('PALACO-BOOK1-EVIDENCE-WITNESS-REVIEW-V1\0'+encoded),context,commit,originDigest:originPin,diagnosticDigest:diagnosticPin,rosterDigest:roster.digest,rosterRevision,witnessCount:accepted.length,signatureVerification:'ED25519_VERIFIED',organizationalIndependence:'UNVERIFIED',rosterSuccession:'UNVERIFIED',certification:'NOT_CERTIFIED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
