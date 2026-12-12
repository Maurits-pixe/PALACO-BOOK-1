// Phase 229: bounded read-only constitutional audit against external expectations.
import { createHash } from 'node:crypto';
import { realpathSync, opendirSync } from 'node:fs';
import { readFullState } from './durable-full-state.mjs';
import { readGovernanceQuarantine } from './run-tests-bounded.mjs';
import { readConsumedRecoveryChallenge } from './recovery-challenge-replay.mjs';
import { verifyQuarantineHistory } from './quarantine-history.mjs';
const MAX=10000;
// Phase 231: cap cumulative history reads before filesystem access.
// Base audit reads each incident twice; each bundle replays history and its selected incident.
const MAX_HISTORY_READS=100000;
export function validateAuditResourceBudget(incidentCount,bundleCount,spentCount) {
  for(const n of [incidentCount,bundleCount,spentCount])
    if(!Number.isSafeInteger(n)||n<0||n>MAX) throw new Error('Invalid audit resource count');
  const estimatedReads=2*incidentCount+bundleCount*(incidentCount+1)+spentCount+2*bundleCount;
  if(estimatedReads>MAX_HISTORY_READS) throw new Error('Cumulative audit resource budget exceeded');
  return estimatedReads;
}
function hex(v) {
  if(typeof v!=='string'||v.length!==64||!/^[0-9a-f]{64}$/.test(v)) throw new Error('Invalid audit digest');
  return v;
}
function snapshot(input) {
  if(!Array.isArray(input)||input.length>MAX) throw new Error('Invalid audit inventory');
  const ids=[],seen=new Set();
  for(let i=0,n=input.length;i<n;i++){
    const d=Object.getOwnPropertyDescriptor(input,String(i));
    if(!d||!Object.hasOwn(d,'value')) throw new Error('Invalid audit entry');
    const id=hex(d.value);
    if(seen.has(id)) throw new Error('Duplicate audit entry');
    seen.add(id);ids.push(id);
  }
  return ids;
}
function inventory(root) {
  const groups={quarantine:[],spent:[],'full-state':[]};
  const dir=opendirSync(root);
  try {
    let entry,n=0;
    while((entry=dir.readSync())!==null){
      if(++n>30000) throw new Error('Audit inventory limit');
      const name=entry.name;
      const suffix=Object.keys(groups).find(s=>name.endsWith('.'+s));
      if(!suffix) continue;
      const id=hex(name.slice(0,-suffix.length-1));
      if(!entry.isFile()||entry.isSymbolicLink()) throw new Error('Invalid audit file type');
      groups[suffix].push(id);
      if(groups[suffix].length>MAX) throw new Error('Audit group limit');
    }
  } finally {dir.closeSync();}
  for(const ids of Object.values(groups)) ids.sort();
  return groups;
}
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const sorted=ids=>[...ids].sort();
// Expected inventories, checkpoint and signer must be supplied from trusted custody.
// This audit does not authenticate those external anchors or guarantee a filesystem snapshot.
export function auditConstitutionalEvidence(directory,history,count,head,fingerprint,expectedBundles,expectedSpent) {
  hex(head);hex(fingerprint);
  const ids=snapshot(history),bundles=snapshot(expectedBundles),spent=snapshot(expectedSpent);
  if(!Number.isSafeInteger(count)||count!==ids.length) throw new Error('Audit count mismatch');
  validateAuditResourceBudget(ids.length,bundles.length,spent.length);
  const expectedIncidents=new Set(ids),expectedChallenges=new Set(spent);
  const root=realpathSync(directory),before=inventory(root);
  if(!same(before.quarantine,sorted(ids))||!same(before.spent,sorted(spent))||!same(before['full-state'],sorted(bundles)))
    throw new Error('Audit inventory mismatch');
  verifyQuarantineHistory(root,ids,count,head);
  for(const id of ids) readGovernanceQuarantine(root,id);
  for(const id of spent) readConsumedRecoveryChallenge(root,id);
  const challenges=new Set(),incidents=new Map(),rows=[];
  for(const id of sorted(bundles)){
    const row=readFullState(root,id,count,head,fingerprint);
    if(!expectedChallenges.has(row.challenge)||!expectedIncidents.has(row.incident)) throw new Error('Unlinked audit evidence');
    if(challenges.has(row.challenge)) throw new Error('Repeated transition challenge');
    challenges.add(row.challenge);
    if(incidents.has(row.incident)&&incidents.get(row.incident)!==row.next) throw new Error('Conflicting transition');
    incidents.set(row.incident,row.next);
    rows.push([id,row.incident,row.challenge,row.next,row.digest]);
  }
  if(challenges.size!==spent.length) throw new Error('Orphan spent evidence');
  if(!same(before,inventory(root))) throw new Error('Audit inventory changed');
  const orphanIncidents=Object.freeze(ids.filter(id=>!incidents.has(id)));
  const encoded=JSON.stringify([1,ids,count,head,fingerprint,sorted(spent),rows,orphanIncidents]);
  const digest=createHash('sha256').update('PALACO-BOOK1-CONSTITUTIONAL-AUDIT-V1\0').update(encoded).digest('hex');
  return Object.freeze({digest,encoded,count,bundleCount:bundles.length,spentCount:spent.length,orphanIncidents,
    integrity:'VERIFIED_AGAINST_SUPPLIED_ANCHORS',custody:'UNVERIFIED',independence:'UNVERIFIED',
    recoveryExecution:'BLOCKED',authorization:'DENY'});
}
