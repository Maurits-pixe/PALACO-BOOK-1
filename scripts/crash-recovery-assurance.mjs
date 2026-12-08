// Phase 238: read-only crash diagnostics, never cleanup or recovery authority.
import { createHash } from 'node:crypto';
import { realpathSync, opendirSync, lstatSync } from 'node:fs';
import { join } from 'node:path';
import { verifyStorageCheckpoint } from './storage-rollback-checkpoint.mjs';
import { validateAggregateInventoryBudget } from './aggregate-resource-assurance.mjs';
const PREFIXES=['.palaco-quarantine-','.palaco-spent-','.palaco-full-state-'];
function inventory(root){
  const dir=opendirSync(root),rows=[];
  try{
    let entry,n=0;
    while((entry=dir.readSync())!==null){
      if(++n>30000)throw new Error('Crash inventory limit');
      const prefix=PREFIXES.find(p=>entry.name.startsWith(p));
      if(!prefix)continue;
      if(rows.length>=256)throw new Error('Crash staging limit');
      const name=entry.name;
      if(name.length!==prefix.length+6||! /^[A-Za-z0-9]{6}$/.test(name.slice(prefix.length)))
        throw new Error('Invalid staging name');
      const stat=lstatSync(join(root,name));
      if(!stat.isDirectory()||stat.isSymbolicLink())throw new Error('Invalid staging type');
      rows.push([name,prefix, String(stat.dev),String(stat.ino),String(stat.mtimeMs),String(stat.ctimeMs)]);
    }
  }finally{dir.closeSync();}
  return rows.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
}
// A trusted quiescent directory is required. Staging may also belong to a live writer.
// No traversal, deletion, publication, repair or automatic retry is performed.
export function inspectCrashRecovery(encoded,trustedDigest,trustedGeneration,signature,
  directory,...checkpointInputs){
  const [history,count,head,transitionFingerprint,bundles,spent]=checkpointInputs;
  const resources=validateAggregateInventoryBudget(history,bundles,spent);
  if(count!==history.length)throw new Error('Aggregate history count mismatch');
  const root=realpathSync(directory);
  const before=inventory(root);
  const checkpoint=verifyStorageCheckpoint(encoded,trustedDigest,trustedGeneration,signature,root,...checkpointInputs);
  const after=inventory(root);
  if(JSON.stringify(before)!==JSON.stringify(after))throw new Error('Crash staging inventory changed');
  const staged=Object.freeze(before.map(row=>Object.freeze({name:row[0],kind:row[1],
    status:'UNRESOLVED_STAGING'})));
  const disposition=staged.length?'MANUAL_REVIEW_REQUIRED':'NO_RECOGNIZED_STAGING';
  const report=JSON.stringify([1,checkpoint.digest,checkpoint.generation,checkpoint.assuranceDigest,
    staged.map(s=>[s.name,s.kind,s.status]),disposition,'HOLD','DENY','BLOCKED']);
  const digest=createHash('sha256').update('PALACO-BOOK1-CRASH-DIAGNOSTIC-V1\0').update(report).digest('hex');
  return Object.freeze({digest,encoded:report,staged,disposition,checkpoint:checkpoint.digest,resources,
    writerQuiescence:'UNVERIFIED',crashDurability:'UNVERIFIED',externalFreshness:'UNVERIFIED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
