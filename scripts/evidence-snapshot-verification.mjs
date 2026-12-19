// Phase 247: bounded two-pass evidence snapshot verification; not OS snapshot isolation.
import { createHash } from 'node:crypto';
import { realpathSync, opendirSync, lstatSync, openSync, fstatSync, readSync, closeSync, constants } from 'node:fs';
import { join } from 'node:path';
const LIMITS=Object.freeze({quarantine:600,spent:256,'full-state':700000,issuance:4096});
const MAX_BYTES=64*1024*1024;
const hash=v=>createHash('sha256').update(v).digest('hex');
const commitment=v=>hash('PALACO-BOOK1-EVIDENCE-SNAPSHOT-V1\0'+v);
function metadata(s){return [s.dev,s.ino,s.size,s.mode,s.nlink,s.mtimeNs,s.ctimeNs].map(String);}
function same(a,b){return JSON.stringify(a)===JSON.stringify(b);}
function collect(root,kinds,budget){
  const rootBefore=lstatSync(root,{bigint:true});
  if(!rootBefore.isDirectory()||rootBefore.isSymbolicLink())throw new Error('Invalid snapshot root');
  const dir=opendirSync(root),rows=[];
  try{
    let entry,n=0;
    while((entry=dir.readSync())!==null){
      if(++n>30000)throw new Error('Snapshot inventory limit');
      const kind=kinds.find(k=>entry.name.endsWith('.'+k));
      if(!kind)continue;
      if(!/^[0-9a-f]{64}$/.test(entry.name.slice(0,-kind.length-1))||!entry.isFile()||entry.isSymbolicLink())
        throw new Error('Invalid snapshot entry');
      const path=join(root,entry.name),observed=lstatSync(path,{bigint:true});
      const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
      try{
        const before=fstatSync(fd,{bigint:true});
        if(!before.isFile()||!same(metadata(before),metadata(observed))||before.size<1n||before.size>BigInt(LIMITS[kind]))
          throw new Error('Invalid snapshot file');
        const size=Number(before.size);
        budget.bytes+=size+1;
        if(budget.bytes>MAX_BYTES)throw new Error('Snapshot aggregate byte limit');
        const buf=Buffer.alloc(size+1);let used=0;
        while(used<buf.length){const n=readSync(fd,buf,used,buf.length-used,null);if(!n)break;used+=n;}
        const after=fstatSync(fd,{bigint:true}),named=lstatSync(path,{bigint:true});
        if(used!==size||!same(metadata(before),metadata(after))||!same(metadata(before),metadata(named)))
          throw new Error('Snapshot file changed');
        rows.push([kind,entry.name,size,hash(buf.subarray(0,used)),metadata(before)]);
      }finally{closeSync(fd);}
    }
  }finally{dir.closeSync();}
  if(!same(metadata(rootBefore),metadata(lstatSync(root,{bigint:true}))))throw new Error('Snapshot directory changed');
  return {root:metadata(rootBefore),rows};
}
function scan(evidence,issuance,budget){
  const a=collect(evidence,['quarantine','spent','full-state'],budget);
  const b=collect(issuance,['issuance'],budget);
  const rows=[...a.rows,...b.rows].sort((x,y)=>x[1]<y[1]?-1:x[1]>y[1]?1:0);
  if(rows.length>30000)throw new Error('Snapshot aggregate inventory limit');
  return {roots:[a.root,b.root],rows};
}
// Requires trusted, separate roots and quiescent writers. Detects observed changes,
// not adversarial changes restored between observations or actual power-loss durability.
export function observeEvidenceSnapshot(evidenceDirectory,issuanceDirectory){
  if(typeof constants.O_NOFOLLOW!=='number'||typeof constants.O_NONBLOCK!=='number')throw new Error('Unsupported snapshot inspection');
  const evidence=realpathSync(evidenceDirectory),issuance=realpathSync(issuanceDirectory);
  if(evidence===issuance)throw new Error('Snapshot roots must be distinct');
  const budget={bytes:0},first=scan(evidence,issuance,budget),second=scan(evidence,issuance,budget);
  if(!same(first,second))throw new Error('Snapshot changed between observations');
  const encoded=JSON.stringify([1,first.rows.map(row=>row.slice(0,4))]);
  return Object.freeze({encoded,digest:commitment(encoded),fileCount:first.rows.length,bytesReadBudget:budget.bytes,
    observation:'TWO_PASS_MATCH',atomicity:'UNVERIFIED',writerQuiescence:'UNVERIFIED',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
export function verifyEvidenceSnapshot(evidenceDirectory,issuanceDirectory,trustedDigest){
  if(typeof trustedDigest!=='string'||!/^[0-9a-f]{64}$/.test(trustedDigest))throw new Error('Invalid snapshot anchor');
  const result=observeEvidenceSnapshot(evidenceDirectory,issuanceDirectory);
  if(result.digest!==trustedDigest)throw new Error('Snapshot anchor mismatch');
  return Object.freeze({...result,integrity:'MATCHES_SUPPLIED_EXTERNAL_DIGEST',externalCustody:'UNVERIFIED'});
}
