import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash,generateKeyPairSync,sign } from 'node:crypto';
import { encodeExternalAnchorRegistry } from '../scripts/external-trust-anchor-registry.mjs';
import { encodeRevocationSnapshot } from '../scripts/historical-revocation-continuity.mjs';
import { encodeSignerIndependence } from '../scripts/signer-independence.mjs';
import { encodeAssessorRoster } from '../scripts/assessor-revocation-continuity.mjs';
import { encodeRegisterObservation,compareRegisterObservations } from '../scripts/independent-split-view-detection.mjs';
import { mkdtempSync,rmSync,readFileSync,writeFileSync,unlinkSync,symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { persistSplitViewIncident,readSplitViewIncident,auditSplitViewIncidents } from '../scripts/durable-split-view-incident-quarantine.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(role){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  const der=publicKey.export({format:'der',type:'spki'});
  return {privateKey,entry:{role,fingerprint:sha(der),publicKeyHex:der.toString('hex')}};
}
const sig=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
test('phase 266 persists and independently replays conflicting observations',()=>{
  const authority=pair('CUSTODY'),a=pair('CUSTODY'),b=pair('CUSTODY'),clock=pair('TIME'),assessor=pair('CUSTODY');
  const entries=[a.entry,b.entry,clock.entry],registry=encodeExternalAnchorRegistry(1,entries),rd=sha(registry);
  const reg=[registry,rd,1,authority.entry.publicKeyHex,authority.entry.fingerprint,sig(registry,authority)];
  const zero='0'.repeat(64),context='c'.repeat(64),first='a'.repeat(64),second='b'.repeat(64);
  const prev=encodeRevocationSnapshot(1,zero,rd,[]);
  const current=encodeRevocationSnapshot(2,sha(prev),rd,[]);
  const rev=[prev,sha(prev),current,sig(current,authority)];
  const ind=encodeSignerIndependence(rd,1,assessor.entry.fingerprint,'1'.repeat(64),'2'.repeat(64),
    entries.map((e,i)=>({fingerprint:e.fingerprint,controlDomain:String(i+3).repeat(64)})));
  const independence=[ind,sha(ind),sig(ind,assessor),assessor.entry.publicKeyHex,assessor.entry.fingerprint];
  const rp=encodeAssessorRoster(1,zero,rd,[assessor.entry.fingerprint],[]);
  const rn=encodeAssessorRoster(2,sha(rp),rd,[assessor.entry.fingerprint],[]);
  const roster=[rp,sha(rp),rn,sha(rn),sig(rn,authority)];
  function observation(head,p,g=3,ctx=context,eligibility=sha(current)){
    const encoded=encodeRegisterObservation(rd,1,eligibility,g,ctx,head,p.entry.fingerprint);
    return [head,p.entry.fingerprint,sig(encoded,p)];
  }
  const left=observation(first,a),right=observation(second,b);
  const check=(l=left,r=right,pin=sha(current),g=3,ctx=context,rv=rev,rr=roster)=>
    compareRegisterObservations(l,r,reg,rv,independence,rr,pin,g,ctx);
  const args=[left,right,reg,rev,independence,roster,sha(current),3,context];
  const root=mkdtempSync(join(tmpdir(),'palaco-split-view-'));
  try{
    const saved=persistSplitViewIncident(root,...args);
    const pins=[[saved.incident,saved.storageDigest]],path=join(root,saved.incident+'.split-view');
    const read=()=>readSplitViewIncident(root,...pins[0]);
    const audit=()=>auditSplitViewIncidents(root,pins);
    assert.equal(saved.disposition,'QUARANTINE_REQUIRED');
    assert.equal(saved.authorization,'DENY');
    assert.equal(saved.recoveryExecution,'BLOCKED');
    assert.deepEqual(read(),saved);
    assert.equal(audit().count,1);
    assert.throws(()=>persistSplitViewIncident(root,...args),/EEXIST/);
    assert.throws(()=>persistSplitViewIncident(root,right,left,...args.slice(2)),/EEXIST/);
    assert.throws(()=>persistSplitViewIncident(root,left,observation(first,b),...args.slice(2)),/No conflicting/);
    assert.throws(()=>persistSplitViewIncident(root,left,[second,b.entry.fingerprint,'0'.repeat(128)],...args.slice(2)),/signature/);
    assert.throws(()=>readSplitViewIncident(root,saved.incident,zero),/storage anchor mismatch/);
    assert.throws(()=>auditSplitViewIncidents(root,[pins[0],pins[0]]),/Duplicate incident pin/);
    assert.throws(()=>auditSplitViewIncidents(root,[]),/inventory mismatch/);
    const bytes=readFileSync(path);
    unlinkSync(path);assert.throws(audit,/inventory mismatch/);
    writeFileSync(path,bytes);assert.deepEqual(read(),saved);
    writeFileSync(path,Buffer.alloc(bytes.length,65));assert.throws(read,/storage anchor mismatch/);
    writeFileSync(path,bytes);
    const extra=join(root,zero+'.split-view');writeFileSync(extra,bytes);
    assert.throws(audit,/inventory mismatch/);unlinkSync(extra);
    unlinkSync(path);const other=join(root,'other');writeFileSync(other,bytes);symlinkSync(other,path);
    assert.throws(read);assert.throws(audit,/Invalid incident inventory file/);
  }finally{rmSync(root,{recursive:true,force:true});}
});
