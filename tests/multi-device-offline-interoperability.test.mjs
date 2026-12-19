import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {encodeDistributionManifest} from '../scripts/offline-distribution-integrity.mjs';
import {simulateOfflineInstallation} from '../scripts/offline-installation-simulation.mjs';
import {runOfflineRuntimeSelfTest} from '../scripts/independent-offline-runtime-self-test.mjs';
import {encodeDeviceArchiveReceipt,verifyMultiDeviceOfflineInteroperability} from '../scripts/multi-device-offline-interoperability.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519'),der=publicKey.export({format:'der',type:'spki'});
  return {fp:sha(der),key:der.toString('hex'),privateKey};
}
const sig=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
test('phase 307 multi-device signed archive claims bind common simulation and independent challenge pins',()=>{
  const manifestSigner=pair(),first=pair(),second=pair(),other=pair();
  const context='a'.repeat(64),zero='0'.repeat(64),commit='c'.repeat(40);
  const local=runOfflineRuntimeSelfTest(),payload=Buffer.from('export const fixture=1;\n');
  const oid=createHash('sha1').update('blob '+payload.length+'\0').update(payload).digest('hex');
  const source=JSON.stringify([1,commit,'SCRIPTS_MJS_ONLY',[['scripts/fixture.mjs',payload.length,sha(payload),oid]]]);
  const sourcePin=sha('PALACO-BOOK1-DISTRIBUTION-SOURCE-V1\0'+source);
  const dep=JSON.stringify([1,commit,zero,zero,[],[],[]]),depPin=sha('PALACO-BOOK1-DEPENDENCY-INVENTORY-V1\0'+dep);
  const manifest=encodeDistributionManifest(1,'portable',zero,manifestSigner.fp,[['scripts/fixture.mjs',payload.length,sha(payload)]]);
  const header=Buffer.from(JSON.stringify([1,commit,sourcePin,depPin,source,dep,manifest,'UNSIGNED_DRAFT']));
  const len=Buffer.alloc(4);len.writeUInt32BE(header.length);
  const bytes=Buffer.concat([Buffer.from('PALACO-BOOK1-SOURCE-ARCHIVE-V1\n'),len,header,payload]);
  const args=[bytes,sha(bytes),commit,sourcePin,depPin,sha(manifest),1,'portable',zero,manifestSigner.fp,manifestSigner.key,sig(manifest,manifestSigner)];
  const simulation=simulateOfflineInstallation(...args);
  const roster=[[first.fp,'1'.repeat(64),'3'.repeat(64)],[second.fp,'2'.repeat(64),'4'.repeat(64)]];
  function receipt(row,p){
    const body=encodeDeviceArchiveReceipt(context,sha(bytes),simulation.digest,...row);
    return [body,p.key,sig(body,p)];
  }
  const receipts=[receipt(roster[0],first),receipt(roster[1],second)];
  const head=sha('PALACO-BOOK1-INTEROPERABILITY-HEAD-V1\0'+JSON.stringify([1,context,sha(bytes),simulation.digest,
    roster.map((r,i)=>[r[0],sha(receipts[i][0])]).sort((a,b)=>a[0]<b[0]?-1:1)]));
  const check=(r=roster,s=receipts,h=head,archive=args,ctx=context)=>verifyMultiDeviceOfflineInteroperability(ctx,local.digest,archive,r,s,h);
  const report=check();
  assert.equal(report.deviceCount,2);
  assert.equal(report.remoteRuntimeExecution,'ATTESTED_NOT_OBSERVED');
  assert.equal(report.authorization,'DENY');
  assert.equal(report.digest,head);
  assert.equal(check([...roster].reverse(),[...receipts].reverse()).digest,head);
  assert.throws(()=>check([roster[0]],[receipts[0]]),/roster size/);
  assert.throws(()=>check([roster[0],roster[0]]),/role overlap/);
  assert.throws(()=>check([roster[0],[manifestSigner.fp,...roster[1].slice(1)]]),/role overlap/);
  assert.throws(()=>check([roster[0],[second.fp,roster[0][1],roster[1][2]]]),/challenge/);
  assert.throws(()=>check([roster[0],[second.fp,zero,roster[1][2]]]),/challenge/);
  assert.throws(()=>check(roster,[receipts[1],receipts[0]]),/receipt binding mismatch/);
  assert.throws(()=>check(roster,[receipts[0],[receipts[1][0],other.key,receipts[1][2]]]),/Untrusted interoperability device key/);
  assert.throws(()=>check(roster,[receipts[0],[receipts[1][0],second.key,'0'.repeat(128)]]),/Invalid interoperability signature/);
  assert.throws(()=>check(roster,receipts,zero),/external head mismatch/);
  assert.throws(()=>check(roster,receipts,head,args,zero),/receipt binding mismatch/);
  assert.throws(()=>check([roster[0],[second.fp,roster[1][1],zero]]),/receipt binding mismatch/);
  const corrupt=Buffer.from(bytes);corrupt[corrupt.length-1]^=1;
  assert.throws(()=>check(roster,receipts,head,[corrupt,sha(corrupt),...args.slice(2)]),/payload digest mismatch/);
  assert.throws(()=>check(new Proxy(roster,{})),/roster size/);
});
