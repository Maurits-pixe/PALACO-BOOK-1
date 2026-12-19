import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {encodeDistributionManifest} from '../scripts/offline-distribution-integrity.mjs';
import {simulateOfflineInstallation} from '../scripts/offline-installation-simulation.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const magic=Buffer.from('PALACO-BOOK1-SOURCE-ARCHIVE-V1\n');
test('phase 305 Git-free virtual installation verifies canonical signed inventory and every payload byte',()=>{
  const {publicKey,privateKey}=generateKeyPairSync('ed25519'),der=publicKey.export({format:'der',type:'spki'});
  const signer=sha(der),commit='c'.repeat(40),zero='0'.repeat(64),payload=Buffer.from('export const a=1;\n');
  const oid=createHash('sha1').update('blob '+payload.length+'\0').update(payload).digest('hex');
  const dependency=JSON.stringify([1,commit,zero,zero,[],[],[]]),depPin=sha('PALACO-BOOK1-DEPENDENCY-INVENTORY-V1\0'+dependency);
  function fixture(path='scripts/a.mjs'){
    const rows=[[path,payload.length,sha(payload),oid]];
    const source=JSON.stringify([1,commit,'SCRIPTS_MJS_ONLY',rows]),sourcePin=sha('PALACO-BOOK1-DISTRIBUTION-SOURCE-V1\0'+source);
    const manifest=encodeDistributionManifest(1,'portable',zero,signer,[['scripts/a.mjs',payload.length,sha(payload)]]);
    const header=[1,commit,sourcePin,depPin,source,dependency,manifest,'UNSIGNED_DRAFT'];
    const args=[commit,sourcePin,depPin,sha(manifest),1,'portable',zero,signer,der.toString('hex'),sign(null,Buffer.from(manifest),privateKey).toString('hex')];
    return {header,args};
  }
  function pack(header,data=payload){
    const body=Buffer.from(JSON.stringify(header)),length=Buffer.alloc(4);length.writeUInt32BE(body.length);
    return Buffer.concat([magic,length,body,data]);
  }
  const {header,args}=fixture(),bytes=pack(header);
  const check=(b=bytes,pin=sha(b),a=args)=>simulateOfflineInstallation(b,pin,...a);
  const result=check();
  assert.equal(result.fileCount,1);assert.equal(result.payloadBytes,payload.length);
  assert.equal(result.filesystemWrites,'NOT_PERFORMED');assert.equal(result.execution,'NOT_PERFORMED');
  assert.equal(result.authorization,'DENY');assert.equal(result.gitAncestry,'NOT_VERIFIED_OFFLINE');
  assert.equal(check().digest,result.digest);
  assert.deepEqual(result.virtualFiles,[['scripts/a.mjs',payload.length,sha(payload)]]);
  assert.throws(()=>check(bytes,zero),/archive pin mismatch/);
  const corrupt=Buffer.from(bytes);corrupt[corrupt.length-1]^=1;
  assert.throws(()=>check(corrupt),/payload digest mismatch/);
  assert.throws(()=>check(bytes.subarray(0,-1)),/truncated payload/);
  assert.throws(()=>check(Buffer.concat([bytes,Buffer.from([0])])),/trailing bytes/);
  const badMagic=Buffer.from(bytes);badMagic[0]^=1;
  assert.throws(()=>check(badMagic),/Invalid simulation magic/);
  const badLength=Buffer.from(bytes);badLength.writeUInt32BE(0xffffffff,magic.length);
  assert.throws(()=>check(badLength),/header length/);
  assert.throws(()=>check(pack(header.map((v,i)=>i===7?'RELEASED':v))),/header binding mismatch/);
  assert.throws(()=>check(pack(header.map((v,i)=>i===5?'[]':v))),/metadata pin mismatch/);
  assert.throws(()=>check(bytes,sha(bytes),args.map((v,i)=>i===9?'0'.repeat(128):v)),/Invalid simulation signature/);
  const traversal=fixture('scripts/../escape.mjs'),badPath=pack(traversal.header);
  assert.throws(()=>check(badPath,sha(badPath),traversal.args),/Invalid distribution path/);
  const outside=fixture('outside.mjs'),outsideBytes=pack(outside.header);
  assert.throws(()=>check(outsideBytes,sha(outsideBytes),outside.args),/source order or scope/);
  const wrong=fixture('scripts/b.mjs'),wrongBytes=pack(wrong.header);
  assert.throws(()=>check(wrongBytes,sha(wrongBytes),wrong.args),/manifest binding mismatch/);
});
