import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {mkdtempSync,mkdirSync,writeFileSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {encodeDistributionManifest,verifyOfflineDistribution} from '../scripts/offline-distribution-integrity.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
test('phase 289 exact signed offline distribution inventory and version pins',()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-distribution-'));
  try{
    const {publicKey,privateKey}=generateKeyPairSync('ed25519'),der=publicKey.export({format:'der',type:'spki'});
    const signer=sha(der),previous='a'.repeat(64),bytes=Buffer.from([0,255,13,10]),text=Buffer.from('PALACO');
    mkdirSync(join(root,'assets'));writeFileSync(join(root,'assets','proof.bin'),bytes);writeFileSync(join(root,'README.txt'),text);
    const rows=[['assets/proof.bin',bytes.length,sha(bytes)],['README.txt',text.length,sha(text)]];
    const body=encodeDistributionManifest(2,'portable',previous,signer,rows),pin=sha(body),signature=sign(null,Buffer.from(body),privateKey).toString('hex');
    const check=(v=2,p=pin,s=signature)=>verifyOfflineDistribution(root,body,p,v,'portable',previous,signer,der.toString('hex'),s);
    const result=check();
    assert.equal(result.fileCount,2);assert.equal(result.authorization,'DENY');assert.equal(result.installation,'NOT_PERFORMED');
    assert.equal(encodeDistributionManifest(2,'portable',previous,signer,[...rows].reverse()),body);
    assert.throws(()=>check(1),/canonical binding mismatch/);
    assert.throws(()=>check(2,'0'.repeat(64)),/commitment mismatch/);
    assert.throws(()=>check(2,pin,'0'.repeat(128)),/Invalid distribution signature/);
    writeFileSync(join(root,'extra.txt'),'extra');assert.throws(()=>check(),/inventory mismatch/);rmSync(join(root,'extra.txt'));
    mkdirSync(join(root,'extra'));assert.throws(()=>check(),/inventory mismatch/);rmSync(join(root,'extra'),{recursive:true});
    writeFileSync(join(root,'README.txt'),'palaco');assert.throws(()=>check(),/inventory mismatch/);
    rmSync(join(root,'README.txt'));assert.throws(()=>check(),/inventory mismatch/);
    for(const path of ['../escape','C:/file','CON.txt','assets/NUL','a.','/absolute','a\\b','a//b']){
      assert.throws(()=>encodeDistributionManifest(2,'portable',previous,signer,[[path,0,sha('')]]),/Invalid distribution path/);
    }
    for(const paths of [['a','A'],['dir/a','DIR/b'],['a','a/b'],['a','a']]){
      assert.throws(()=>encodeDistributionManifest(2,'portable',previous,signer,paths.map(p=>[p,0,sha('')])),/path collision/);
    }
  }finally{rmSync(root,{recursive:true,force:true});}
});
