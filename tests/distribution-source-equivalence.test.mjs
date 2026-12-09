import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {mkdtempSync,mkdirSync,writeFileSync,rmSync,symlinkSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {execFileSync} from 'node:child_process';
import {encodeDistributionManifest} from '../scripts/offline-distribution-integrity.mjs';
import {collectDistributionSource,verifyDistributionSourceEquivalence} from '../scripts/distribution-source-equivalence.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
test('phase 293 exact committed source bytes must match signed distribution',{skip:process.platform!=='linux'},()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-equivalence-'));
  const repo=join(root,'repo'),dist=join(root,'dist');
  const git=(...args)=>execFileSync('/usr/bin/git',['-C',repo,...args],{encoding:'utf8',env:{PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null'}});
  const commit=()=>{git('add','.');git('-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-qm','fixture');return git('rev-parse','HEAD').trim();};
  try{
    mkdirSync(repo);mkdirSync(dist);git('init','-q');
    mkdirSync(join(repo,'scripts'));mkdirSync(join(dist,'scripts'));
    const bytes=Buffer.from('export const value = 1;\n'),changed=Buffer.from('export const value = 2;\n');
    writeFileSync(join(repo,'scripts/main.mjs'),bytes);
    writeFileSync(join(repo,'README.txt'),'not part of source-only distribution');
    const head=commit(),source=collectDistributionSource(repo,head);
    const {publicKey,privateKey}=generateKeyPairSync('ed25519'),der=publicKey.export({format:'der',type:'spki'}),signer=sha(der);
    function manifest(rows){
      const body=encodeDistributionManifest(1,'portable','0'.repeat(64),signer,rows);
      return [body,sha(body),1,'portable','0'.repeat(64),signer,der.toString('hex'),sign(null,Buffer.from(body),privateKey).toString('hex')];
    }
    const original=manifest([['scripts/main.mjs',bytes.length,sha(bytes)]]);
    writeFileSync(join(dist,'scripts/main.mjs'),bytes);
    const verify=(inputs=original,pin=source.digest,c=head)=>verifyDistributionSourceEquivalence(repo,c,pin,dist,inputs);
    const report=verify();
    assert.equal(report.equivalence,'EXACT_SOURCE_FILE_BYTES');
    assert.equal(report.reproducibleBuild,'NOT_PERFORMED');
    assert.equal(report.authorization,'DENY');
    assert.equal(report.fileCount,1);
    writeFileSync(join(repo,'scripts/main.mjs'),changed);
    assert.equal(verify().digest,report.digest);
    assert.throws(()=>verify(original,'0'.repeat(64)),/inventory pin mismatch/);
    const next=commit();
    assert.throws(()=>verify(original,source.digest,next),/inventory pin mismatch/);
    writeFileSync(join(dist,'scripts/main.mjs'),changed);
    assert.throws(()=>verify(),/inventory mismatch/);
    assert.throws(()=>verify(manifest([['scripts/main.mjs',changed.length,sha(changed)]])),/source equivalence mismatch/);
    writeFileSync(join(dist,'scripts/main.mjs'),bytes);
    writeFileSync(join(dist,'extra.txt'),'extra');
    assert.throws(()=>verify(manifest([['scripts/main.mjs',bytes.length,sha(bytes)],['extra.txt',5,sha('extra')]])),/source equivalence mismatch/);
    assert.throws(()=>collectDistributionSource(repo,'HEAD'),/Invalid source distribution pin/);
    symlinkSync('main.mjs',join(repo,'scripts/link.mjs'));
    assert.throws(()=>collectDistributionSource(repo,commit()),/Invalid source distribution tree entry/);
  }finally{rmSync(root,{recursive:true,force:true});}
});
