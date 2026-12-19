import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {mkdtempSync,mkdirSync,writeFileSync,rmSync,symlinkSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {execFileSync} from 'node:child_process';
import {encodeDistributionManifest} from '../scripts/offline-distribution-integrity.mjs';
import {collectDistributionSource} from '../scripts/distribution-source-equivalence.mjs';
import {encodeReleaseCheckpoint} from '../scripts/signed-software-release-succession.mjs';
import {encodeRuntimeIdentity,inspectOfflineRuntime,verifyOfflineRuntimeIdentity} from '../scripts/independent-offline-runtime-verification.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519'),der=publicKey.export({format:'der',type:'spki'});
  return {fp:sha(der),key:der.toString('hex'),privateKey};
}
const sig=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
test('phase 295 authenticates static runtime bytes against original signed source and release',{skip:process.platform!=='linux'||!['x64','arm64'].includes(process.arch)},()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-runtime-')),repo=join(root,'repo'),dist=join(root,'dist'),runtime=join(root,'runtime');
  const git=(...args)=>execFileSync('/usr/bin/git',['-C',repo,...args],{encoding:'utf8',env:{PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null'}});
  try{
    mkdirSync(repo);mkdirSync(dist);git('init','-q');
    mkdirSync(join(repo,'scripts'));mkdirSync(join(dist,'scripts'));
    const bytes=Buffer.from('export const x=1;\n'),bin=Buffer.from('static fixture; never executed');
    writeFileSync(join(repo,'scripts/main.mjs'),bytes);writeFileSync(join(dist,'scripts/main.mjs'),bytes);writeFileSync(runtime,bin);
    git('add','.');git('-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-qm','fixture');
    const commit=git('rev-parse','HEAD').trim(),source=collectDistributionSource(repo,commit);
    const a=pair(),b=pair(),d=pair(),t=pair(),zero='0'.repeat(64),ctx='a'.repeat(64);
    const manifest=encodeDistributionManifest(1,'portable',zero,d.fp,[['scripts/main.mjs',bytes.length,sha(bytes)]]);
    const distribution=[manifest,sha(manifest),1,'portable',zero,d.fp,d.key,sig(manifest,d)];
    const release=encodeReleaseCheckpoint(1,zero,ctx,commit,sha(manifest),source.digest,[a.key,b.key],[]);
    const history=[[release,[],[[a.fp,sig(release,a)],[b.fp,sig(release,b)]]]];
    const releaseInputs=[history,[a.fp,b.fp],sha(release),1,ctx,commit,sha(manifest),source.digest];
    const sourceInputs=[repo,commit,source.digest,dist,distribution];
    const body=encodeRuntimeIdentity(sha(release),sha(manifest),source.digest,commit,process.platform,process.arch,bin.length,sha(bin),t.fp);
    const check=(encoded=body,pin=sha(body),signature=sig(body,t),signer=t,ri=releaseInputs,si=sourceInputs,path=runtime)=>
      verifyOfflineRuntimeIdentity(path,encoded,pin,signer.fp,signer.key,signature,ri,si);
    const report=check();
    assert.equal(report.runtimeDigest,sha(bin));assert.equal(report.loadedProcess,'UNVERIFIED');
    assert.equal(report.execution,'NOT_PERFORMED');assert.equal(report.authorization,'DENY');
    assert.throws(()=>check(body,zero),/commitment mismatch/);
    assert.throws(()=>check(body,sha(body),'0'.repeat(128)),/Invalid runtime signature/);
    assert.throws(()=>check(body,sha(body),sig(body,a),a),/overlaps release history/);
    const wrong=encodeRuntimeIdentity(sha(release),sha(manifest),source.digest,commit,process.platform,process.arch==='x64'?'arm64':'x64',bin.length,sha(bin),t.fp);
    assert.throws(()=>check(wrong,sha(wrong),sig(wrong,t)),/target mismatch/);
    const other=encodeRuntimeIdentity(sha(release),sha(manifest),source.digest,'f'.repeat(40),process.platform,process.arch,bin.length,sha(bin),t.fp);
    assert.throws(()=>check(other,sha(other),sig(other,t)),/canonical binding mismatch/);
    writeFileSync(runtime,Buffer.alloc(bin.length,65));assert.throws(()=>check(),/executable digest mismatch/);
    writeFileSync(runtime,bin);
    symlinkSync(runtime,join(root,'link'));assert.throws(()=>check(body,sha(body),sig(body,t),t,releaseInputs,sourceInputs,join(root,'link')),/file type/);
    assert.throws(()=>inspectOfflineRuntime('relative',bin.length,sha(bin)),/Invalid runtime path/);
    assert.throws(()=>inspectOfflineRuntime(runtime,0,sha(bin)),/Invalid runtime size/);
    writeFileSync(join(dist,'scripts/main.mjs'),'changed');assert.throws(()=>check(),/inventory mismatch/);
  }finally{rmSync(root,{recursive:true,force:true});}
});
