import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {mkdtempSync,mkdirSync,writeFileSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {execFileSync} from 'node:child_process';
import {collectDistributionSource} from '../scripts/distribution-source-equivalence.mjs';
import {collectDependencyInventory} from '../scripts/offline-dependency-inventory.mjs';
import {buildReproducibleSourceArchive} from '../scripts/reproducible-offline-source-archive.mjs';
import {encodeDistributionManifest} from '../scripts/offline-distribution-integrity.mjs';
import {runOfflineRuntimeSelfTest,reviewOfflineRuntimeAndArchive} from '../scripts/independent-offline-runtime-self-test.mjs';
import {encodeDeviceArchiveReceipt,verifyMultiDeviceOfflineInteroperability} from '../scripts/multi-device-offline-interoperability.mjs';
import {appendOfflineVaultEvidence,inspectOfflineEvidenceVault} from '../scripts/durable-offline-evidence-vault.mjs';
import {reviewConstitutionalReleaseCandidate} from '../scripts/constitutional-release-candidate-review.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519'),der=publicKey.export({format:'der',type:'spki'});
  return {fp:sha(der),key:der.toString('hex'),sign:body=>sign(null,Buffer.from(body),privateKey).toString('hex')};
}
test('phase 309 real source archive, signed device receipts and durable vault replay',{skip:process.platform!=='linux'},()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-candidate-')),repo=join(root,'repo'),vault=join(root,'vault');
  const git=(...args)=>execFileSync('/usr/bin/git',['-C',repo,...args],{encoding:'utf8',env:{PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null'}});
  try{
    mkdirSync(repo);mkdirSync(vault);git('init','-q');mkdirSync(join(repo,'scripts'));
    const pkg={name:'fixture',version:'1.0.0'},p=JSON.stringify(pkg),l=JSON.stringify({lockfileVersion:3,packages:{'':pkg}});
    writeFileSync(join(repo,'package.json'),p);writeFileSync(join(repo,'package-lock.json'),l);
    writeFileSync(join(repo,'scripts/a.mjs'),'export const a=1;\n');
    git('add','.');git('-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-qm','fixture');
    const commit=git('rev-parse','HEAD').trim(),source=collectDistributionSource(repo,commit),dep=collectDependencyInventory(repo,commit,sha(p),sha(l));
    const zero='0'.repeat(64),context='a'.repeat(64),signer=pair(),devices=[pair(),pair()],self=runOfflineRuntimeSelfTest();
    const r=[repo,commit,source.digest,sha(p),sha(l),dep.digest,1,'portable',zero,signer.fp];
    const archive=buildReproducibleSourceArchive(...r),manifest=encodeDistributionManifest(1,'portable',zero,signer.fp,source.rows.map(v=>v.slice(0,3)));
    const a=[archive.bytes,archive.digest,commit,source.digest,dep.digest,sha(manifest),1,'portable',zero,signer.fp,signer.key,signer.sign(manifest)];
    const runtime=reviewOfflineRuntimeAndArchive(self.digest,...a);
    const roster=devices.map((d,i)=>[d.fp,String(i+1).repeat(64),String(i+3).repeat(64)]);
    const receipts=roster.map((row,i)=>{
      const body=encodeDeviceArchiveReceipt(context,archive.digest,runtime.installationSimulationDigest,...row);
      return [body,devices[i].key,devices[i].sign(body)];
    });
    const head=sha('PALACO-BOOK1-INTEROPERABILITY-HEAD-V1\0'+JSON.stringify([1,context,archive.digest,runtime.installationSimulationDigest,
      roster.map((row,i)=>[row[0],sha(receipts[i][0])]).sort((a,b)=>a[0]<b[0]?-1:1)]));
    const device=verifyMultiDeviceOfflineInteroperability(context,self.digest,a,roster,receipts,head);
    const append=(pins,text)=>appendOfflineVaultEvidence(vault,context,pins,Buffer.from(text),sha(text)).historyPins;
    const one=append([],runtime.encoded),onePin=inspectOfflineEvidenceVault(vault,context,one).digest;
    const check=(pins,pin,original=r,archiveInputs=a)=>reviewConstitutionalReleaseCandidate(context,self.digest,archiveInputs,original,roster,receipts,head,vault,pins,pin);
    assert.throws(()=>check(one,onePin),/required evidence absent/);
    const both=append(one,device.encoded),pin=inspectOfflineEvidenceVault(vault,context,both).digest;
    const result=check(both,pin);
    assert.equal(result.archiveDigest,archive.digest);assert.equal(result.runtimeReviewDigest,runtime.digest);
    assert.equal(result.interoperabilityDigest,head);assert.equal(result.vaultDigest,pin);
    assert.equal(result.authorization,'DENY');assert.equal(result.certification,'NOT_CERTIFIED');
    assert.equal(check(both,pin).digest,result.digest);
    assert.throws(()=>check(both,zero),/vault pin mismatch/);
    assert.throws(()=>check(both,pin,r.map((v,i)=>i===5?zero:v)),/original distribution binding mismatch/);
    assert.throws(()=>check(both,pin,r,a.map((v,i)=>i===6?2:v)),/original distribution binding mismatch/);
    writeFileSync(join(vault,sha(runtime.encoded)+'.vault-object'),'tampered');
    assert.throws(()=>check(both,pin),/object integrity mismatch/);
  }finally{rmSync(root,{recursive:true,force:true});}
});
