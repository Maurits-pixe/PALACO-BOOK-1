import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtempSync,writeFileSync,chmodSync,rmSync,symlinkSync,linkSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {measureBuildToolchain,verifyMeasuredBuildToolchain,reviewBuildWithMeasuredToolchain} from '../scripts/measured-build-toolchain.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
test('phase 324 exact supplied tool file measurement without executing tools',{skip:process.platform!=='linux'||!['x64','arm64'].includes(process.arch)},()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-toolchain-'));
  try{
    const rows=['NODE','NPM','TYPESCRIPT','NEXT','NATIVE_COMPILER'].map(id=>{
      const path=join(root,id),bytes=Buffer.from('fixture '+id),executable=['NODE','NATIVE_COMPILER'].includes(id);
      writeFileSync(path,bytes);chmodSync(path,executable?0o755:0o644);
      return [id,path,'1.0.0',bytes.length,sha(bytes),executable];
    });
    const report=measureBuildToolchain(rows);
    assert.equal(report.toolCount,5);assert.equal(report.execution,'NOT_PERFORMED');
    assert.equal(report.versionIdentity,'EXTERNALLY_DECLARED');assert.equal(report.authorization,'DENY');
    assert.equal(verifyMeasuredBuildToolchain([...rows].reverse(),report.digest).digest,report.digest);
    assert.throws(()=>verifyMeasuredBuildToolchain(rows,'0'.repeat(64)),/Toolchain commitment mismatch/);
    const change=(i,j,v)=>rows.map((r,k)=>k===i?r.map((x,l)=>l===j?v:x):r);
    assert.throws(()=>measureBuildToolchain(change(0,0,'OTHER')),/Missing required toolchain role/);
    assert.throws(()=>measureBuildToolchain(change(0,0,'NPM')),/Invalid toolchain role/);
    assert.throws(()=>measureBuildToolchain(change(0,5,false)),/Required executable tool mode/);
    assert.throws(()=>measureBuildToolchain(change(0,4,'0'.repeat(64))),/file digest mismatch/);
    assert.throws(()=>measureBuildToolchain(change(0,3,rows[0][3]+1)),/file type, path or mode mismatch/);
    assert.notEqual(measureBuildToolchain(change(0,2,'2.0.0')).digest,report.digest);
    const path=rows[0][1];chmodSync(path,0o777);
    assert.throws(()=>measureBuildToolchain(rows),/file type, path or mode mismatch/);chmodSync(path,0o755);
    const alias=join(root,'alias');symlinkSync(path,alias);
    assert.throws(()=>measureBuildToolchain(change(0,1,alias)),/file type, path or mode mismatch/);
    rmSync(alias);linkSync(path,alias);
    assert.throws(()=>measureBuildToolchain(rows),/file type, path or mode mismatch/);rmSync(alias);
    const args=Array(12).fill('fixture');args[9]='0'.repeat(64);
    assert.throws(()=>reviewBuildWithMeasuredToolchain(rows,report.digest,args),/Build toolchain binding mismatch/);
    assert.throws(()=>measureBuildToolchain(new Proxy(rows,{})),/Invalid toolchain inventory/);
    assert.equal(measureBuildToolchain(rows).digest,report.digest);
  }finally{rmSync(root,{recursive:true,force:true});}
});
