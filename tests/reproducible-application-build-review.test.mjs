import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,chmodSync,rmSync,symlinkSync,linkSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {compareApplicationBuildOutputs} from '../scripts/reproducible-application-build-review.mjs';
test('phase 316 exact output comparison includes empty directories and executable modes',{skip:process.platform!=='linux'},()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-build-review-')),a=join(root,'a'),b=join(root,'b');
  const pin='a'.repeat(64),commit='c'.repeat(40);
  const check=()=>compareApplicationBuildOutputs(a,b,commit,pin,pin,pin);
  try{
    for(const dir of [a,b]){
      mkdirSync(dir);mkdirSync(join(dir,'empty'));writeFileSync(join(dir,'app.js'),'export const x=1;');
      writeFileSync(join(dir,'binary'),Buffer.from([0,255,1]));chmodSync(join(dir,'binary'),0o755);
    }
    const report=check();
    assert.equal(report.fileCount,2);assert.equal(report.reproducibility,'TWO_SUPPLIED_OUTPUT_TREES_MATCH');
    assert.equal(report.buildExecution,'NOT_PERFORMED');assert.equal(report.independentBuilders,'UNVERIFIED');
    assert.equal(report.authorization,'DENY');assert.equal(check().digest,report.digest);
    assert.equal(compareApplicationBuildOutputs(b,a,commit,pin,pin,pin).digest,report.digest);
    assert.notEqual(compareApplicationBuildOutputs(a,b,commit,pin,pin,'b'.repeat(64)).digest,report.digest);
    assert.throws(()=>compareApplicationBuildOutputs(a,a,commit,pin,pin,pin),/roots overlap/);
    assert.throws(()=>compareApplicationBuildOutputs(a,join(a,'empty'),commit,pin,pin,pin),/roots overlap/);
    writeFileSync(join(b,'app.js'),'export const x=2;');assert.throws(check,/reproducibility mismatch/);
    writeFileSync(join(b,'app.js'),'export const x=1;');
    chmodSync(join(b,'binary'),0o644);assert.throws(check,/reproducibility mismatch/);chmodSync(join(b,'binary'),0o755);
    rmSync(join(b,'empty'),{recursive:true});assert.throws(check,/reproducibility mismatch/);mkdirSync(join(b,'empty'));
    writeFileSync(join(b,'APP.js'),'collision');assert.throws(check,/path collision/);rmSync(join(b,'APP.js'));
    symlinkSync(join(a,'app.js'),join(b,'link'));assert.throws(check,/file type or size/);rmSync(join(b,'link'));
    linkSync(join(a,'app.js'),join(b,'link'));assert.throws(check,/file type or size/);rmSync(join(b,'link'));
    assert.equal(check().digest,report.digest);
  }finally{rmSync(root,{recursive:true,force:true});}
});
