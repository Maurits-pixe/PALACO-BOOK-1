import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,realpathSync,symlinkSync,rmSync,lstatSync,readdirSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {createRequire} from 'node:module';
import {spawnSync} from 'node:child_process';
const require=createRequire(import.meta.url);
const sha=b=>createHash('sha256').update(b).digest('hex');
// Diagnostic only: real installed Next.js, minimal synthetic application.
// Shared CI dependencies are intentional; this is NOT the strict V4 runner,
// independent builder evidence, full output reproducibility or offline proof.
test('phase 326.8 actual Next.js dual build of minimal application in separate workspaces',{skip:process.platform!=='linux',timeout:80000},()=>{
  const base=mkdtempSync(join(realpathSync(tmpdir()),'palaco-real-next-'));
  try{
    const nextPackage=require.resolve('next/package.json');
    const modules=dirname(dirname(realpathSync(nextPackage)));
    const cli=join(modules,'next/dist/bin/next');
    const version=JSON.parse(readFileSync(nextPackage,'utf8')).version;
    assert.equal(typeof version,'string');
    const outputs=[];
    function staticInventory(root){
      const rows=[];let total=0,nodes=0;
      function walk(dir,prefix){
        assert.ok(lstatSync(dir).isDirectory());
        for(const name of readdirSync(dir).sort()){
          assert.ok(++nodes<=10000,'Static output node budget');
          assert.match(name,/^[A-Za-z0-9_.-]+$/);
          const rel=prefix+name,full=join(dir,name),st=lstatSync(full);
          if(st.isDirectory()){walk(full,rel+'/');continue;}
          assert.ok(st.isFile()&&st.nlink===1,'Unexpected static output file type');
          assert.ok(st.size<=32*1024*1024&&(total+=st.size)<=128*1024*1024,'Static output byte budget');
          rows.push([rel,st.size,sha(readFileSync(full))]);
        }
      }
      walk(root,'');
      assert.ok(rows.some(r=>r[0].endsWith('.js')),'Missing JavaScript output');
      assert.ok(rows.some(r=>r[0].endsWith('.css')),'Missing CSS output');
      return rows.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
    }
    for(const name of ['a','b']){
      const dir=join(base,name),home=join(dir,'home');
      mkdirSync(dir);mkdirSync(home);mkdirSync(join(dir,'pages'));
      symlinkSync(modules,join(dir,'node_modules'),'dir');
      writeFileSync(join(dir,'package.json'),JSON.stringify({name:'palaco-build-fixture',version:'1.0.0',private:true}));
      writeFileSync(join(dir,'next.config.js'),"module.exports={generateBuildId:async()=> 'palaco-fixture',experimental:{cpus:1},eslint:{ignoreDuringBuilds:true}};");
      writeFileSync(join(dir,'pages/index.js'),"export default function Home(){return <main>PALACO BUILD FIXTURE</main>}");
      writeFileSync(join(dir,'pages/style.module.css'),'.panel { color: #184e3b; }');
      writeFileSync(join(dir,'pages/index.js'),"import styles from './style.module.css'; export default function Home(){return <main className={styles.panel}>PALACO BUILD FIXTURE</main>}");
      const result=spawnSync(process.execPath,[cli,'build'],{
        cwd:dir,env:{PATH:'/usr/bin:/bin',HOME:home,CI:'true',NEXT_TELEMETRY_DISABLED:'1',NODE_ENV:'production',TZ:'UTC',LANG:'C.UTF-8'},
        encoding:'utf8',timeout:35000,killSignal:'SIGKILL',maxBuffer:2*1024*1024
      });
      assert.equal(result.error,undefined,'Actual Next build failed to execute');
      assert.equal(result.status,0,'Actual Next build failed: '+String(result.stderr).slice(-2000));
      const html=readFileSync(join(dir,'.next/server/pages/index.html'));
      assert.match(html.toString('utf8'),/PALACO BUILD FIXTURE/);
      assert.equal(readFileSync(join(dir,'.next/BUILD_ID'),'utf8').trim(),'palaco-fixture');
      const assets=staticInventory(join(dir,'.next/static'));
      const manifest=readFileSync(join(dir,'.next/build-manifest.json'));
      const parsed=JSON.parse(manifest.toString('utf8'));
      assert.ok(Array.isArray(parsed.pages['/'])&&parsed.pages['/'].length>0,'Missing root route build manifest');
      for(const asset of parsed.pages['/']){
        assert.equal(typeof asset,'string');
        assert.ok(asset.startsWith('static/')&&assets.some(row=>row[0]===asset.slice(7)),'Manifest asset missing from static inventory');
      }
      outputs.push({html:sha(html),assets,manifest:sha(manifest)});
    }
    assert.deepEqual(outputs[0],outputs[1],'Selected HTML, static assets or build manifest differ between actual Next builds');
    console.log(JSON.stringify({diagnostic:'ACTUAL_NEXT_FIXTURE_DUAL_BUILD',nextVersion:version,htmlDigest:outputs[0].html,staticInventoryDigest:sha(JSON.stringify(outputs[0].assets)),staticFileCount:outputs[0].assets.length,buildManifestDigest:outputs[0].manifest,
      scope:'SELECTED_HTML_STATIC_TREE_AND_BUILD_MANIFEST',dependencies:'SHARED_CI_INSTALLATION',authorization:'DENY'}));
  }finally{rmSync(base,{recursive:true,force:true});}
});
