import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {execFileSync} from 'node:child_process';
import {collectApplicationSourceInventory} from '../scripts/application-source-inventory.mjs';
import {collectStaticModuleGraph,verifyStaticModuleGraph} from '../scripts/static-module-dependency-graph.mjs';
test('phase 313 AST graph distinguishes literal imports, dynamic calls and unresolved candidates',{skip:process.platform!=='linux'},()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-graph-'));
  const git=(...args)=>execFileSync('/usr/bin/git',['-C',root,...args],{encoding:'utf8',env:{PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null'}});
  try{
    git('init','-q');mkdirSync(join(root,'src'));
    writeFileSync(join(root,'src/a.ts'),[
      "import {b} from './b';",
      "import z from 'zod';",
      "import fs from 'node:fs';",
      "export * from '@/b';",
      "import './missing';",
      "import('./b');",
      "import(variable);",
      "require.resolve('./b');",
      "import '../../escape';",
      "import './ambiguous';",
      "// import 'fake-comment';",
      "const s = \"import 'fake-string'\";"
    ].join('\n'));
    writeFileSync(join(root,'src/b.ts'),"import './a'; export const b=1;");
    writeFileSync(join(root,'src/ambiguous.ts'),'export {};');
    writeFileSync(join(root,'src/ambiguous.js'),'export {};');
    git('add','.');git('-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-qm','fixture');
    const commit=git('rev-parse','HEAD').trim(),source=collectApplicationSourceInventory(root,commit);
    const report=collectStaticModuleGraph(root,commit,source.digest),parsed=JSON.parse(report.encoded),edges=parsed[6];
    const has=(kind,spec,status,target)=>edges.some(r=>r[0]==='src/a.ts'&&r[1]===kind&&r[2]===spec&&r[3]===status&&r[4]===target);
    assert.ok(has('IMPORT','./b','LOCAL_CANDIDATE','src/b.ts'));
    assert.ok(has('EXPORT','@/b','LOCAL_CANDIDATE','src/b.ts'));
    assert.ok(has('IMPORT','zod','PACKAGE_REFERENCE','zod'));
    assert.ok(has('IMPORT','node:fs','BUILTIN','node:fs'));
    assert.ok(has('IMPORT','./missing','MISSING_LOCAL',null));
    assert.ok(has('IMPORT','../../escape','OUTSIDE_ROOT',null));
    assert.ok(has('IMPORT','./ambiguous','AMBIGUOUS_LOCAL',null));
    assert.ok(has('DYNAMIC_IMPORT',null,'DYNAMIC_UNRESOLVED',null));
    assert.ok(has('DYNAMIC_IMPORT','./b','LOCAL_CANDIDATE','src/b.ts'));
    assert.ok(has('REQUIRE_RESOLVE','./b','LOCAL_CANDIDATE','src/b.ts'));
    assert.equal(edges.some(r=>String(r[2]).startsWith('fake-')),false);
    assert.equal(report.cycleResidualCount,2);
    assert.equal(report.unresolvedCount,4);
    assert.equal(report.moduleCount,4);
    assert.equal(report.dependencyClosure,'UNVERIFIED');
    assert.equal(report.authorization,'DENY');
    assert.equal(verifyStaticModuleGraph(root,commit,source.digest,report.digest).digest,report.digest);
    writeFileSync(join(root,'src/a.ts'),"import 'uncommitted';");
    assert.equal(collectStaticModuleGraph(root,commit,source.digest).digest,report.digest);
    assert.throws(()=>verifyStaticModuleGraph(root,commit,source.digest,'0'.repeat(64)),/graph commitment mismatch/);
    assert.throws(()=>collectStaticModuleGraph(root,commit,'0'.repeat(64)),/inventory commitment mismatch/);
  }finally{rmSync(root,{recursive:true,force:true});}
});
