// Phase 313: bounded static syntax inventory, not a complete compiler resolution or runtime closure.
import ts from 'typescript';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {realpathSync} from 'node:fs';
import {posix} from 'node:path';
import {isBuiltin} from 'node:module';
import {verifyApplicationSourceInventory} from './application-source-inventory.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const EXT=['.ts','.tsx','.mts','.cts','.js','.jsx','.mjs','.cjs'];
const moduleFile=p=>EXT.some(e=>p.endsWith(e));
function read(root,row){
  const [path,mode,size,digest,oid]=row;
  const r=spawnSync('/usr/bin/git',['-C',root,'cat-file','blob',oid],{
    env:{PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',GIT_NO_REPLACE_OBJECTS:'1',GIT_NO_LAZY_FETCH:'1',GIT_TERMINAL_PROMPT:'0'},
    timeout:10000,maxBuffer:32*1024*1024,killSignal:'SIGKILL'});
  if(r.error||r.status!==0||r.signal||r.stdout.length!==size||sha(r.stdout)!==digest||
    createHash('sha1').update('blob '+size+'\0').update(r.stdout).digest('hex')!==oid)throw Error('Module source blob mismatch');
  const text=r.stdout.toString('utf8');
  if(!Buffer.from(text).equals(r.stdout))throw Error('Invalid module source UTF-8');return text;
}
function classify(path,spec,files){
  if(typeof spec!=='string'||!spec.length||spec.length>1024||/[\x00-\x1f\\]/.test(spec))return ['UNSUPPORTED',null];
  if(isBuiltin(spec))return ['BUILTIN',spec];
  let target;
  if(spec.startsWith('./')||spec.startsWith('../'))target=posix.normalize(posix.join(posix.dirname(path),spec));
  else if(spec.startsWith('@/'))target=posix.normalize('src/'+spec.slice(2));
  else if(/^(?:@[a-zA-Z0-9_.-]+\/)?[a-zA-Z0-9_][a-zA-Z0-9_.-]*(?:\/[a-zA-Z0-9_.-]+)*$/.test(spec)&&!spec.split('/').some(s=>s==='.'||s==='..'))
    return ['PACKAGE_REFERENCE',spec];
  else return ['UNSUPPORTED',null];
  if(target==='..'||target.startsWith('../')||target.startsWith('/'))return ['OUTSIDE_ROOT',null];
  if(spec.startsWith('@/')&&!target.startsWith('src/'))return ['OUTSIDE_ALIAS',null];
  const candidates=new Set();
  if(files.has(target))candidates.add(target);
  if(!posix.extname(target)){
    for(const ext of [...EXT,'.json']){
      if(files.has(target+ext))candidates.add(target+ext);
      if(files.has(target+'/index'+ext))candidates.add(target+'/index'+ext);
    }
  }else if(target.endsWith('.js')||target.endsWith('.mjs')||target.endsWith('.cjs')){
    const variants=target.endsWith('.mjs')?['.mts']:target.endsWith('.cjs')?['.cts']:['.ts','.tsx'];
    for(const ext of variants){const p=target.slice(0,-posix.extname(target).length)+ext;if(files.has(p))candidates.add(p);}
  }
  return candidates.size===1?['LOCAL_CANDIDATE',[...candidates][0]]:[candidates.size?'AMBIGUOUS_LOCAL':'MISSING_LOCAL',null];
}
export function collectStaticModuleGraph(root,commit,sourcePin){
  const source=verifyApplicationSourceInventory(root,commit,sourcePin),files=new Set(source.rows.map(r=>r[0]));
  root=realpathSync(root);
  const edges=[],modules=[],issues=[];let total=0,nodes=0;
  for(const row of source.rows){
    const path=row[0];if(!moduleFile(path))continue;
    if(row[2]>2*1024*1024||(total+=row[2])>64*1024*1024)throw Error('Module source budget');
    const text=read(root,row),ast=ts.createSourceFile(path,text,ts.ScriptTarget.Latest,false);
    modules.push(path);
    if(ast.parseDiagnostics.length)issues.push([path,'PARSE_DIAGNOSTICS',ast.parseDiagnostics.length]);
    function edge(kind,node){
      if(edges.length>=100000)throw Error('Module edge budget');
      const spec=node&&(ts.isStringLiteral(node)||ts.isNoSubstitutionTemplateLiteral(node))?node.text:null;
      const [status,target]=spec===null?['DYNAMIC_UNRESOLVED',null]:classify(path,spec,files);
      edges.push([path,kind,spec,status,target]);
    }
    const stack=[ast];
    while(stack.length){
      if(++nodes>2000000)throw Error('Module AST budget');
      const n=stack.pop();
      if(ts.isImportDeclaration(n))edge('IMPORT',n.moduleSpecifier);
      else if(ts.isExportDeclaration(n)&&n.moduleSpecifier)edge('EXPORT',n.moduleSpecifier);
      else if(ts.isImportEqualsDeclaration(n)&&ts.isExternalModuleReference(n.moduleReference))edge('IMPORT_EQUALS',n.moduleReference.expression);
      else if(ts.isImportTypeNode(n))edge('IMPORT_TYPE',ts.isLiteralTypeNode(n.argument)?n.argument.literal:null);
      else if(ts.isCallExpression(n)){
        if(n.expression.kind===ts.SyntaxKind.ImportKeyword)edge('DYNAMIC_IMPORT',n.arguments[0]);
        else if(ts.isIdentifier(n.expression)&&n.expression.text==='require')edge('REQUIRE',n.arguments[0]);
        else if(ts.isPropertyAccessExpression(n.expression)&&ts.isIdentifier(n.expression.expression)&&n.expression.expression.text==='require'&&n.expression.name.text==='resolve')edge('REQUIRE_RESOLVE',n.arguments[0]);
      }
      ts.forEachChild(n,child=>{stack.push(child);});
    }
    for(const ref of ast.referencedFiles){
      if(edges.length>=100000)throw Error('Module edge budget');
      const spec=ref.fileName,[status,target]=classify(path,spec.startsWith('.')?spec:'./'+spec,files);
      edges.push([path,'TRIPLE_SLASH_PATH',spec,status,target]);
    }
    for(const ref of ast.typeReferenceDirectives){
      if(edges.length>=100000)throw Error('Module edge budget');
      edges.push([path,'TRIPLE_SLASH_TYPES',ref.fileName,'TYPE_REFERENCE_UNRESOLVED',null]);
    }
  }
  const cmp=(a,b)=>{const x=JSON.stringify(a),y=JSON.stringify(b);return x<y?-1:x>y?1:0;};
  edges.sort(cmp);issues.sort(cmp);
  const adj=new Map(modules.map(p=>[p,new Set()]));
  for(const [from,,,status,target] of edges)if(status==='LOCAL_CANDIDATE'&&adj.has(target))adj.get(from).add(target);
  // Kahn elimination: residual includes cycles and vertices downstream of cycles.
  const degrees=new Map(modules.map(p=>[p,0]));
  for(const targets of adj.values())for(const p of targets)degrees.set(p,degrees.get(p)+1);
  const queue=modules.filter(p=>degrees.get(p)===0);
  for(let i=0;i<queue.length;i++)for(const p of adj.get(queue[i])){
    degrees.set(p,degrees.get(p)-1);if(degrees.get(p)===0)queue.push(p);
  }
  const residual=modules.filter(p=>degrees.get(p)>0);
  verifyApplicationSourceInventory(root,commit,sourcePin);
  const encoded=JSON.stringify([1,commit,sourcePin,ts.version,'FIXED_SRC_ALIAS_CANDIDATES_ONLY',modules,edges,issues,residual]);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-STATIC-MODULE-GRAPH-V1\0'+encoded),commit,sourceDigest:sourcePin,
    moduleCount:modules.length,edgeCount:edges.length,unresolvedCount:edges.filter(r=>!['LOCAL_CANDIDATE','BUILTIN','PACKAGE_REFERENCE'].includes(r[3])).length,
    cycleResidualCount:residual.length,parseIssueCount:issues.length,dependencyClosure:'UNVERIFIED',
    compilerResolution:'NOT_PERFORMED',dynamicResolution:'NOT_PERFORMED',packageResolution:'NOT_PERFORMED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
export function verifyStaticModuleGraph(root,commit,sourcePin,graphPin){
  if(typeof graphPin!=='string'||!/^[a-f0-9]{64}$/.test(graphPin))throw Error('Invalid module graph pin');
  const result=collectStaticModuleGraph(root,commit,sourcePin);
  if(result.digest!==graphPin)throw Error('Module graph commitment mismatch');return result;
}
