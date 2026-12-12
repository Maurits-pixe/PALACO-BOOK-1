// Phase 326: explicit test-only dual Next.js build in pre-provisioned workspaces.
// Trusted installed dependencies, tools and OS required. No installation or deployment.
// Network isolation must be supplied externally; this runner does not enforce it.
import {types} from 'node:util';
import {verifyMeasuredBuildToolchain} from './measured-build-toolchain.mjs';
import {spawn} from 'node:child_process';
import {createHash} from 'node:crypto';
import {realpathSync,lstatSync,openSync,closeSync,readSync,fstatSync,constants,existsSync,mkdirSync,opendirSync} from 'node:fs';
import {join,isAbsolute,sep} from 'node:path';
import {verifyApplicationSourceInventory} from './application-source-inventory.mjs';
import {compareApplicationBuildOutputs} from './reproducible-application-build-review.mjs';
import {verifyInstalledDependencyTree} from './installed-dependency-tree-measurement.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function root(path){
  if(typeof path!=='string'||!isAbsolute(path)||path.length>4096||path.includes('\0')||realpathSync(path)!==path||!lstatSync(path).isDirectory())
    throw Error('Invalid dual build workspace');
  return path;
}
function pin(v,n=64){if(typeof v!=='string'||v.length!==n||/[^a-f0-9]/.test(v))throw Error('Invalid dual build pin');return v;}
function checkFile(path,size,digest,mode){
  const before=lstatSync(path,{bigint:true});
  if(realpathSync(path)!==path||!before.isFile()||before.nlink!==1n||before.size!==BigInt(size)||
    Boolean(before.mode&0o111n)!==(mode==='100755'))throw Error('Dual build source file mismatch');
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  const fields=['dev','ino','size','mtimeNs','ctimeNs','mode','nlink'];
  try{
    const a=fstatSync(fd,{bigint:true}),hash=createHash('sha256'),buf=Buffer.alloc(65536);let n=0;
    if(fields.some(k=>a[k]!==before[k]))throw Error('Dual build source changed');
    while(n<size){const got=readSync(fd,buf,0,Math.min(buf.length,size-n),null);if(!got)throw Error('Dual build source truncated');hash.update(buf.subarray(0,got));n+=got;}
    if(readSync(fd,buf,0,1,null)||fields.some(k=>a[k]!==fstatSync(fd,{bigint:true})[k]||a[k]!==lstatSync(path,{bigint:true})[k])||hash.digest('hex')!==digest)
      throw Error('Dual build source changed or digest mismatch');
  }finally{closeSync(fd);}
}
// Reject untracked application inputs, including ignored files, before execution.
// Git metadata, installed dependencies and generated output are separate trust domains.
function checkSource(dir,inventory,generated=false){
  const files=new Set(),dirs=new Set(),reserved=new Set(['.git','node_modules','.next','.palaco-build-home']);
  for(const [path,mode,size,digest] of inventory.rows){
    const parts=path.split('/');
    if(reserved.has(parts[0]))throw Error('Dual build source overlaps reserved workspace root');
    files.add(path);
    for(let i=1;i<parts.length;i++)dirs.add(parts.slice(0,i).join('/'));
    checkFile(join(dir,path),size,digest,mode);
  }
  let nodes=0;
  function walk(directory,prefix){
    const before=lstatSync(directory,{bigint:true});
    if(!before.isDirectory()||realpathSync(directory)!==directory)throw Error('Dual build source directory mismatch');
    const handle=opendirSync(directory);
    try{
      for(let entry;(entry=handle.readSync())!==null;){
        if(++nodes>100000)throw Error('Dual build source enumeration limit');
        if(!prefix&&reserved.has(entry.name)){
          const full=join(directory,entry.name);
          if((entry.name==='.next'||entry.name==='.palaco-build-home')&&!generated)
            throw Error('Dual build output already exists');
          if(!lstatSync(full).isDirectory()||realpathSync(full)!==full)throw Error('Dual build reserved directory mismatch');
          continue;
        }
        const path=prefix+entry.name,full=join(directory,entry.name);
        if(dirs.has(path))walk(full,path+'/');
        else if(!files.has(path)||!lstatSync(full).isFile())throw Error('Unexpected dual build source entry');
      }
    }finally{handle.closeSync();}
    const after=lstatSync(directory,{bigint:true});
    if(['dev','ino','mtimeNs','ctimeNs','mode'].some(k=>before[k]!==after[k]))throw Error('Dual build source directory changed');
  }
  walk(dir,'');
}
export function checkDualBuildWorkspaces(first,second){
  if(process.platform!=='linux')throw Error('Unsupported dual build host');
  const a=root(first),b=root(second),x=lstatSync(a),y=lstatSync(b);
  if(a===b||a.startsWith(b+sep)||b.startsWith(a+sep)||(x.dev===y.dev&&x.ino===y.ino))throw Error('Dual build workspaces overlap');
  for(const dir of [a,b]){
    if(existsSync(join(dir,'.next'))||existsSync(join(dir,'.palaco-build-home')))throw Error('Dual build output already exists');
    const modules=join(dir,'node_modules');root(modules);
    const cli=join(modules,'next/dist/bin/next');
    if(realpathSync(cli)!==cli||!lstatSync(cli).isFile())throw Error('Invalid Next build entrypoint');
  }
  return Object.freeze([a,b]);
}
async function build(dir,nodePath=process.execPath){
  const home=join(dir,'.palaco-build-home');mkdirSync(home,{mode:0o700});
  const cli=join(dir,'node_modules/next/dist/bin/next');
  await new Promise((resolve,reject)=>{
    const child=spawn(nodePath,[cli,'build'],{cwd:dir,detached:true,
      env:{PATH:'/usr/bin:/bin',HOME:home,CI:'true',NEXT_TELEMETRY_DISABLED:'1',NODE_ENV:'production',TZ:'UTC',LANG:'C.UTF-8'},
      stdio:['ignore','pipe','pipe']});
    let done=false,total=0;
    function finish(error){
      if(done)return;done=true;clearTimeout(timer);
      if(error){if(child.pid)try{process.kill(-child.pid,'SIGKILL');}catch{}reject(error);}else resolve();
    }
    const timer=setTimeout(()=>finish(Error('Dual build deadline exceeded')),180000);
    for(const stream of [child.stdout,child.stderr])stream.on('data',chunk=>{
      total+=chunk.length;if(total>4*1024*1024)finish(Error('Dual build log budget exceeded'));
    });
    child.on('error',finish);
    child.on('close',(code,signal)=>finish(code===0&&!signal?null:Error('Next build failed')));
  });
}
// Explicit test execution only. Contextual package/toolchain pins do not prove installed bytes.
export async function runDualApplicationBuild(first,second,commit,sourcePin,packageReportPin,toolchainPin,confirmation,installedPin=null,installedProfile='STRICT_V1',toolEntries=null,requireNextBinding=false){
  if(confirmation!=='TEST_ONLY_NO_DEPLOYMENT')throw Error('Explicit dual build test confirmation required');
  pin(commit,40);for(const p of [sourcePin,packageReportPin,toolchainPin])pin(p);
  if(installedPin!==null)pin(installedPin);
  if(!['STRICT_V1','NPM_BIN_V2'].includes(installedProfile)||(installedPin===null&&installedProfile!=='STRICT_V1'))throw Error('Invalid dual build installed profile');
  if(typeof requireNextBinding!=='boolean'||(requireNextBinding&&toolEntries===null))throw Error('Invalid Next entrypoint binding policy');
  let tools=null,nodePath=process.execPath,nextTool=null;
  if(toolEntries!==null){
    if(installedPin===null||types.isProxy(toolEntries)||!Array.isArray(toolEntries)||toolEntries.length<5||toolEntries.length>64)
      throw Error('Invalid measured dual build inputs');
    function tuple(v,n){
      if(types.isProxy(v)||!Array.isArray(v)||v.length!==n||Reflect.ownKeys(v).length!==n+1)throw Error('Invalid measured dual build tuple');
      return Array.from({length:n},(_,i)=>{const d=Object.getOwnPropertyDescriptor(v,String(i));
        if(!d||!Object.hasOwn(d,'value'))throw Error('Invalid measured dual build entry');return d.value;});
    }
    tools=tuple(toolEntries,toolEntries.length).map(r=>Object.freeze(tuple(r,6)));
    const measured=verifyMeasuredBuildToolchain(tools,toolchainPin);
    const node=JSON.parse(measured.encoded)[3].find(r=>r[0]==='NODE');
    if(!node||node[1]!==realpathSync(process.execPath)||node[2]!==process.version)
      throw Error('Measured Node runtime binding mismatch');
    nodePath=node[1];
    nextTool=JSON.parse(measured.encoded)[3].find(r=>r[0]==='NEXT');
  }
  function checkTools(){if(tools!==null)verifyMeasuredBuildToolchain(tools,toolchainPin);}
  const [a,b]=checkDualBuildWorkspaces(first,second);
  const ia=verifyApplicationSourceInventory(a,commit,sourcePin),ib=verifyApplicationSourceInventory(b,commit,sourcePin);
  if(ia.encoded!==ib.encoded)throw Error('Dual build source inventories differ');
  function checkInstalled(){
    if(installedPin===null)return;
    for(const dir of [a,b]){
      const installed=verifyInstalledDependencyTree(join(dir,'node_modules'),packageReportPin,installedPin,installedProfile);
      if(requireNextBinding){
        const cli=JSON.parse(installed.encoded)[2].find(r=>r[0]==='next/dist/bin/next'&&r[1]==='FILE');
        if(!nextTool||!cli||cli[3]!==nextTool[3]||cli[4]!==nextTool[4])
          throw Error('Measured Next entrypoint content mismatch');
      }
    }
  }
  checkSource(a,ia);checkSource(b,ib);checkInstalled();checkTools();
  await build(a,nodePath);checkSource(a,ia,true);checkSource(b,ib);checkInstalled();checkTools();
  await build(b,nodePath);checkSource(a,ia,true);checkSource(b,ib,true);checkInstalled();checkTools();
  const report=compareApplicationBuildOutputs(join(a,'.next'),join(b,'.next'),commit,sourcePin,packageReportPin,toolchainPin);
  const encoded=JSON.stringify(requireNextBinding?[4,commit,sourcePin,packageReportPin,toolchainPin,installedPin,report.digest,nextTool[4],'TWO_LOCAL_NEXT_BUILDS_EXIT_ZERO','MEASURED_NODE_PATH_AND_VERSION_MATCH','MEASURED_NEXT_ENTRYPOINT_BYTES_MATCH']:tools!==null?[3,commit,sourcePin,packageReportPin,toolchainPin,installedPin,report.digest,'TWO_LOCAL_NEXT_BUILDS_EXIT_ZERO','MEASURED_NODE_PATH_AND_VERSION_MATCH']:installedPin===null?[1,commit,sourcePin,packageReportPin,toolchainPin,report.digest,'TWO_LOCAL_NEXT_BUILDS_EXIT_ZERO']:[2,commit,sourcePin,packageReportPin,toolchainPin,installedPin,report.digest,'TWO_LOCAL_NEXT_BUILDS_EXIT_ZERO']);
  return Object.freeze({encoded,digest:sha((requireNextBinding?'PALACO-BOOK1-ACTUAL-DUAL-BUILD-V4\0':tools!==null?'PALACO-BOOK1-ACTUAL-DUAL-BUILD-V3\0':installedPin===null?'PALACO-BOOK1-ACTUAL-DUAL-BUILD-V1\0':'PALACO-BOOK1-ACTUAL-DUAL-BUILD-V2\0')+encoded),commit,buildReportDigest:report.digest,
    execution:'TWO_LOCAL_NEXT_BUILDS_EXIT_ZERO',outputComparison:report.reproducibility,
    installedDependencyIdentity:installedPin===null?'UNVERIFIED':'PINNED_TREE_MATCH_AT_THREE_BOUNDARIES',installedDependencyDigest:installedPin,installedDependencyProfile:installedProfile,toolchainUsage:'UNVERIFIED',toolchainMeasurement:tools===null?'UNVERIFIED':'PINNED_FILES_AT_THREE_BOUNDARIES',nodeRuntimeBinding:tools===null?'UNVERIFIED':'MEASURED_NODE_PATH_AND_VERSION_MATCH',nextEntrypointBinding:requireNextBinding?'MEASURED_BYTES_MATCH_AT_THREE_BOUNDARIES':'UNVERIFIED',nextEntrypointDigest:requireNextBinding?nextTool[4]:null,networkIsolation:'NOT_ENFORCED',
    workspaceInventory:'TRACKED_SOURCE_AND_RESERVED_ROOTS_ONLY_AT_OBSERVATIONS',untrackedInputClosure:'UNVERIFIED',independentBuilders:'UNVERIFIED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
