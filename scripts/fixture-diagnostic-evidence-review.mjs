// Phase 329: independently supplied CI log bytes, pinned before parsing.
// This is diagnostic evidence review, not GitHub provenance authentication.
import {createHash} from 'node:crypto';
import {TextDecoder} from 'node:util';
const sha=b=>createHash('sha256').update(b).digest('hex');
const specs=Object.freeze({
 ACTUAL_NEXT_FIXTURE_DUAL_BUILD:{scope:'SELECTED_HTML_STATIC_TREE_AND_BUILD_MANIFEST',dependencies:'SHARED_CI_INSTALLATION'},
 ACTUAL_NEXT_FIXTURE_LOOPBACK_RUNTIME:{missingRoute:404,networkIsolation:'NOT_ENFORCED',processBinding:'UNVERIFIED'},
 ACTUAL_NATIVE_SQLITE_FIXTURE_PERSISTENCE:{rollback:'PASS',readonly:'PASS',integrity:'PASS',freshProcessReopen:'PASS',powerLossDurability:'UNVERIFIED'},
 ACTUAL_NEXT_FIXTURE_UI_DELIVERY:{interaction:'NOT_EXECUTED_IN_BROWSER'},
 ACTUAL_CHROME_FIXTURE_INTERACTION:{hydration:'PASS',save:'PASS',duplicate:'PASS',inputMode:'DOM_CLICK'},
 ACTUAL_NEXT_SQLITE_API_RESTART:{commit:'PASS',rollback:'PASS',duplicate:'PASS',restart:'PASS',integrity:'PASS',rejectedInputs:10,rejectedDatabaseBytes:'UNCHANGED',browserInteraction:'DOM_CLICK_PASS',networkIsolation:'NOT_ENFORCED'}
});
function pin(v,n=64){if(typeof v!=='string'||v.length!==n||/[^a-f0-9]/.test(v))throw Error('Invalid diagnostic pin');return v;}
export function reviewFixtureDiagnosticLog(bytes,commit,runId,jobId,expectedLogPin){
  pin(commit,40);pin(expectedLogPin);
  if(!Number.isSafeInteger(runId)||runId<=0||!Number.isSafeInteger(jobId)||jobId<=0)throw Error('Invalid CI identity');
  if(!Buffer.isBuffer(bytes)||bytes.length===0||bytes.length>32*1024*1024)throw Error('Diagnostic log byte budget');
  const copy=Buffer.from(bytes);
  if(sha(copy)!==expectedLogPin)throw Error('Diagnostic log pin mismatch');
  const log=new TextDecoder('utf-8',{fatal:true}).decode(copy);
  const rows=new Map();
  for(const line of log.split('\n')){
    const match=line.match(/^(?:\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z )?# (\{.*\})\r?$/);
    if(!match)continue;
    if(match[1].length>8192)throw Error('Diagnostic row budget');
    const row=JSON.parse(match[1]);
    if(row.diagnostic==='BROWSER_ACCEPTANCE_UNAVAILABLE')throw Error('Browser acceptance not executed');
    if(!Object.hasOwn(specs,row.diagnostic))continue;
    if(rows.has(row.diagnostic))throw Error('Duplicate diagnostic identity');
    if(row.authorization!=='DENY')throw Error('Diagnostic authorization mismatch');
    for(const [key,value] of Object.entries(specs[row.diagnostic]))if(row[key]!==value)throw Error('Diagnostic status mismatch');
    rows.set(row.diagnostic,row);
  }
  for(const name of Object.keys(specs))if(!rows.has(name))throw Error('Missing diagnostic '+name);
  const [build,runtime,db,ui,browser,api]=Object.keys(specs).map(k=>rows.get(k));
  for(const v of [build.htmlDigest,build.staticInventoryDigest,build.buildManifestDigest,runtime.htmlDigest,runtime.cssDigest,db.digest,ui.htmlDigest,api.digest])pin(v);
  if(build.htmlDigest!==runtime.htmlDigest)throw Error('Build/runtime HTML mismatch');
  if(JSON.stringify(browser.viewport)!=='[390,844]'||!Number.isSafeInteger(build.staticFileCount)||build.staticFileCount<1||
    !Number.isSafeInteger(ui.scriptCount)||ui.scriptCount<1||!Number.isSafeInteger(ui.scriptBytes)||ui.scriptBytes<1)throw Error('Invalid diagnostic coverage');
  const encoded=JSON.stringify([1,commit,runId,jobId,expectedLogPin,build.htmlDigest,build.staticInventoryDigest,build.buildManifestDigest,runtime.cssDigest,db.digest,ui.htmlDigest,api.digest,build.staticFileCount,ui.scriptCount,ui.scriptBytes,'FIXTURE_LOG_CLAIMS_CONSISTENT','NOT_CERTIFIED','HOLD','DENY','BLOCKED']);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-FIXTURE-DIAGNOSTIC-REVIEW-V1\0'+encoded),commit,runId,jobId,logDigest:expectedLogPin,review:'FIXTURE_LOG_CLAIMS_CONSISTENT',provenance:'UNVERIFIED',independentExecution:'UNVERIFIED',certification:'NOT_CERTIFIED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
