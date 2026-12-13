import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {reviewFixtureDiagnosticLog} from '../scripts/fixture-diagnostic-evidence-review.mjs';
const sha=b=>createHash('sha256').update(b).digest('hex');
const h='a'.repeat(64),commit='b'.repeat(40);
function rows(){return [
 {diagnostic:'ACTUAL_NEXT_FIXTURE_DUAL_BUILD',scope:'SELECTED_HTML_STATIC_TREE_AND_BUILD_MANIFEST',dependencies:'SHARED_CI_INSTALLATION',htmlDigest:h,staticInventoryDigest:h,buildManifestDigest:h,staticFileCount:10},
 {diagnostic:'ACTUAL_NEXT_FIXTURE_LOOPBACK_RUNTIME',missingRoute:404,networkIsolation:'NOT_ENFORCED',processBinding:'UNVERIFIED',htmlDigest:h,cssDigest:h},
 {diagnostic:'ACTUAL_NATIVE_SQLITE_FIXTURE_PERSISTENCE',rollback:'PASS',readonly:'PASS',integrity:'PASS',freshProcessReopen:'PASS',powerLossDurability:'UNVERIFIED',digest:h},
 {diagnostic:'ACTUAL_NEXT_FIXTURE_UI_DELIVERY',interaction:'NOT_EXECUTED_IN_BROWSER',htmlDigest:h,scriptCount:8,scriptBytes:463231},
 {diagnostic:'ACTUAL_CHROME_FIXTURE_INTERACTION',hydration:'PASS',save:'PASS',duplicate:'PASS',inputMode:'DOM_CLICK',viewport:[390,844]},
 {diagnostic:'ACTUAL_NEXT_SQLITE_API_RESTART',commit:'PASS',rollback:'PASS',duplicate:'PASS',restart:'PASS',integrity:'PASS',rejectedInputs:10,rejectedDatabaseBytes:'UNCHANGED',browserInteraction:'DOM_CLICK_PASS',networkIsolation:'NOT_ENFORCED',digest:h}
 ].map(r=>({...r,authorization:'DENY'}));}
function bytes(rs){return Buffer.from(rs.map(r=>'2026-12-13T08:38:42.1495237Z # '+JSON.stringify(r)).join('\n')+'\n');}
function review(rs){const b=bytes(rs);return reviewFixtureDiagnosticLog(b,commit,123,456,sha(b));}
test('phase 329.1 complete pinned fixture evidence remains review-only',()=>{
 const r=review(rows());
 assert.equal(r.review,'FIXTURE_LOG_CLAIMS_CONSISTENT');
 assert.equal(r.digest,sha('PALACO-BOOK1-FIXTURE-DIAGNOSTIC-REVIEW-V1\0'+r.encoded));
 assert.equal(r.digest,review(rows()).digest);
 assert.equal(r.provenance,'UNVERIFIED');assert.equal(r.independentExecution,'UNVERIFIED');
 assert.equal(r.certification,'NOT_CERTIFIED');assert.equal(r.governance,'HOLD');
 assert.equal(r.authorization,'DENY');assert.equal(r.recoveryExecution,'BLOCKED');
 assert.ok(Object.isFrozen(r));
});
const cases=[
 ['missing category',r=>r.splice(4,1),/Missing diagnostic/],
 ['duplicate category',r=>r.push({...r[0]}),/Duplicate diagnostic/],
 ['browser unavailable',r=>r.push({diagnostic:'BROWSER_ACCEPTANCE_UNAVAILABLE'}),/Browser acceptance not executed/],
 ['authorization escalation',r=>r[0].authorization='ALLOW',/authorization mismatch/],
 ['runtime HTML mismatch',r=>r[1].htmlDigest='c'.repeat(64),/Build\/runtime HTML mismatch/],
 ['unexecuted browser',r=>r[5].browserInteraction='NOT_TESTED',/status mismatch/],
 ['database mutation',r=>r[5].rejectedDatabaseBytes='CHANGED',/status mismatch/],
 ['rollback failure',r=>r[2].rollback='FAIL',/status mismatch/],
 ['false isolation assertion',r=>r[1].networkIsolation='ENFORCED',/status mismatch/],
 ['invalid viewport',r=>r[4].viewport=[844,390],/Invalid diagnostic coverage/],
 ['zero asset count',r=>r[0].staticFileCount=0,/Invalid diagnostic coverage/],
 ['invalid digest',r=>r[3].htmlDigest='bad',/Invalid diagnostic pin/],
 ['missing script bytes',r=>delete r[3].scriptBytes,/Invalid diagnostic coverage/]
];
for(const [name,mutate,pattern] of cases)test('phase 329.1 rejects '+name,()=>{const r=rows();mutate(r);assert.throws(()=>review(r),pattern);});
test('phase 329.1 rejects modified bytes under original commitment',()=>{
 const b=bytes(rows()),pin=sha(b);b[0]^=1;
 assert.throws(()=>reviewFixtureDiagnosticLog(b,commit,123,456,pin),/log pin mismatch/);
});
test('phase 329.1 rejects invalid run and job identities',()=>{
 const b=bytes(rows());
 for(const [run,job] of [[0,456],[123,-1],[1.5,456],[123,Number.MAX_SAFE_INTEGER+1]])assert.throws(()=>reviewFixtureDiagnosticLog(b,commit,run,job,sha(b)),/Invalid CI identity/);
});
test('phase 329.1 rejects invalid UTF-8 and oversized diagnostic row',()=>{
 const b=Buffer.from([255]);assert.throws(()=>reviewFixtureDiagnosticLog(b,commit,123,456,sha(b)),TypeError);
 const r=rows();r[0].padding='x'.repeat(8193);assert.throws(()=>review(r),/row budget/);
});
