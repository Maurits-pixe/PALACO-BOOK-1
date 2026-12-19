import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtempSync,realpathSync,rmSync,lstatSync,chmodSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createRequire} from 'node:module';
import {execFileSync} from 'node:child_process';
const require=createRequire(import.meta.url);
const driver=require.resolve('better-sqlite3');
const sha=value=>createHash('sha256').update(value).digest('hex');
// Phase 328: native SQLite diagnostic using disposable synthetic records.
// No production database, application repository or external service is accessed.
test('phase 328 native SQLite atomic transaction and fresh process persistence',{skip:process.platform!=='linux'},()=>{
  const base=mkdtempSync(join(realpathSync(tmpdir()),'palaco-sqlite-fixture-'));
  chmodSync(base,0o700);
  try{
    const path=join(base,'demo.sqlite');
    const run=(source)=>JSON.parse(execFileSync(process.execPath,['-e',source,driver,path],{
      cwd:base,env:{PATH:'/usr/bin:/bin',HOME:base,TZ:'UTC',LANG:'C.UTF-8'},
      encoding:'utf8',timeout:10000,maxBuffer:65536
    }));
    const first=run("const DB=require(process.argv[1]);const db=new DB(process.argv[2]);try{db.pragma('foreign_keys = ON');db.pragma('journal_mode = DELETE');db.pragma('synchronous = FULL');db.exec('CREATE TABLE demo(id TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL); CREATE TABLE receipt(id TEXT PRIMARY KEY NOT NULL, demo_id TEXT NOT NULL REFERENCES demo(id))');const insert=db.prepare('INSERT INTO demo VALUES (?,?)');const receipt=db.prepare('INSERT INTO receipt VALUES (?,?)');db.transaction(()=>{insert.run('DEMO-001','PALACO FIXTURE');receipt.run('RECEIPT-001','DEMO-001')})();let rejected=false;try{db.transaction(()=>{insert.run('DEMO-002','ROLLBACK');receipt.run('RECEIPT-002','MISSING')})()}catch(e){if(e.code!=='SQLITE_CONSTRAINT_FOREIGNKEY')throw e;rejected=true;}console.log(JSON.stringify({rejected,rows:db.prepare('SELECT * FROM demo ORDER BY id').all(),receipts:db.prepare('SELECT * FROM receipt ORDER BY id').all()}));}finally{db.close();}");
    assert.equal(first.rejected,true);
    assert.deepEqual(first.rows,[{id:'DEMO-001',value:'PALACO FIXTURE'}]);
    assert.deepEqual(first.receipts,[{id:'RECEIPT-001',demo_id:'DEMO-001'}]);
    const st=lstatSync(path);assert.ok(st.isFile());assert.equal(st.nlink,1);assert.ok(st.size>0&&st.size<=1024*1024);
    const second=run("const DB=require(process.argv[1]);const db=new DB(process.argv[2],{readonly:true,fileMustExist:true});try{db.pragma('foreign_keys = ON');let readonlyRejected=false;try{db.prepare('INSERT INTO demo VALUES (?,?)').run('DEMO-003','DENIED')}catch(e){if(!String(e.code).startsWith('SQLITE_READONLY'))throw e;readonlyRejected=true;}console.log(JSON.stringify({readonlyRejected,rows:db.prepare('SELECT * FROM demo ORDER BY id').all(),receipts:db.prepare('SELECT * FROM receipt ORDER BY id').all(),integrity:db.pragma('integrity_check',{simple:true}),foreignKeys:db.pragma('foreign_key_check'),sqlite:db.prepare('SELECT sqlite_version() AS version').get().version}));}finally{db.close();}");
    assert.equal(second.readonlyRejected,true);
    assert.deepEqual(second.rows,first.rows);assert.deepEqual(second.receipts,first.receipts);
    assert.equal(second.integrity,'ok');assert.deepEqual(second.foreignKeys,[]);
    const digest=sha(JSON.stringify([1,second.rows,second.receipts]));
    console.log(JSON.stringify({diagnostic:'ACTUAL_NATIVE_SQLITE_FIXTURE_PERSISTENCE',sqliteVersion:second.sqlite,digest,
      committedRows:second.rows.length,committedReceipts:second.receipts.length,rollback:'PASS',readonly:'PASS',
      integrity:'PASS',freshProcessReopen:'PASS',powerLossDurability:'UNVERIFIED',browserInteraction:'NOT_TESTED',authorization:'DENY'}));
  }finally{rmSync(base,{recursive:true,force:true});}
});
