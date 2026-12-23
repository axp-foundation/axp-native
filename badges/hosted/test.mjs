import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { parse,resolve,tiers } from './contract.mjs'
const read = p => readFileSync(new URL(p,import.meta.url),'utf8')
const example = JSON.parse(read('example.json'))
const active = {...example,status:'active'}
const get = (suffix,r=active) => resolve(parse('/example/studio'+suffix),r)
for (const [tier,[label,message,color]] of Object.entries(tiers)) {
  const r = {...active,tier,score:tier==='compatible'?null:80}
  const title = label+' '+message
  assert.equal(label,['gold','platinum'].includes(tier)?'AXP Native':'AXP')
  for (const [route,folder] of [['.svg','lustre'],['/compact.svg','compact/light'],
       ['/compact.svg?theme=dark','compact/dark'],['/seal.svg','seals']]) {
    const file = get(route,r)
    assert.equal(file,folder+'/axp-'+tier+'.svg')
    const svg = read('../'+file)
    assert(svg.includes('<title>'+title+'</title>'))
    if (tier !== 'gold' && tier !== 'platinum') assert(!/native/i.test(svg))
    if (folder.startsWith('compact')) assert(svg.includes('height="20"'))
    assert(!/<script|<image|<foreignObject|href="(?!#)/i.test(svg))
  }
  assert.deepEqual(get('.json?format=shields',r),{schemaVersion:1,label,message,color,style:'flat'})
  assert.equal(get('.json',r).score,r.score)
}
assert.deepEqual(get('.json'),example)
assert.equal(get('/v1.2.3.svg'),get('.svg'))
assert.equal(parse('/a/b/1.2.3-rc.1+linux.svg').version,'1.2.3-rc.1+linux')
assert.deepEqual(get('/score.svg?theme=dark'),{label:'AXP Native',message:'84/100',theme:'dark',tier:'gold'})
for (const score of [0,100]) assert.equal(get('/score.svg',{...active,score}).message,score+'/100')
for (const [suffix,status,r] of [
  ['/score.svg',404,{...active,tier:'compatible',score:null}],
  ['/compact.svg?theme=red',400],['/seal.svg?theme=light',400],['.svg?label=test',400],
  ['/compact.svg?theme=dark&theme=light',400],['/v2.0.0.svg',404],['/1.2.3.svg',404],
  ['/unknown.svg',404],['/score.json',404],['/%2f.svg',400],['.json',404,null],
  ['.svg',404,{...active,org:'other'}],['.svg',503,{...active,score:101}],
  ['.svg',503,{...active,tier:'invalid'}],['.svg',404,{...active,status:'pending'}]
]) assert.throws(()=>get(suffix,r),{status})
for (const status of ['expired','revoked','superseded'])
  for(const url of ['.svg','/v1.2.3.svg','/compact.svg','/seal.svg','/score.svg','.json','.json?format=shields'])
    assert.throws(()=>get(url,{...active,status}),{status:410})
const selfRec = {...active,verification_status:'self_assessed'}
assert.deepEqual(get('.svg',selfRec),{file:'lustre/axp-gold.svg',selfAssessed:true,overlayLabel:'SELF-ASSESSED'})
assert.deepEqual(get('/score.svg?theme=light',selfRec),{label:'AXP Native',message:'84/100',theme:'light',tier:'gold',selfAssessed:true,overlayLabel:'SELF-ASSESSED'})
assert.equal(get('.json?format=shields',selfRec).message,'Gold (Self-Assessed)')
// Fail-closed: missing or unknown verification_status must never render as verified
const unknownVer = {...active}
delete unknownVer.verification_status
assert.equal(get('.svg',unknownVer).selfAssessed,true)
// Fail-closed: verified without provenance must fail 503
const missingProv = {...active,verification_status:'verified',provenance:null}
assert.throws(()=>get('.svg',missingProv),{status:503})
// Fail-closed: expired valid_until must fail 410
const expiredRec = {...active,valid_until:'2020-01-01T00:00:00Z'}
assert.throws(()=>get('.svg',expiredRec),{status:410})
// Fail-closed: verified without valid_until must fail 503
const noExpiry = {...active}
delete noExpiry.valid_until
assert.throws(()=>get('.svg',noExpiry),{status:503})
// Fail-closed: verified without signature_digest must fail 503
const noDigest = {...active,provenance:{issuer:'https://token.actions.githubusercontent.com',workflow:'ci.yml',run_id:'1'}}
assert.throws(()=>get('.svg',noDigest),{status:503})
console.log('PASS — 20 assets, labels, routes, themes, version pins, JSON, scores, self-assessed, fail-closed trust, and failure cases')
