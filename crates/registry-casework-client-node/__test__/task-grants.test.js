'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const http=require('node:http');
const {CaseworkClient}=require('../client');
const item='00000000-0000-4000-8000-000000000001';
const grant='00000000-0000-4000-8000-000000000002';
const preview={id:'verify-status',version:'1',label:'Verify status',agent:{issuer:'https://issuer.example',subject:'agent-one'},client:'agent-client',resource:'urn:evidence',scopes:['evidence:invoke'],evidenceContext:{requesterTags:['licensing-authority'],audience:'urn:licensing:review'},purpose:'verify-status',bounds:{type:'evidence',requirement:'status'},subjects:{person_reference:'synthetic-reference'},lifetimeSeconds:900};
const view={id:grant,templateId:preview.id,templateVersion:preview.version,agent:preview.agent,client:preview.client,resource:preview.resource,scopes:preview.scopes,evidenceContext:preview.evidenceContext,purpose:preview.purpose,bounds:preview.bounds,expiresAt:2000000900,invalidated:false};
for (const mode of [undefined, 'deferred']) {
test(`${mode ?? 'immediate'} task grants preserve preview, approval revision/key and token-only machine calls`,async(t)=>{
 const shownPreview=mode?{...preview,authorizationMode:mode,lifetimeSeconds:604800}:{...preview};
 const shownView=mode?{...view,authorizationMode:mode,expiresAt:2000604800}:{...view};
 const requests=[];
 const advice='The task grant assertion exceeds the 32768-byte exchange limit. Choose a template with fewer permissions, scopes or subject fields.';
 const server=http.createServer((req,res)=>{let body='';req.on('data',b=>body+=b);req.on('end',()=>{requests.push({path:req.url,method:req.method,headers:req.headers,body});const pathname=new URL(req.url,'http://fixture').pathname;let value;
 if(req.method==='POST' && pathname.endsWith('/task-grants') && req.headers['idempotency-key']==='oversize-approval'){
  res.writeHead(400,{
   'content-type':'application/problem+json',
   traceparent:'00-0123456789abcdef0123456789abcdef-0123456789abcdef-01',
   'registry-casework-validation-path':'$.assertion',
   'registry-casework-validation-reason':'maximum-bytes-exceeded',
  });
  return res.end(JSON.stringify({
   type:'https://id.registrystack.org/problems/registry-casework/request/invalid',
   title:'Invalid request',status:400,code:'request.invalid',detail:advice,traceId:'0123456789abcdef0123456789abcdef',
  }));
 }
 if(pathname.endsWith('/task-templates'))value={taskRevision:7,templates:[shownPreview]};
 else if(pathname.endsWith('/assertion'))value={assertion:'synthetic-assertion',expiresAt:2000000060,grantExpiresAt:shownView.expiresAt};
 else if(pathname.endsWith('/status'))value={active:false};
 else if(pathname.endsWith('/revoke'))value={id:grant,invalidated:true};
 else value=req.method==='POST'?shownView:{grants:[shownView]};
 res.writeHead(200,{'content-type':'application/json',traceparent:'00-0123456789abcdef0123456789abcdef-0123456789abcdef-01'});res.end(JSON.stringify(value));});});
 await new Promise(r=>server.listen(0,'127.0.0.1',r));t.after(()=>new Promise(r=>server.close(r)));
 const client=new CaseworkClient({baseUrl:`http://127.0.0.1:${server.address().port}/`});
 assert.equal(client.taskAssertionEndpoint(grant),`http://127.0.0.1:${server.address().port}/v1/task-grants/${grant}/assertion`);
 assert.deepEqual((await client.previewReviewTaskTemplates('human-token','staff',{taskId:item,sourceProfile:'source-reviewer'})).value.templates,[shownPreview]);
 assert.deepEqual((await client.listReviewTaskGrants('human-token','staff',{taskId:item,sourceProfile:'source-reviewer'})).value.grants,[shownView]);
 assert.equal(requests[0].path,`/v1/review-tasks/${item}/task-templates?accessProfile=staff`);
 assert.equal(requests[1].path,`/v1/review-tasks/${item}/task-grants?accessProfile=staff`);
 const approval={templateId:'verify-status',templateVersion:'1'};
 assert.deepEqual((await client.approveReviewTaskGrant('human-token','staff',item,7,'caller-attempt-key',approval,'source-reviewer')).value,shownView);
 assert.deepEqual(JSON.parse(requests[2].body),approval);assert.equal(requests[2].headers['if-match'],'"7"');assert.equal(requests[2].headers['idempotency-key'],'caller-attempt-key');
 await client.revokeReviewTaskGrant('human-token','staff',item,grant);
 assert.equal(requests[3].body,'');assert.equal(requests[3].headers['registry-source-profile'],undefined);
 assert.deepEqual((await client.taskAssertion('bootstrap-token',grant)).value,{assertion:'synthetic-assertion',expiresAt:2000000060,grantExpiresAt:shownView.expiresAt});
 assert.deepEqual((await client.taskGrantStatus('resource-token',grant)).value,{active:false});
 for(const request of requests.slice(0,3)){assert.equal(new URL(request.path,'http://fixture').searchParams.get('accessProfile'),'staff');assert.equal(request.headers['registry-casework-profile'],undefined);assert.equal(request.headers['registry-source-profile'],'source-reviewer');}
 for(const request of requests.slice(4)){assert.equal(new URL(request.path,'http://fixture').searchParams.get('accessProfile'),null);assert.equal(request.headers['registry-casework-profile'],undefined);assert.equal(request.headers['registry-source-profile'],undefined);}
 assert.deepEqual((await client.previewReviewTaskTemplates('human-token','staff',{taskId:item})).value.templates,[shownPreview]);
 assert.equal(requests.at(-1).headers['registry-source-profile'],undefined);
 const before=requests.length;
 await assert.rejects(async()=>client.previewReviewTaskTemplates('human-token','staff','source-reviewer',item),e=>e.kind==='invalid-request');
 await assert.rejects(async()=>client.listReviewTaskGrants('human-token','staff','source-reviewer',item),e=>e.kind==='invalid-request');
 await assert.rejects(client.approveReviewTaskGrant('human-token','staff',item,7,'caller-attempt-key',{...approval,resource:'urn:other'},'source-reviewer'),e=>e.kind==='invalid-request');
 await assert.rejects(client.approveReviewTaskGrant('human-token','staff',item,7,'caller-attempt-key',{...approval,authorizationMode:'deferred'},'source-reviewer'),e=>e.kind==='invalid-request');
 await assert.rejects(client.taskAssertion('bootstrap-token','not-a-grant-id'),e=>e.kind==='invalid-request');
 assert.throws(()=>client.taskAssertionEndpoint('not-a-grant-id'),e=>e.kind==='invalid-request');
 assert.equal(requests.length,before);
 await assert.rejects(client.approveReviewTaskGrant('human-token','staff',item,7,'oversize-approval',approval,'source-reviewer'),error=>{
  assert.equal(error.code,'request.invalid');
  assert.equal(error.message,advice);
  assert.equal(error.detail,advice);
  assert.deepEqual(error.validation,{path:'$.assertion',reason:'maximum-bytes-exceeded',allowed:[]});
  assert.equal(error.outcomeUnknown,false);
  return true;
 });
 assert.equal(requests.length,before+1);
 shownPreview.authorizationMode='unbounded';
 await assert.rejects(client.previewReviewTaskTemplates('human-token','staff',{taskId:item,sourceProfile:'source-reviewer'}),e=>e.kind==='protocol');
});
}
