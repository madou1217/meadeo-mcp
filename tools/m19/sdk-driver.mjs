// Actual official SDK, resolved from the exact Inspector installation.
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
const cfg=JSON.parse(fs.readFileSync(process.argv[2],'utf8'));
const pkg=cfg.install+'/node_modules/@modelcontextprotocol/client';
const {Client,StreamableHTTPClientTransport}=await import(pathToFileURL(pkg+'/dist/index.mjs'));
const {StdioClientTransport}=await import(pathToFileURL(pkg+'/dist/stdio.mjs'));
const digest=v=>createHash('sha256').update(v).digest('hex');
const report={driver:'official @modelcontextprotocol/client',sdkVersion:JSON.parse(fs.readFileSync(pkg+'/package.json')).version,
  mode:cfg.mode,requests:[],calls:[],passed:false,protocol:'2026-07-28',stderrExcerpt:''};
const client=new Client({name:'m19-'+cfg.mode,version:'1'},{capabilities:{},versionNegotiation:{mode:{pin:'2026-07-28'}}});
let transport;
if(cfg.mode==='http'){
  transport=new StreamableHTTPClientTransport(new URL(cfg.base+'/mcp'),{protocolVersion:'2026-07-28',fetch:async(url,init={})=>{
    if(new URL(url).origin!==cfg.base)throw new Error('origin mismatch');
    const body=typeof init.body==='string'?init.body:'';
    const signed=JSON.parse(execFileSync(cfg.python,['-B',cfg.root+'/tools/m19/sign.py'],{
      input:JSON.stringify({home:cfg.home,base:cfg.base,body,method:init.method||'GET'}),cwd:cfg.root,encoding:'utf8',timeout:20000}));
    const headers=new Headers(init.headers);for(const [k,v] of Object.entries(signed))headers.set(k,v);
    const response=await fetch(url,{...init,headers,redirect:'error'});
    const m=body?JSON.parse(body):{};
    report.requests.push({rpcId:m.id,method:m.method||init.method,tool:m.params?.name,
      bodySha256:digest(body),httpStatus:response.status,requestId:response.headers.get('x-request-id')});
    return response;
  }});
}else{
  transport=new StdioClientTransport({command:cfg.python,args:['-B','-m','meadeo_mcp','--home',cfg.home,'bridge','--url',cfg.base,'--timeout','30'],cwd:cfg.root,stderr:'pipe'});
  transport.stderr?.on('data',d=>{report.stderrExcerpt=(report.stderrExcerpt+d.toString()).slice(0,300);});
}
const original=transport.send.bind(transport);
transport.send=async(m,o)=>{
  if(cfg.mode==='stdio')report.requests.push({rpcId:m.id,method:m.method,tool:m.params?.name,bodySha256:digest(JSON.stringify(m))});
  return original(m,o);
};
const unpack=r=>r.structuredContent||JSON.parse(r.content.find(c=>c.type==='text').text);
async function call(name,args){
  const r=await client.callTool({name,arguments:args},{timeout:30000});
  const p=unpack(r);report.calls.push({tool:name,arguments:args,isError:!!r.isError,payload:p});
  if(r.isError)throw new Error('tool error '+name+' '+(p.code||p.error));
  return p;
}
async function settle(p,process=false){
  for(let i=0;i<250;i++){
    if(p.code && p.code!=='process_final_unconfirmed')throw new Error('call '+p.code);
    if(p.state==='succeeded'&&(!process||p.processFinal))return {...p,...p.result,...(process?p.processFinal:{})};
    if(['failed','unknown','reconciling'].includes(p.state))throw new Error('state '+p.state);
    if(!p.call_id)return p;
    await new Promise(r=>setTimeout(r,100));p=await call('get_tool_result',{call_id:p.call_id});
  }
  throw new Error('settle timeout');
}
try{
  await client.connect(transport,{timeout:20000});
  report.serverInfo=client.getServerVersion();report.capabilities=client.getServerCapabilities();
  const listed=await client.listTools();report.tools=listed.tools;
  report.toolListSha256=digest(JSON.stringify(listed.tools));
  report.build=await call('server_info',{});
  const dev=await call('list_devices',{});if(!dev.devices.some(d=>d.deviceId===cfg.device))throw new Error('device mismatch');
  report.devices=dev.devices;
  const target={deviceId:cfg.device,workspaceId:cfg.workspace};
  const read=await settle(await call('read_file',{...target,path:'shared/m19.txt',offset:0,length:8192}));
  const bytes=read.encoding==='base64'?Buffer.from(read.content,'base64'):Buffer.from(read.content,'utf8');
  if(digest(bytes)!==cfg.fileSha256)throw new Error('file mismatch');
  report.file={sha256:digest(bytes),bytes:bytes.length,call_id:read.call_id,requestId:read.requestId};
  const proc=await settle(await call('start_process',{...target,command:cfg.command,cwd:'.',timeout_ms:100,run_timeout_ms:15000}),true);
  if(proc.exit_code!==0||proc.process_state!=='exited')throw new Error('process exit mismatch');
  let output='',offset=0;
  for(let i=0;i<20;i++){
    const page=await settle(await call('read_process_output',{...target,session_id:proc.session_id,stream:'stdout',mode:'bytes',offset,length:8192}));
    output+=page.stdout.encoding==='base64'?Buffer.from(page.stdout.data,'base64').toString():page.stdout.data;
    offset=page.stdout.nextOffset;if(page.stdout.eof)break;
  }
  if(output!==cfg.marker+'\n')throw new Error('process output mismatch');
  report.process={call_id:proc.call_id,session_id:proc.session_id,exit_code:proc.exit_code,output,outputSha256:digest(output)};
  report.passed=true;
}catch(e){report.error=String(e);process.exitCode=1;}
finally{report.bridgePid=transport.pid??null;await client.close().catch(()=>{});fs.writeFileSync(cfg.output,JSON.stringify(report,null,2)+'\n',{mode:0o600});}
