// Fallback explicitly labelled official SDK, never a Codex CLI pass.
import fs from 'node:fs';
import {pathToFileURL} from 'node:url';
const c=JSON.parse(fs.readFileSync(process.argv[2],'utf8'));
const pkg=c.install+'/node_modules/@modelcontextprotocol/client';
const {Client,StreamableHTTPClientTransport}=await import(pathToFileURL(pkg+'/dist/index.mjs'));
const records=[];
const client=new Client({name:'m19-authorized-codex-session-sdk',version:'1'},
  {capabilities:{},versionNegotiation:{mode:{pin:'2026-07-28'}}});
const transport=new StreamableHTTPClientTransport(new URL(c.base+'/mcp'),{fetch:async(url,init={})=>{
  const h=new Headers(init.headers);h.set('authorization','Bearer '+process.env.M19_MCP_TOKEN);
  const r=await fetch(url,{...init,headers:h,redirect:'error'});const m=JSON.parse(init.body||'{}');
  records.push({rpcId:m.id,method:m.method,tool:m.params?.name,arguments:m.params?.arguments,httpStatus:r.status,requestId:r.headers.get('x-request-id')});return r;
}});
const report={actualImplementation:'official @modelcontextprotocol/client from the authorized Codex execution session; NOT Codex CLI',
  sdkVersion:JSON.parse(fs.readFileSync(pkg+'/package.json')).version,passed:false};
try{
  await client.connect(transport,{timeout:15000});
  report.result=await client.callTool({name:'server_info',arguments:{}},{timeout:15000});report.passed=!report.result.isError;
}catch(e){report.error=String(e);process.exitCode=1;}
finally{report.requests=records;await client.close();fs.writeFileSync(c.output,JSON.stringify(report,null,2)+'\n',{mode:0o600});}
