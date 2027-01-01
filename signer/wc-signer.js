// WalletConnect signer generik. Pair URI dari $WALLET_APPROVAL_DIR/wc-uri.txt
// (dihapus setelah dibaca). Sesi TIDAK auto-approve: butuh approve-wc.json
// {origin,expiresAt} cocok dengan url proposer. Semua sign/tx lewat gate.js
// terikat origin peer. Lihat gate.js untuk format approval.
// No HTTP(S) proxy: a proxy would resolve/connect on our behalf and
// defeat DNS pinning of the RPC transport. Fail closed instead of
// silently bypassing the pinned transport.
if(process.env.https_proxy||process.env.HTTPS_PROXY||process.env.http_proxy||process.env.HTTP_PROXY)
 throw new Error('STOP proxy env terpasang: signer menolak jalan karena proxy mengalahkan DNS pinning RPC; unset http_proxy/https_proxy');
const fs=require('fs'),path=require('path');
const SignClient=require('@walletconnect/sign-client').default;
const {ethers}=require('ethers');
const gate=require('./gate');
const secureFile=require('./secure-file');
const wcstore=require('./wc-storage');
const DAEMON=process.argv.includes('--daemon')||process.env.AGENT_WALLET_WC_DAEMON==='1';
const validate=require('./validate');
const autoPolicy=require('./auto-policy');
const pinnedRpc=require('./pinned-rpc');
// Log redaction: never print WalletConnect request params, session
// topics, pairing URIs, signatures or message hashes. Error text is
// scrubbed of long hex / wc: URIs before it reaches the log file.
const redact=m=>String(m||'').replace(/wc:[^\s]+/gi,'wc:[redacted]').replace(/0x[0-9a-fA-F]{40,}/g,'0x[redacted]');
const log=(...a)=>console.log(...a.map(x=>typeof x==='string'?redact(x):x));
const CHAINS={'eip155:57073':'https://rpc-gel.inkonchain.com','eip155:8453':'https://mainnet.base.org','eip155:1':'https://ethereum-rpc.publicnode.com'};
for(const u of Object.values(CHAINS))validate.validateRpcUrl(u);
// Private key: symlink ditolak, file reguler milik user ini, izin
// persis 600, dibaca lewat satu descriptor O_NOFOLLOW (secure-file.js).
// Isi key tidak pernah dicetak/log.
const key=secureFile.readSecretFile(process.env.AGENT_WALLET_KEY_FILE||'./evm.key','key').trim();
const baseWallet=new ethers.Wallet(key);
log('wallet siap');
// Conduit on-chain verification cache (5 min): auto-approval that
// touches a conduit needs live ConduitController proof per chain.
// Cached so the mint second is not slowed; a failed/stale proof
// simply falls back to manual approval in gate.js.
const conduitCache=new Map();
// fulfillBasicOrder conduit keys live at tuple words 13/14
// (calldata words 14/15); anything unparsable yields no keys and
// auto-approval falls back to manual for non-zero keys.
function fulfillConduitKeys(data){
 const hex=String(data||'').toLowerCase();
 if(!hex.startsWith('0xe7acab24'))return[];
 const body=hex.slice(10);const keys=[];
 for(const i of[14,15]){const w=body.slice(i*64,i*64+64);
  if(/^[0-9a-f]{64}$/.test(w))keys.push('0x'+w);}
 return keys;
}
async function conduitOpts(cid,provider,extraKeys,needStandard){
 // Mint biasa tidak butuh conduit: jangan tambah RPC di detik mint.
 if(!needStandard&&!(extraKeys||[]).some(k=>k&&!/^0x0{64}$/.test(k)))
  return{verifiedConduitKeys:[]};
 const rpcCall=(m,params)=>provider.send(m,params);
 const opts={verifiedConduitKeys:[]};
 if(!needStandard)return conduitExtra(cid,provider,extraKeys,opts);
 const hit=conduitCache.get(cid);
 if(hit&&Date.now()-hit.at<300000){if(hit.opts)Object.assign(opts,hit.opts);}
 else{const v=await autoPolicy.verifyConduitOnChain(cid,rpcCall);
  conduitCache.set(cid,{at:Date.now(),opts:v});
  if(v)Object.assign(opts,v);else log('conduit belum terverifikasi on-chain chain',cid,'- auto-approval conduit mati, manual');}
 return conduitExtra(cid,provider,extraKeys,opts);
}
async function conduitExtra(cid,provider,extraKeys,opts){
 const rpcCall=(m,params)=>provider.send(m,params);
 for(const k of extraKeys||[]){
  if(!k||/^0x0{64}$/.test(k))continue;
  const op=await autoPolicy.verifyConduitKeyOnChain(cid,k,rpcCall);
  if(op)opts.verifiedConduitKeys.push(k);}
 return opts;
}
(async()=>{
 const uriPath=path.join(gate.DIR,'wc-uri.txt');
 const readUri=()=>{try{const u=gate.safeRead('wc-uri.txt').trim();try{fs.unlinkSync(uriPath);}catch{}return u;}catch(e){if(e.code==='ENOENT')return '';throw e;}};
 let uri=readUri(); // URI sekali pakai, file 0600; kosong = pulihkan sesi tersimpan
 const client=await SignClient.init({storage:new wcstore.FileKeyValueStorage(),projectId:process.env.WALLETCONNECT_PROJECT_ID||'',metadata:{name:process.env.AGENT_WALLET_METADATA_NAME||'Agent Wallet',description:'Agent-held wallet with approval gates',url:process.env.AGENT_WALLET_METADATA_URL||'https://agent-wallet.local',icons:[]}});
 const approvedSessions=new Map(); // topic -> canonical origin (gate-approved or restored)
 const registry=wcstore.loadRegistry();
 const persistRegistry=()=>{for(const[t,o]of approvedSessions)registry[t]={origin:o,approvedAt:(registry[t]||{}).approvedAt||Date.now()};for(const t of Object.keys(registry))if(!approvedSessions.has(t))delete registry[t];wcstore.saveRegistry(registry);};
 // Restore persisted sessions: must be unexpired, origin allowlisted, and
 // match the approved registry when an entry exists. No approve-wc needed
 // for restore (it gates NEW pairings); sign/tx gates still apply per request.
 for(const sess of client.session.getAll()){
  try{
   if(sess.expiry&&sess.expiry*1000<Date.now()){log('session expired, skip');continue;}
   const origin=gate.normalizeWcOrigin((sess.peer.metadata||{}).url);
   if(!gate.allowedOrigins().has(origin)){log('session restored REJECTED origin not allowlisted');continue;}
   if(registry[sess.topic]&&registry[sess.topic].origin!==origin){log('session restored REJECTED registry origin mismatch');continue;}
   approvedSessions.set(sess.topic,origin);log('SESSION RESTORED');
  }catch(e){log('session restore skip',e.message);}
 }
 if(approvedSessions.size)persistRegistry();
 const METHODS=['personal_sign','eth_signTypedData_v4','eth_sendTransaction','eth_accounts','eth_requestAccounts','wallet_requestPermissions','wallet_getPermissions','wallet_switchEthereumChain','wallet_addEthereumChain'];
 const EVENTS=['accountsChanged','chainChanged'];
 client.on('session_proposal',async(p)=>{
  const meta=p.params.proposer.metadata||{};
  log('session proposal diterima');
  let wcOrigin; try{wcOrigin=gate.normalizeWcOrigin(meta.url);gate.checkWcSession(meta.url);}catch(e){await client.reject({id:p.id,reason:{code:5000,message:e.message}});log('rejected',e.message);return;}
  const namespaces={};
  const add=src=>{for(const[k,ns]of Object.entries(src||{})){const chains=(ns.chains||[]).filter(c=>c.startsWith('eip155:'));if(!chains.length)continue;namespaces[k]={chains,methods:(ns.methods||[]).filter(m=>METHODS.includes(m)),events:(ns.events||[]).filter(e=>EVENTS.includes(e)),accounts:chains.map(c=>c+':'+baseWallet.address)};}};
  add(p.params.requiredNamespaces);add(p.params.optionalNamespaces);
  if(!Object.keys(namespaces).length){await client.reject({id:p.id,reason:{code:5100,message:'chain tidak didukung'}});log('rejected');return;}
  const{acknowledged}=await client.approve({id:p.id,namespaces});
  const s=await acknowledged();approvedSessions.set(s.topic,wcOrigin);persistRegistry();log('SESSION APPROVED');
 });
 client.on('session_request',async(ev)=>{
  const{topic,params,id}=ev;const{request,chainId}=params;
  log('request',chainId,request.method);
  try{
   if(!CHAINS[chainId]&&request.method!=='personal_sign')throw new Error('chain tidak didukung '+chainId);
   const provider=CHAINS[chainId]?pinnedRpc.createPinnedProvider(ethers,CHAINS[chainId],Number(chainId.split(':')[1])):null; // seluruh RPC signer lewat transport DNS-pinned; gagal = request ditolak, operator manual, tidak fallback hostname biasa
   const wallet=provider?baseWallet.connect(provider):baseWallet;
   let result;
   const cid=Number(chainId.split(':')[1]);
   // Only gate-approved or registry-restored sessions, bound to the origin
   // approved at pairing. Unknown topics and peer-metadata changes are
   // rejected instead of re-trusting self-claimed metadata.
   const origin=approvedSessions.get(topic);
   if(!origin)throw new Error('STOP sesi WalletConnect tidak dikenal/belum disetujui, pairing ulang');
   if(gate.normalizeWcOrigin((client.session.get(topic).peer.metadata||{}).url)!==origin)throw new Error('STOP origin peer WalletConnect berubah dari yang disetujui');
   if(request.method==='personal_sign'){if(request.params[1]&&String(request.params[1]).toLowerCase()!==wallet.address.toLowerCase())throw new Error('STOP personal_sign untuk alamat lain');const bytes=ethers.getBytes(request.params[0]);
     // No SIWE/login auto-approve: the signer never writes its own
     // approve-sign.json. Login approval is the operator's, via
     // a one-time approve-sign.json bound to this exact message.
     gate.checkSign(bytes,origin);result=await wallet.signMessage(bytes);}
   else if(request.method==='eth_signTypedData_v4'){if(request.params[0]&&String(request.params[0]).toLowerCase()!==wallet.address.toLowerCase())throw new Error('STOP typed-data untuk alamat lain');const t=typeof request.params[1]==='string'?JSON.parse(request.params[1]):request.params[1];gate.checkTyped(t,cid,origin,{walletAddress:wallet.address,...await conduitOpts(cid,provider,[(t.message||{}).conduitKey],false)});delete t.types.EIP712Domain;result=await wallet.signTypedData(t.domain,t.types,t.message);}
   else if(request.method==='eth_sendTransaction'){
     const norm=validate.validateTx(request.params[0],{from:wallet.address});
     const tx={...request.params[0],to:norm.to,data:norm.data,value:norm.value};const value=tx.value;
     const net=await provider.getNetwork();if(Number(net.chainId)!==cid)throw new Error('STOP RPC chain tidak cocok');
     validate.assertContractTarget(await provider.getCode(tx.to),tx.data);
     await provider.call({from:wallet.address,to:tx.to,data:tx.data,value});
     const est=await provider.estimateGas({from:wallet.address,to:tx.to,data:tx.data,value});
     const gasLimit=tx.gas!=null?BigInt(tx.gas):(tx.gasLimit!=null?BigInt(tx.gasLimit):est*12n/10n);
     const fee=await provider.getFeeData();const netFee=fee.maxFeePerGas||fee.gasPrice||0n;
     const g=gate.checkTx({...tx,gas:gasLimit,maxFeePerGas:netFee},cid,origin,{walletAddress:wallet.address,...await conduitOpts(cid,provider,fulfillConduitKeys(tx.data),String(tx.data||'').toLowerCase().startsWith('0xa22cb465'))}); // maxGas + fee caps + conduit proof
     const feeFields=fee.maxFeePerGas?{maxFeePerGas:g.feePerGas,maxPriorityFeePerGas:(fee.maxPriorityFeePerGas||0n)>g.feePerGas?g.feePerGas:(fee.maxPriorityFeePerGas||0n)}:{gasPrice:g.feePerGas};
     const sent=await wallet.sendTransaction({to:tx.to,data:tx.data,value,gasLimit:g.gasLimit,...feeFields});
     log('tx sent');const rc=await sent.wait();log('tx status',rc.status);
     result=sent.hash;
   }
   else if(request.method==='wallet_requestPermissions'||request.method==='wallet_getPermissions'){result=[{parentCapability:'eth_accounts',caveats:[{type:'restrictReturnedAccounts',value:[wallet.address]}]}];}
   else if(request.method==='eth_accounts'||request.method==='eth_requestAccounts'){result=[wallet.address];}
   else if(request.method==='wallet_switchEthereumChain'||request.method==='wallet_addEthereumChain'){result=null;}
   else throw new Error('unsupported '+request.method);
   await client.respond({topic,response:{id,jsonrpc:'2.0',result}});
   log('responded',request.method);
  }catch(e){
   log('ERROR',request.method,e.message);
   await client.respond({topic,response:{id,jsonrpc:'2.0',error:{code:4001,message:e.message}}});
  }
 });
 client.on('session_delete',ev=>{approvedSessions.delete(ev.topic);persistRegistry();log('session deleted');});
 client.on('session_expire',ev=>{approvedSessions.delete(ev.topic);persistRegistry();log('session expired');});
 const pairUri=async u=>{await client.pair({uri:u});log('paired listening');};
 if(uri)await pairUri(uri);
 else if(approvedSessions.size)log('listening on restored sessions:',approvedSessions.size);
 else if(!DAEMON)throw new Error('STOP tidak ada wc-uri.txt dan tidak ada sesi tersimpan; buat URI pairing dulu atau jalan --daemon');
 if(DAEMON){
  const hbFile=path.join(path.dirname(wcstore.FILE),'wc-signer.heartbeat.json');
  const beat=()=>{const hb={ts:new Date().toISOString(),pid:process.pid,sessions:approvedSessions.size};
   try{secureFile.writePrivateFileAtomic(hbFile,JSON.stringify(hb),'heartbeat');}catch{}
   log('heartbeat',hb.ts,'sessions',approvedSessions.size);};
  beat();setInterval(beat,30000);
  // Watch for a fresh pairing URI dropped by the operator.
  setInterval(async()=>{try{const u=readUri();if(u){log('pairing URI baru diterima');await pairUri(u);}}catch(e){log('pair watch error',e.message);}},2000);
  log('daemon mode: heartbeat 30s, watch wc-uri.txt');
 }
})();
