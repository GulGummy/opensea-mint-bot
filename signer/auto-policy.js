// Standing auto-approval policy for OpenSea only. Private file, mode 0600.
// Anything not matching exactly falls back to one-time manual approval.
const fs=require('fs'),path=require('path'),os=require('os');
const FILE=process.env.AGENT_WALLET_AUTO_POLICY||path.join(os.homedir(),'.agent-wallet','auto-policy.json');
const CONDUIT='0x00963f00d3ff000064ffcba824b800c0000000c3';
const SEADROP='0x00005ea00ac477b1030ce78506496e8c2de24bf5';
const SEAPORT=['0x0000000000000068f116a894984e2db1123eb395','0x00000000000000adc04c56bf30ac9d3c0aaf14dc','0x00000000000001ad428e4906ae43d8f9852d0dd6'];
const DEFAULT={enabled:true,origin:'https://opensea.io',chainIds:[57073,8453,1],
 maxValueWei:'200000000000000',maxGas:'600000',maxFeePerGasWei:'5000000000',maxTotalFeeWei:'3000000000000000',
 selectors:{fulfill:'0xe7acab24',setApprovalForAll:'0xa22cb465',seadropMintPublic:'0x161ac21f'},
 conduit:CONDUIT,seadrop:SEADROP,seaport:SEAPORT,
 listing:{minPriceWei:'41990000000000',maxPriceWei:'10000000000000000',maxDurationSec:2592000}};
const eq=(a,b)=>String(a||'').toLowerCase()===String(b||'').toLowerCase();
function load(){
 let st;try{st=fs.lstatSync(FILE);}catch(e){if(e.code==='ENOENT')return null;throw e;}
 if(st.isSymbolicLink()||!st.isFile())throw new Error('STOP auto-policy bukan file asli');
 if(process.getuid&&st.uid!==process.getuid())throw new Error('STOP auto-policy bukan milik user ini');
 if(st.mode&0o077)throw new Error('STOP auto-policy harus chmod 600');
 const p=JSON.parse(fs.readFileSync(FILE,'utf8'));
 if(!p||p.enabled!==true)return null;
 if(p.origin!=='https://opensea.io')throw new Error('STOP auto-policy origin harus https://opensea.io');
 return p;
}
function save(p){
 const dir=path.dirname(FILE);fs.mkdirSync(dir,{recursive:true,mode:0o700});
 const tmp=FILE+'.tmp';fs.writeFileSync(tmp,JSON.stringify(p,null,2)+'\n',{mode:0o600});fs.renameSync(tmp,FILE);fs.chmodSync(FILE,0o600);
}
function caps(p,tx,chainId,origin){
 if(origin!==p.origin||!p.chainIds.map(Number).includes(Number(chainId)))return null;
 const value=BigInt(tx.value||0),gas=tx.gas!=null?BigInt(tx.gas):(tx.gasLimit!=null?BigInt(tx.gasLimit):null);
 const fee=tx.maxFeePerGas!=null?BigInt(tx.maxFeePerGas):(tx.gasPrice!=null?BigInt(tx.gasPrice):null);
 if(value>BigInt(p.maxValueWei)||gas==null||fee==null||gas>BigInt(p.maxGas)||fee>BigInt(p.maxFeePerGasWei))return null;
 if(gas*BigInt(p.maxFeePerGasWei)>BigInt(p.maxTotalFeeWei)||gas*fee>BigInt(p.maxTotalFeeWei))return null;
 return{value,gas,fee};
}
function matchTx(tx,chainId,origin){
 let p;try{p=load();}catch(e){throw e;} if(!p)return null;
 const c=caps(p,tx,chainId,origin);if(!c)return null;
 const data=String(tx.data||'0x').toLowerCase(),sel=data.slice(0,10);
 let kind=null;
 if(sel===p.selectors.fulfill&&p.seaport.some(a=>eq(a,tx.to)))kind='seaport-fulfill';
 else if(sel===p.selectors.seadropMintPublic&&eq(tx.to,p.seadrop))kind='seadrop-mint';
 else if(sel===p.selectors.setApprovalForAll&&c.value===0n){
   // setApprovalForAll(address,bool): operator must be OpenSea conduit, approved=true
   const op='0x'+data.slice(34,74),flag=BigInt('0x'+(data.slice(74,138)||'0'));
   if(eq(op,p.conduit)&&flag===1n)kind='opensea-conduit-approval';
 }
 if(!kind)return null;
 return{auto:true,kind,ap:{origin,chainId:Number(chainId),autoPolicy:true},value:c.value,
  maxGas:BigInt(p.maxGas),maxFeePerGas:BigInt(p.maxFeePerGasWei),maxTotalFee:BigInt(p.maxTotalFeeWei),
  gasLimit:c.gas,feePerGas:c.fee};
}
function matchTyped(t,chainId,origin,walletAddress){
 let p;try{p=load();}catch(e){throw e;} if(!p)return null;
 if(origin!==p.origin||!p.chainIds.map(Number).includes(Number(chainId)))return null;
 const d=t.domain||{},m=t.message||{};
 if(Number(d.chainId)!==Number(chainId)||!p.seaport.some(a=>eq(a,d.verifyingContract)))return null;
 if(!/seaport/i.test(String(d.name||''))||t.primaryType!=='OrderComponents')return null;
 if(!walletAddress||!eq(m.offerer,walletAddress))return null;
 if(!Array.isArray(m.offer)||!m.offer.length||!Array.isArray(m.consideration)||!m.consideration.length)return null;
 // Listing only: offer NFT(s), consideration native currency only.
 if(!m.offer.every(o=>[2,3].includes(Number(o.itemType))&&BigInt(o.startAmount||0)>0n))return null;
 let total=0n;
 for(const c of m.consideration){
   if(Number(c.itemType)!==0||!eq(c.token,'0x0000000000000000000000000000000000000000'))return null;
   if(BigInt(c.startAmount||0)!==BigInt(c.endAmount||0))return null;
   total+=BigInt(c.startAmount||0);
 }
 if(total<BigInt(p.listing.minPriceWei)||total>BigInt(p.listing.maxPriceWei))return null;
 const now=Math.floor(Date.now()/1000),start=Number(m.startTime||0),end=Number(m.endTime||0);
 if(!(start<=now+300&&end>now&&end-start<=Number(p.listing.maxDurationSec)))return null;
 return{auto:true,kind:'seaport-listing',totalWei:total.toString()};
}
if(require.main===module){
 const cmd=process.argv[2];
 if(cmd==='set'){const p={...DEFAULT};const i=process.argv.indexOf('--min-listing-wei');if(i>0)p.listing={...p.listing,minPriceWei:process.argv[i+1]};save(p);console.log('auto-policy tersimpan',FILE);}
 else if(cmd==='show'){const p=load();console.log(p?JSON.stringify(p,null,2):'auto-policy tidak aktif');}
 else if(cmd==='off'){const p=load()||{...DEFAULT};p.enabled=false;save(p);console.log('auto-policy mati');}
 else{console.log('pakai: node auto-policy.js set|show|off [--min-listing-wei N]');process.exit(1);}
}
module.exports={FILE,DEFAULT,load,save,matchTx,matchTyped};
