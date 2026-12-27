const express=require('express');
const fs=require('fs');
const path=require('path');
const axios=require('axios');
const crypto=require('crypto');
const bcrypt=require('bcryptjs');
const jwt=require('jsonwebtoken');
const security=require('./security');
const setupAppApi=require('./app-api');
const setupAppControl=require('./app-control');

const DATA_DIR=process.env.DATA_DIR||path.join(__dirname,'data');
if(!fs.existsSync(DATA_DIR))fs.mkdirSync(DATA_DIR,{recursive:true});
const PUBLIC_DIR=path.join(__dirname,'public');
if(!fs.existsSync(PUBLIC_DIR))fs.mkdirSync(PUBLIC_DIR,{recursive:true});

const SECRETS=security.loadOrCreateSecrets(DATA_DIR);
const JWT_SECRET=process.env.JWT_SECRET||SECRETS.jwtSecret;
const ADMIN_SECRET=process.env.ADMIN_SECRET||SECRETS.adminSecret;
const ENC_KEY=process.env.ENCRYPTION_KEY||SECRETS.encryptionKey;

const SERVER_VERSION='2026.12.18.3';
const ROUTES_VERSION='v3';
const SERVER_COMMIT=process.env.RENDER_GIT_COMMIT||process.env.GIT_COMMIT||'unknown';
const SERVER_BRANCH=process.env.RENDER_GIT_BRANCH||process.env.GIT_BRANCH||'unknown';
const SERVER_SERVICE=process.env.RENDER_SERVICE_NAME||process.env.SERVICE_NAME||'middleware';
const SERVER_ENV=process.env.NODE_ENV||'production';

function enc(v){return security.encryptValue(v,ENC_KEY)}
function dec(v){return security.decryptValue(v,ENC_KEY)}
function isEncryptedToken(v){return typeof v==='string'&&v.startsWith('enc:')}

const app=express();
app.locals.adminPath='/phunghuyxzundar';

app.use(express.json({limit:'10mb'}));
app.use(express.urlencoded({extended:true}));
app.use((req,res,next)=>{
  const origin=req.headers.origin;
  const allowed=(process.env.WEB_ORIGINS||process.env.WEB_ORIGIN||'').split(',').map(x=>x.trim()).filter(Boolean);
  const local=!!(origin&&(origin.startsWith('http://localhost')||origin.startsWith('https://localhost')||origin.startsWith('http://127.0.0.1')||origin.startsWith('https://127.0.0.1')));
  const permitted=!origin||local||allowed.includes('*')||allowed.includes(origin)||allowed.length===0;
  if(origin&&permitted){res.setHeader('Access-Control-Allow-Origin',allowed.includes('*')||allowed.length===0?'*':origin);res.setHeader('Vary','Origin');}
  else if(!origin){res.setHeader('Access-Control-Allow-Origin','*');}
  res.setHeader('Access-Control-Allow-Methods','GET, POST, PUT, PATCH, DELETE, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers','Content-Type, Authorization, X-Token, X-Device-Id, X-Device, Cache-Control, Pragma, Accept');
  res.setHeader('Access-Control-Max-Age','600');
  if(req.method==='OPTIONS')return permitted?res.sendStatus(204):res.sendStatus(403);
  if(origin&&!permitted)return res.status(403).json({success:false,error:'CORS_ORIGIN_DENIED',message:'Origin chưa được cho phép'});
  next();
});

const FILES={
  config:path.join(DATA_DIR,'config.json'),
  users:path.join(DATA_DIR,'users.json'),
  apis:path.join(DATA_DIR,'apis.json'),
  revenue:path.join(DATA_DIR,'revenue.json'),
  payments:path.join(DATA_DIR,'payments.json'),
  sepayLogs:path.join(DATA_DIR,'sepay_logs.json'),
  cards:path.join(DATA_DIR,'cards.json'),
};

function loadJSON(f,def){try{return fs.existsSync(f)?JSON.parse(fs.readFileSync(f,'utf8')):def}catch(e){return def}}
function saveJSON(f,d){fs.writeFileSync(f,JSON.stringify(d,null,2),{mode:0o600})}

function loadConfigDecrypted(){
  const cfg=loadJSON(FILES.config,null);
  if(!cfg)return null;
  if(cfg.banks)cfg.banks.forEach(b=>{
    if(!b.token)return;
    if(isEncryptedToken(b.token)){
      const d=dec(b.token);
      if(isEncryptedToken(d)){
        console.warn(`[SECURITY] Bank ${b.bankId||b.id} token decrypt FAILED — bank disabled. Re-enter token in admin panel.`);
        b.token='';
        b.tokenFailedDecrypt=true;
      }else{
        b.token=d;
        delete b.tokenFailedDecrypt;
      }
    }
  });
  if(cfg.nappay&&cfg.nappay.partnerKey&&isEncryptedToken(cfg.nappay.partnerKey)){
    const d=dec(cfg.nappay.partnerKey);
    if(isEncryptedToken(d)){
      console.warn('[SECURITY] Nappay partnerKey decrypt FAILED — disabled.');
      cfg.nappay.partnerKey='';
      cfg.nappay.partnerKeyFailedDecrypt=true;
    }else{
      cfg.nappay.partnerKey=d;
    }
  }
  return cfg;
}
function saveConfig(){
  const clone=JSON.parse(JSON.stringify(config));
  if(clone.banks)clone.banks.forEach(b=>{
    if(b.token&&!isEncryptedToken(b.token))b.token=enc(b.token);
    delete b.tokenFailedDecrypt;
  });
  if(clone.nappay&&clone.nappay.partnerKey&&!isEncryptedToken(clone.nappay.partnerKey)){
    clone.nappay.partnerKey=enc(clone.nappay.partnerKey);
  }
  if(clone.nappay)delete clone.nappay.partnerKeyFailedDecrypt;
  saveJSON(FILES.config,clone);
}

const DEFAULT_TELCOS=[
  {code:'VIETTEL',name:'Viettel',values:[10000,20000,50000,100000,200000,500000],enabled:true},
  {code:'MOBIFONE',name:'Mobifone',values:[10000,20000,50000,100000,200000,500000],enabled:true},
  {code:'VINAPHONE',name:'Vinaphone',values:[10000,20000,50000,100000,200000,500000],enabled:true},
  {code:'VNMOBI',name:'Vietnamobile',values:[10000,20000,50000,100000,200000],enabled:true},
  {code:'GMOBILE',name:'Gmobile',values:[10000,20000,50000,100000,200000],enabled:true},
  {code:'ZING',name:'Zing',values:[10000,20000,50000,100000,200000,500000],enabled:true},
  {code:'GARENA',name:'Garena',values:[10000,20000,50000,100000,200000,500000],enabled:true},
  {code:'VCOIN',name:'Vcoin',values:[10000,20000,50000,100000,200000,500000],enabled:true},
  {code:'SCOIN',name:'Scoin',values:[50000,100000,200000,500000,1000000],enabled:true},
];

const DEFAULT_PACKAGES=[
  {id:'pkg_1d',name:'Gói 1 ngày',duration_days:1,price_coins:35,badge:'VIP1',enabled:true},
  {id:'pkg_3d',name:'Gói 3 ngày',duration_days:3,price_coins:50,badge:'VIP2',enabled:true},
  {id:'pkg_7d',name:'Gói 7 ngày',duration_days:7,price_coins:85,badge:'VIP3',enabled:true},
  {id:'pkg_30d',name:'Gói 30 ngày',duration_days:30,price_coins:250,badge:'VIP5',enabled:true},
];

let config=loadConfigDecrypted();
if(!config){
  config={
    siteName:'API Middleware Admin',
    admin:{username:'admin',passwordHash:bcrypt.hashSync('admin123',10)},
    coinPerRequest:1,coinValueVND:1000,defaultCoins:0,proxyTimeout:30000,
    banks:[],pollInterval:10,paymentExpiryMin:15,
    security:{adminIpWhitelist:[]},
  };
}
{
  const envCoins=process.env.DEFAULT_COINS;
  let finalCoins=0;
  if(envCoins!==undefined&&envCoins!==''){
    const parsed=parseInt(envCoins,10);
    if(!isNaN(parsed)&&parsed>=0)finalCoins=parsed;
  }
  if(config.defaultCoins!==finalCoins){
    console.log(`[MIGRATE] defaultCoins: ${JSON.stringify(config.defaultCoins)} → ${finalCoins}`);
  }
  config.defaultCoins=finalCoins;
}
if(config.banks===undefined)config.banks=[];
if(config.pollInterval===undefined)config.pollInterval=10;
if(config.paymentExpiryMin===undefined)config.paymentExpiryMin=15;
if(!config.security)config.security={adminIpWhitelist:[]};
if(!config.nappay){config.nappay={partnerId:'',partnerKey:'',enabled:false,feePercent:20,telcos:DEFAULT_TELCOS}}
if(!config.nappay.telcos||!config.nappay.telcos.length){config.nappay.telcos=DEFAULT_TELCOS}
if(!config.packages||!Array.isArray(config.packages)||!config.packages.length){
  config.packages=DEFAULT_PACKAGES;
}
if(config.packages&&config.packages.length&&!config.packages.find(p=>p.id==='pkg_3d')){
  config.packages.splice(1,0,{id:'pkg_3d',name:'Gói 3 ngày',duration_days:3,price_coins:50,badge:'VIP2',enabled:true});
}
if(config.sepay&&config.sepay.token&&config.banks.length===0){
  config.banks.push({
    id:crypto.randomBytes(6).toString('hex'),
    bankId:config.sepay.bankId,accountNo:config.sepay.accountNo,accountName:config.sepay.accountName,
    token:config.sepay.token,qrTemplate:config.sepay.qrTemplate||'compact',
    enabled:true,isDefault:true,createdAt:Date.now(),
  });
  delete config.sepay;
}
saveConfig();

global.__startedAt=Date.now();

const SEC=security.setupSecurity(app,{dataDir:DATA_DIR,getConfig:()=>config});

if(bcrypt.compareSync('admin123',config.admin.passwordHash)){
  console.log('\n⚠️  [SECURITY] Admin password is STILL "admin123" — change it now!\n');
}

let users=loadJSON(FILES.users,[]);
let apis=loadJSON(FILES.apis,[]);
let revenue=loadJSON(FILES.revenue,[]);
let payments=loadJSON(FILES.payments,[]);
let sepayLogs=loadJSON(FILES.sepayLogs,[]);
let cards=loadJSON(FILES.cards,[]);

console.log(`[BOOT] version=${SERVER_VERSION} commit=${SERVER_COMMIT} branch=${SERVER_BRANCH} env=${SERVER_ENV}`);
console.log(`[BOOT] defaultCoins=${config.defaultCoins} (envOverride=${!!process.env.DEFAULT_COINS})`);
console.log(`[PERSISTENCE] dataDir=${DATA_DIR} users=${users.length} payments=${payments.length} cards=${cards.length}`);
if(users.length===0&&SERVER_ENV==='production'){
  console.log('[PERSISTENCE] ⚠️  No users loaded. If you had data before restart → Persistent Disk NOT mounted!');
}

function parseApiTxt(){
  try{
    const p=path.join(__dirname,'api.txt');
    if(!fs.existsSync(p))return[];
    const content=fs.readFileSync(p,'utf8');
    const lines=content.split(/\r?\n/);
    let currentGroup='Ungrouped';
    const out=[];
    for(const raw of lines){
      const line=raw.trim();
      if(!line)continue;
      const g=line.match(/^\[(.+)\]$/);
      if(g){currentGroup=g[1];continue}
      if(/^https?:\/\//.test(line)){
        try{
          const u=new URL(line);
          out.push({id:crypto.randomBytes(6).toString('hex'),group:currentGroup,path:u.pathname.replace(/^\//,''),originalUrl:line,enabled:true,createdAt:Date.now()});
        }catch(e){}
      }
    }
    return out;
  }catch(e){return[]}
}
if(apis.length===0){apis=parseApiTxt();if(apis.length>0)saveJSON(FILES.apis,apis)}

console.log(`[BOOT] apis=${apis.length} banks=${config.banks.length} packages=${config.packages.length} users=${users.length}`);

function findUserByDevice(d){return users.find(u=>u.device_id===d)}
function findUserById(id){return users.find(u=>u.id===id)}
function isPremiumActive(u){return u&&u.premium&&(!u.premiumExpiry||u.premiumExpiry>Date.now())}
function publicUser(u){return{id:u.id,device_id:u.device_id,username:u.username,premium:isPremiumActive(u),premiumExpiry:u.premiumExpiry,coins:u.coins,createdAt:u.createdAt}}
function normalizeUsername(s){return String(s||'').trim().toLowerCase()}


const seenTxIds=new Set();

function parseRef(text){
  const m=String(text||'').toUpperCase().match(/(NAPTIEN[A-Z0-9]{6,16}|NAP_[A-Z0-9]{4,16}|KEOCALL[A-Z0-9]{6,16}|TOOL[A-Z0-9]{6,16}|ORDER[A-Z0-9]{6,16}|SVC[A-Z0-9]{8,16})/);
  return m?m[1]:null;
}

function isBankUsable(b){
  return !!(b
    && b.enabled===true
    && typeof b.token==='string'
    && b.token.length>10
    && !isEncryptedToken(b.token)
    && !b.tokenFailedDecrypt
    && typeof b.bankId==='string'
    && b.bankId.trim().length>0
    && typeof b.accountNo==='string'
    && b.accountNo.replace(/\s/g,'').length>=4);
}

function pickBank(bankId){
  const usable=config.banks.filter(isBankUsable);
  if(!usable.length){
    console.warn('[bank] No usable bank. Detail=',JSON.stringify(config.banks.map(b=>({
      id:b.id,bankId:b.bankId,enabled:b.enabled,hasToken:!!b.token,
      tokenIsEnc:isEncryptedToken(b.token),tokenFail:!!b.tokenFailedDecrypt,
      accountNo:(b.accountNo||'').slice(0,4)+'***',
    }))));
    return null;
  }
  if(bankId){const b=usable.find(x=>x.id===bankId);if(b)return b}
  return usable.find(b=>b.isDefault)||usable[0];
}

function buildQrUrl(amount,ref,bank){
  if(!bank)throw new Error('Bank object missing');
  const acc=String(bank.accountNo||'').replace(/\s/g,'');
  if(!acc||acc.length<4)throw new Error('Bank accountNo invalid');
  if(!bank.bankId||!String(bank.bankId).trim())throw new Error('Bank bankId invalid');
  if(!amount||amount<1000)throw new Error('Amount invalid');
  if(!ref)throw new Error('Ref invalid');
  const qs=new URLSearchParams({
    acc,
    bank:String(bank.bankId).trim(),
    amount:String(amount),
    des:String(ref),
    template:bank.qrTemplate||'compact',
  });
  return `https://qr.sepay.vn/img?${qs.toString()}`;
}

function extractTxList(body){
  if(Array.isArray(body))return body;
  if(!body||typeof body!=='object')return[];
  const paths=[['transactions'],['data'],['messages','transactions'],['messages','data'],['data','transactions'],['result','transactions'],['result','data']];
  for(const p of paths){
    let cur=body,ok=true;
    for(const k of p){if(cur&&typeof cur==='object'&&k in cur)cur=cur[k];else{ok=false;break}}
    if(ok&&Array.isArray(cur)&&cur.length)return cur;
  }
  return[];
}
function txAmountIn(tx){
  for(const k of ['amount_in','transferAmount','credit','amount']){
    const v=tx[k];if(v==null)continue;
    const n=parseInt(v,10);if(n>0)return n;
  }
  return 0;
}
function txContent(tx){return String(tx.transaction_content||tx.content||tx.description||'')}

async function fetchSepayTransactions(limit,bank){
  if(!bank||!bank.token)throw new Error('No bank token');
  const endpoints=[
    {url:'https://userapi.sepay.vn/v2/transactions',tag:'v2'},
    {url:'https://my.sepay.vn/userapi/transactions/list',tag:'userapi'},
  ];
  const headers={'Authorization':`Bearer ${bank.token.trim()}`,'Content-Type':'application/json','Accept':'application/json'};
  for(const {url,tag} of endpoints){
    const params={limit:limit||20};
    if(tag==='userapi')params.account_number=(bank.accountNo||'').replace(/\s/g,'');
    try{
      const resp=await axios.get(url,{headers,params,timeout:15000,validateStatus:()=>true});
      if(resp.status!==200)continue;
      const txs=extractTxList(resp.data);
      if(txs.length)return txs;
    }catch(e){}
  }
  return[];
}

async function processTx({amount,description,tx_id},source){
  if(amount<=0)return false;
  const ref=parseRef(description);
  if(!ref)return false;
  const payment=payments.find(p=>p.ref===ref);
  if(!payment)return false;
  if(payment.status!=='pending')return false;
  const user=users.find(u=>u.id===payment.user_id);
  if(!user)return false;
  user.coins=(user.coins||0)+payment.coins;
  payment.status='completed';
  payment.completedAt=Date.now();
  payment.tx_id=tx_id||null;
  payment.receivedAmount=amount;
  saveJSON(FILES.users,users);
  saveJSON(FILES.payments,payments);
  return true;
}

let sepayPollStarted=false;
async function startSepayPolling(){
  if(sepayPollStarted)return;
  sepayPollStarted=true;
  for(const bank of config.banks.filter(b=>b.enabled&&b.token)){
    try{
      const txs=await fetchSepayTransactions(50,bank);
      for(const tx of txs)if(tx.id)seenTxIds.add(bank.id+':'+tx.id);
    }catch(e){}
  }
  const pollOnce=async()=>{
    for(const bank of config.banks.filter(b=>b.enabled&&b.token)){
      try{
        const txs=await fetchSepayTransactions(20,bank);
        let dirty=false;
        for(const tx of txs){
          const txId=String(tx.id||'');
          if(!txId)continue;
          const key=bank.id+':'+txId;
          if(seenTxIds.has(key))continue;
          seenTxIds.add(key);
          const amount=txAmountIn(tx);
          if(amount<=0)continue;
          const content=txContent(tx);
          sepayLogs.push({timestamp:Date.now(),bank_id:bank.id,bank_name:bank.bankId,tx_id:txId,amount,content,source:'poll'});
          dirty=true;
          if(sepayLogs.length>1000)sepayLogs.shift();
          await processTx({amount,description:content,tx_id:txId},'poll');
        }
        if(dirty)saveJSON(FILES.sepayLogs,sepayLogs);
      }catch(e){}
    }
    setTimeout(pollOnce,(config.pollInterval||10)*1000);
  };
  pollOnce();
  setInterval(()=>{
    let changed=false;
    for(const p of payments){
      if(p.status==='pending'&&p.expiresAt<Date.now()){p.status='expired';changed=true}
    }
    if(changed)saveJSON(FILES.payments,payments);
  },60000);
}

function md5(s){return crypto.createHash('md5').update(String(s)).digest('hex')}
function nappayChargingSign(partnerKey,code,partnerId,requestId,serial,telco){return md5(partnerKey+code+'charging'+partnerId+requestId+serial+telco)}
function nappayCheckSign(partnerKey,partnerId,requestId){return md5(partnerKey+'check'+partnerId+requestId)}
function nappayCallbackSign(partnerKey,code,serial){return md5(partnerKey+code+serial)}

async function nappayPost(payload){
  const url='https://nappay.vn/chargingws/v2';
  try{
    const resp=await axios.post(url,payload,{timeout:20000,validateStatus:()=>true,headers:{'Content-Type':'application/json','Accept':'application/json'}});
    let data=resp.data;
    if(typeof data==='string'){try{data=JSON.parse(data)}catch(e){}}
    return{status:resp.status,data};
  }catch(e){return{status:0,data:{status:100,message:'Connection error'}}}
}

function nappayTelcoName(code){
  const t=(config.nappay.telcos||[]).find(x=>x.code===code.toUpperCase());
  return t?t.name:code;
}

function nappayCreditUser(user,card,amountReceived){
  const feePercent=config.nappay.feePercent||0;
  const net=Math.max(0,amountReceived-Math.round(amountReceived*feePercent/100));
  const coinValue=config.coinValueVND||1000;
  const coins=Math.floor(net/coinValue);
  if(coins<=0)return 0;
  user.coins=(user.coins||0)+coins;
  card.coins_credited=coins;
  card.amount_received=net;
  card.status='success';
  card.completedAt=Date.now();
  saveJSON(FILES.users,users);
  saveJSON(FILES.cards,cards);
  return coins;
}

app.get('/api/debug/version',(req,res)=>{
  res.json({
    success:true,
    service:SERVER_SERVICE,
    environment:SERVER_ENV,
    version:SERVER_VERSION,
    routes_version:ROUTES_VERSION,
    commit:SERVER_COMMIT,
    branch:SERVER_BRANCH,
    server_time:new Date().toISOString(),
    defaultCoins:config.defaultCoins,
    envDefaultCoins:process.env.DEFAULT_COINS||null,
    hasPackageList:true,
    hasPackageBuy:true,
    hasCheck:true,
    hasDebugRoutes:true,
    hasBankDebug:true,
    packagesCount:(config.packages||[]).length,
    banksCount:config.banks.length,
    usableBanksCount:config.banks.filter(isBankUsable).length,
    usersCount:users.length,
    nappayEnabled:config.nappay.enabled,
    dataDir:DATA_DIR,
    startedAt:global.__startedAt,
    uptimeSeconds:global.__startedAt?Math.floor((Date.now()-global.__startedAt)/1000):null,
    time:Date.now(),
  });
});

app.post('/api/auth/register',(req,res)=>{
  const {device_id,username}=req.body||{};
  if(!device_id)return res.status(400).json({success:false,error:'DEVICE_ID_REQUIRED',message:'Thiếu device_id'});
  let user=findUserByDevice(device_id);
  if(user){
    if(user.revoked){console.warn('[AUTH_FAILED] ACCOUNT_REVOKED',req.path,'uid='+user.id);return res.status(403).json({success:false,error:'ACCOUNT_REVOKED',message:'Tài khoản đã bị khóa'});}
    const token=jwt.sign({device_id,uid:user.id,tv:user.tokenVersion||0},JWT_SECRET,{expiresIn:'30d',algorithm:'HS256'});
    return res.json({success:true,token,device_id,user:publicUser(user),created:false});
  }
  if(username){
    const q=normalizeUsername(username);
    if(q){
      const conflict=users.find(u=>u.username&&normalizeUsername(u.username)===q);
      if(conflict){
        return res.status(409).json({success:false,error:'USERNAME_TAKEN',message:'Username đã tồn tại trên user khác'});
      }
    }
  }
  user={
    id:crypto.randomBytes(8).toString('hex'),
    device_id,username:username||`user_${device_id.slice(0,6)}`,
    premium:false,premiumExpiry:null,coins:config.defaultCoins,note:'',
    createdAt:Date.now(),lastLogin:Date.now(),totalRequests:0,totalSpent:0,
    tokenVersion:0,revoked:false,
  };
  users.push(user);
  saveJSON(FILES.users,users);
  const token=jwt.sign({device_id,uid:user.id,tv:0},JWT_SECRET,{expiresIn:'30d',algorithm:'HS256'});
  res.json({success:true,token,device_id,user:publicUser(user),created:true});
});

app.post('/api/auth/login',(req,res)=>{
  const {device_id}=req.body||{};
  if(!device_id)return res.status(400).json({success:false,error:'DEVICE_ID_REQUIRED',message:'Thiếu device_id'});
  const user=findUserByDevice(device_id);
  if(!user)return res.status(404).json({success:false,error:'USER_NOT_FOUND',message:'Tài khoản không tồn tại'});
  if(user.revoked){console.warn('[AUTH_FAILED] ACCOUNT_REVOKED',req.path,'uid='+user.id);return res.status(403).json({success:false,error:'ACCOUNT_REVOKED',message:'Tài khoản đã bị khóa'});}
  user.lastLogin=Date.now();
  saveJSON(FILES.users,users);
  const token=jwt.sign({device_id,uid:user.id,tv:user.tokenVersion||0},JWT_SECRET,{expiresIn:'30d',algorithm:'HS256'});
  res.json({success:true,token,device_id,user:publicUser(user)});
});

app.get('/api/auth/me',(req,res)=>{
  const token=(req.headers.authorization||'').replace(/^Bearer\s+/i,'')||req.query.token;
  if(!token)return res.status(401).json({success:false,error:'MISSING_AUTH',message:'Thiếu thông tin xác thực'});
  try{
    const d=jwt.verify(token,JWT_SECRET,{algorithms:['HS256']});
    const user=findUserByDevice(d.device_id);
    if(!user)return res.status(404).json({success:false,error:'USER_NOT_FOUND',message:'Tài khoản không tồn tại'});
    if(user.revoked){console.warn('[AUTH_FAILED] ACCOUNT_REVOKED',req.path,'uid='+user.id);return res.status(403).json({success:false,error:'ACCOUNT_REVOKED',message:'Tài khoản đã bị khóa'});}
    if((d.tv||0)!==(user.tokenVersion||0))return res.status(401).json({success:false,error:'TOKEN_REVOKED',message:'Phiên đăng nhập đã hết hạn'});
    res.json({success:true,user:publicUser(user)});
  }catch(e){res.status(401).json({success:false,error:'INVALID_TOKEN',message:'Token không hợp lệ'})}
});

app.get('/api/payment/rate',(req,res)=>{res.json({success:true,vndPerCoin:config.coinValueVND||1000})});

app.get('/api/payment/banks',(req,res)=>{
  const list=config.banks.filter(isBankUsable).map(b=>({
    id:b.id,bankId:b.bankId,name:b.bankId,bank_name:b.bankId,
    accountName:b.accountName,account_name:b.accountName,
    accountNo:b.accountNo,account_number:b.accountNo,
  }));
  res.json({success:true,banks:list});
});

app.post('/api/payment/create',(req,res)=>{
  const {device_id,token,amount,bank_id}=req.body||{};
  if(!device_id||!token)return res.status(400).json({success:false,error:'MISSING_AUTH',message:'Thiếu device_id hoặc token'});
  let decoded;
  try{decoded=jwt.verify(token,JWT_SECRET,{algorithms:['HS256']})}catch(e){return res.status(401).json({success:false,error:'INVALID_TOKEN',message:'Token không hợp lệ'})}
  if(decoded.device_id!==device_id)return res.status(401).json({success:false,error:'DEVICE_MISMATCH',message:'Thiết bị không hợp lệ'});
  const user=findUserByDevice(device_id);
  if(!user)return res.status(404).json({success:false,error:'USER_NOT_FOUND',message:'Tài khoản không tồn tại'});
  if(user.revoked){console.warn('[AUTH_FAILED] ACCOUNT_REVOKED',req.path,'uid='+user.id);return res.status(403).json({success:false,error:'ACCOUNT_REVOKED',message:'Tài khoản đã bị khóa'});}
  if((decoded.tv||0)!==(user.tokenVersion||0))return res.status(401).json({success:false,error:'TOKEN_REVOKED',message:'Phiên đăng nhập đã hết hạn'});

  const amtStr=String(amount).trim();
  if(!/^\d+$/.test(amtStr))return res.status(400).json({success:false,error:'INVALID_AMOUNT',message:'Số tiền phải từ 1.000 đến 100.000.000 VND'});
  const amt=parseInt(amtStr,10);
  if(amt<1000||amt>100000000)return res.status(400).json({success:false,error:'INVALID_AMOUNT',message:'Số tiền phải từ 1.000 đến 100.000.000 VND'});
  const vndPerCoin=config.coinValueVND||1000;
  const coins=Math.floor(amt/vndPerCoin);
  if(coins<1)return res.status(400).json({success:false,error:'INVALID_AMOUNT',message:'Số tiền quá nhỏ'});

  const bank=pickBank(bank_id);
  if(!bank)return res.status(503).json({success:false,error:'NO_BANK_AVAILABLE',message:'Chưa có bank khả dụng'});

  for(const p of payments){if(p.user_id===user.id&&p.status==='pending')p.status='expired'}

  const ref='NAP_'+crypto.randomBytes(6).toString('hex').toUpperCase();
  const expiresMin=config.paymentExpiryMin||15;
  let qrUrl;
  try{qrUrl=buildQrUrl(amt,ref,bank)}catch(e){return res.status(503).json({success:false,error:'BANK_CONFIG_INVALID',message:e.message})}
  const payment={
    id:crypto.randomBytes(8).toString('hex'),
    ref,user_id:user.id,device_id,bank_id:bank.id,amount:amt,coins,
    status:'pending',qr_url:qrUrl,
    createdAt:Date.now(),expiresAt:Date.now()+expiresMin*60*1000,completedAt:null,tx_id:null,
  };
  payments.push(payment);
  saveJSON(FILES.payments,payments);
  res.json({
    success:true,ref,amount:amt,coins_expected:coins,status:'pending',
    qr_url:payment.qr_url,expires_at:payment.expiresAt,expires_in_seconds:expiresMin*60,
    bank:{id:bank.id,bank_id:bank.bankId,bank_name:bank.bankId,name:bank.bankId,account_no:bank.accountNo,account_number:bank.accountNo,account_name:bank.accountName},
    payment:{ref,amount:amt,coins,qr_url:payment.qr_url,expiresAt:payment.expiresAt,status:'pending'},
    message:'Đã tạo đơn nạp',
  });
});

app.get('/api/payment/check/:ref',async(req,res)=>{
  const {ref}=req.params;
  const payment=payments.find(p=>p.ref===ref);
  if(!payment)return res.status(404).json({success:false,error:'ORDER_NOT_FOUND',message:'Không tìm thấy đơn nạp'});
  if(payment.status==='pending'){
    if(payment.expiresAt<Date.now()){payment.status='expired';saveJSON(FILES.payments,payments)}
    else{
      try{
        const bank=config.banks.find(b=>b.id===payment.bank_id);
        if(bank){
          const txs=await fetchSepayTransactions(30,bank);
          for(const tx of txs){
            const content=txContent(tx);
            if(parseRef(content)===ref){
              const amt=txAmountIn(tx);
              if(amt>0){
                const txId=String(tx.id||'');
                if(txId)seenTxIds.add(bank.id+':'+txId);
                await processTx({amount:amt,description:content,tx_id:txId},'manual');
                break;
              }
            }
          }
          const fresh=payments.find(p=>p.ref===ref);
          if(fresh)Object.assign(payment,fresh);
        }
      }catch(e){}
    }
  }
  const user=findUserById(payment.user_id);
  res.json({
    success:true,ref:payment.ref,status:payment.status,
    credited_coins:payment.status==='completed'?payment.coins:0,
    coins_added:payment.status==='completed'?payment.coins:0,
    coins_total_expected:payment.coins,amount:payment.amount,
    received_at:payment.completedAt,balance_now:user?user.coins:0,
    payment,
    message:payment.status==='completed'?'Đã cộng xu':payment.status==='expired'?'QR đã hết hạn':'Chưa nhận được thanh toán',
  });
});

app.get('/api/payment/history',(req,res)=>{
  const {device_id,token}=req.query;
  if(!device_id||!token)return res.status(400).json({success:false,error:'MISSING_AUTH',message:'Missing params'});
  let decoded;
  try{decoded=jwt.verify(token,JWT_SECRET,{algorithms:['HS256']})}catch(e){return res.status(401).json({success:false,error:'INVALID_TOKEN',message:'Token không hợp lệ'})}
  if(decoded.device_id!==device_id)return res.status(401).json({success:false,error:'DEVICE_MISMATCH',message:'Thiết bị không hợp lệ'});
  const user=findUserByDevice(device_id);
  if(!user)return res.status(404).json({success:false,error:'USER_NOT_FOUND',message:'Tài khoản không tồn tại'});
  if(user.revoked){console.warn('[AUTH_FAILED] ACCOUNT_REVOKED',req.path,'uid='+user.id);return res.status(403).json({success:false,error:'ACCOUNT_REVOKED',message:'Tài khoản đã bị khóa'});}
  if((decoded.tv||0)!==(user.tokenVersion||0))return res.status(401).json({success:false,error:'TOKEN_REVOKED',message:'Phiên đăng nhập đã hết hạn'});
  const list=payments.filter(p=>p.user_id===user.id).sort((a,b)=>b.createdAt-a.createdAt).slice(0,50);
  res.json({success:true,payments:list});
});

app.get('/api/card/telcos',(req,res)=>{
  const telcos=(config.nappay.telcos||[]).filter(t=>t.enabled).map(t=>({code:t.code,name:t.name,values:t.values}));
  res.json({success:true,enabled:config.nappay.enabled,feePercent:config.nappay.feePercent||0,coinValueVND:config.coinValueVND||1000,telcos});
});

app.post('/api/card/charging',async(req,res)=>{
  if(!config.nappay.enabled||!config.nappay.partnerId||!config.nappay.partnerKey){
    return res.status(503).json({success:false,error:'CARD_DISABLED',message:'Tính năng thẻ cào chưa được cấu hình'});
  }
  const {device_id,token,telco,amount,serial,code}=req.body||{};
  if(!device_id||!token)return res.status(400).json({success:false,error:'MISSING_AUTH',message:'Thiếu device_id hoặc token'});
  let decoded;
  try{decoded=jwt.verify(token,JWT_SECRET,{algorithms:['HS256']})}catch(e){return res.status(401).json({success:false,error:'INVALID_TOKEN',message:'Token không hợp lệ'})}
  if(decoded.device_id!==device_id)return res.status(401).json({success:false,error:'DEVICE_MISMATCH',message:'Thiết bị không hợp lệ'});
  const user=findUserByDevice(device_id);
  if(!user)return res.status(404).json({success:false,error:'USER_NOT_FOUND',message:'Tài khoản không tồn tại'});
  if(user.revoked){console.warn('[AUTH_FAILED] ACCOUNT_REVOKED',req.path,'uid='+user.id);return res.status(403).json({success:false,error:'ACCOUNT_REVOKED',message:'Tài khoản đã bị khóa'});}
  if((decoded.tv||0)!==(user.tokenVersion||0))return res.status(401).json({success:false,error:'TOKEN_REVOKED',message:'Phiên đăng nhập đã hết hạn'});

  const telcoCode=String(telco||'').toUpperCase().trim();
  const telcoCfg=(config.nappay.telcos||[]).find(t=>t.code===telcoCode&&t.enabled);
  if(!telcoCfg)return res.status(400).json({success:false,error:'TELCO_NOT_SUPPORTED',message:'Nhà mạng không hỗ trợ'});
  const amt=parseInt(amount,10);
  if(!telcoCfg.values.includes(amt)){
    return res.status(400).json({success:false,error:'INVALID_AMOUNT',message:'Mệnh giá không hợp lệ cho '+telcoCfg.name,allowed:telcoCfg.values});
  }
  const serialClean=String(serial||'').trim();
  const codeClean=String(code||'').trim();
  if(!serialClean||!codeClean)return res.status(400).json({success:false,error:'MISSING_SERIAL_OR_CODE',message:'Thiếu serial hoặc mã thẻ'});
  if(serialClean.length<8||codeClean.length<8)return res.status(400).json({success:false,error:'INVALID_SERIAL_OR_CODE',message:'Serial/mã thẻ không hợp lệ'});

  const requestId='CARD_'+Date.now().toString(36).toUpperCase()+'_'+crypto.randomBytes(3).toString('hex').toUpperCase();
  const sign=nappayChargingSign(config.nappay.partnerKey,codeClean,config.nappay.partnerId,requestId,serialClean,telcoCode);

  const card={
    id:crypto.randomBytes(8).toString('hex'),
    request_id:requestId,user_id:user.id,device_id,telco:telcoCode,telco_name:telcoCfg.name,
    amount:amt,serial:serialClean,code:codeClean,
    status:'pending',nappay_status:99,nappay_message:'PENDING',
    trans_id:null,amount_received:0,coins_credited:0,createdAt:Date.now(),completedAt:null,
  };
  cards.push(card);
  saveJSON(FILES.cards,cards);

  const r=await nappayPost({command:'charging',partner_id:config.nappay.partnerId,request_id:requestId,telco:telcoCode,amount:String(amt),serial:serialClean,code:codeClean,sign});
  const d=r.data||{};
  card.nappay_status=d.status!=null?d.status:100;
  card.nappay_message=d.message||'';
  card.trans_id=d.trans_id||null;

  if(d.status===1){const received=parseInt(d.amount,10)||amt;nappayCreditUser(user,card,received)}
  else if(d.status===2){const received=parseInt(d.amount,10)||0;if(received>0)nappayCreditUser(user,card,received);else card.status='error'}
  else if(d.status===3||d.status===4){card.status='error';saveJSON(FILES.cards,cards)}
  else{saveJSON(FILES.cards,cards)}

  res.json({
    success:true,request_id:requestId,status:card.status,
    nappay_status:card.nappay_status,message:card.nappay_message,
    telco:telcoCfg.name,amount:card.amount,amount_received:card.amount_received,
    coins_added:card.coins_credited,credited_coins:card.coins_credited,
    balance_now:user.coins,
    card:{id:card.id,request_id:card.request_id,status:card.status,nappay_status:card.nappay_status,message:card.nappay_message,amount:card.amount,coins_credited:card.coins_credited,amount_received:card.amount_received},
    user:publicUser(user),
  });
});

app.get('/api/card/check/:request_id',async(req,res)=>{
  const {request_id}=req.params;
  const card=cards.find(c=>c.request_id===request_id);
  if(!card)return res.status(404).json({success:false,error:'CARD_NOT_FOUND',message:'Không tìm thấy thẻ'});
  if(card.status==='pending'&&config.nappay.enabled){
    try{
      const sign=nappayCheckSign(config.nappay.partnerKey,config.nappay.partnerId,request_id);
      const r=await nappayPost({command:'check',partner_id:config.nappay.partnerId,request_id,sign});
      const d=r.data||{};
      if(d.status!=null&&d.status!==card.nappay_status){
        card.nappay_status=d.status;
        card.nappay_message=d.message||card.nappay_message;
        card.trans_id=d.trans_id||card.trans_id;
        const user=users.find(u=>u.id===card.user_id);
        if(user&&(d.status===1||d.status===2)){
          const received=parseInt(d.amount,10)||0;
          if(received>0)nappayCreditUser(user,card,received);
          else if(d.status===3||d.status===4)card.status='error';
        }else if(d.status===3||d.status===4){card.status='error'}
        saveJSON(FILES.cards,cards);
        if(user)saveJSON(FILES.users,users);
      }
    }catch(e){}
  }
  const user=users.find(u=>u.id===card.user_id);
  res.json({
    success:true,request_id:card.request_id,status:card.status,
    nappay_status:card.nappay_status,message:card.nappay_message,
    telco:card.telco_name,amount:card.amount,amount_received:card.amount_received,
    coins_added:card.coins_credited,credited_coins:card.coins_credited,
    balance_now:user?user.coins:0,
    card:{request_id:card.request_id,status:card.status,nappay_status:card.nappay_status,message:card.nappay_message,amount:card.amount,coins_credited:card.coins_credited,amount_received:card.amount_received},
    user:user?publicUser(user):null,
  });
});

app.get('/api/card/history',(req,res)=>{
  const {device_id,token}=req.query;
  if(!device_id||!token)return res.status(400).json({success:false,error:'MISSING_AUTH',message:'Missing params'});
  let decoded;
  try{decoded=jwt.verify(token,JWT_SECRET,{algorithms:['HS256']})}catch(e){return res.status(401).json({success:false,error:'INVALID_TOKEN',message:'Token không hợp lệ'})}
  if(decoded.device_id!==device_id)return res.status(401).json({success:false,error:'DEVICE_MISMATCH',message:'Thiết bị không hợp lệ'});
  const user=findUserByDevice(device_id);
  if(!user)return res.status(404).json({success:false,error:'USER_NOT_FOUND',message:'Tài khoản không tồn tại'});
  if(user.revoked){console.warn('[AUTH_FAILED] ACCOUNT_REVOKED',req.path,'uid='+user.id);return res.status(403).json({success:false,error:'ACCOUNT_REVOKED',message:'Tài khoản đã bị khóa'});}
  if((decoded.tv||0)!==(user.tokenVersion||0))return res.status(401).json({success:false,error:'TOKEN_REVOKED',message:'Phiên đăng nhập đã hết hạn'});
  const list=cards.filter(c=>c.user_id===user.id).sort((a,b)=>b.createdAt-a.createdAt).slice(0,50).map(c=>({
    request_id:c.request_id,telco:c.telco,telco_name:c.telco_name,amount:c.amount,status:c.status,
    nappay_status:c.nappay_status,message:c.nappay_message,coins_credited:c.coins_credited,createdAt:c.createdAt,
  }));
  res.json({success:true,cards:list});
});

app.post('/api/nappay/callback',(req,res)=>{
  try{
    const body=req.body||{};
    const requestId=String(body.request_id||'');
    const code=String(body.code||'');
    const serial=String(body.serial||'');
    const cbSign=String(body.callback_sign||'').toLowerCase();
    const status=body.status!=null?Number(body.status):null;
    if(!requestId)return res.status(400).json({success:false,error:'INVALID_BODY',message:'missing request_id'});
    const expected=nappayCallbackSign(config.nappay.partnerKey,code,serial);
    if(cbSign&&cbSign!==expected){return res.status(400).json({success:false,error:'INVALID_SIGN',message:'bad sign'})}
    const card=cards.find(c=>c.request_id===requestId);
    if(!card)return res.status(404).json({success:false,error:'CARD_NOT_FOUND',message:'card not found'});
    if(card.status==='success'&&status===1)return res.json({success:true,duplicate:true});
    if(card.status==='error'&&(status===3||status===4))return res.json({success:true,duplicate:true});
    card.nappay_status=status;
    card.nappay_message=body.message||card.nappay_message;
    card.trans_id=body.trans_id||card.trans_id;
    const user=users.find(u=>u.id===card.user_id);
    if(status===1||status===2){const received=parseInt(body.amount,10)||0;if(user&&received>0)nappayCreditUser(user,card,received);else card.status='error'}
    else if(status===3||status===4){card.status='error'}
    saveJSON(FILES.cards,cards);
    if(user)saveJSON(FILES.users,users);
    res.json({success:true});
  }catch(e){res.status(400).json({success:false,error:'INVALID_BODY',message:'error'})}
});

app.post('/api/sepay/webhook',async(req,res)=>{
  try{
    const body=req.body||{};
    const txId=String(body.id||'');
    const key='webhook:'+txId;
    if(txId&&seenTxIds.has(key))return res.json({success:true,duplicate:true});
    if(txId)seenTxIds.add(key);
    const transferType=body.transferType||'in';
    if(transferType!=='in')return res.json({success:true});
    const amount=parseInt(body.transferAmount||body.credit||body.amount_in||0,10);
    const content=String(body.content||body.transaction_content||'');
    sepayLogs.push({timestamp:Date.now(),tx_id:txId,amount,content,source:'webhook'});
    if(sepayLogs.length>1000)sepayLogs.shift();
    saveJSON(FILES.sepayLogs,sepayLogs);
    if(amount>0)await processTx({amount,description:content,tx_id:txId},'webhook');
    res.json({success:true});
  }catch(e){res.status(400).json({success:false,error:'INVALID_BODY',message:'error'})}
});

function adminAuth(req,res,next){
  const token=(req.headers.authorization||'').replace(/^Bearer\s+/i,'')||req.query.admin_token;
  if(!token)return res.status(401).json({success:false,error:'MISSING_AUTH',message:'Admin token required'});
  try{
    const d=jwt.verify(token,ADMIN_SECRET,{algorithms:['HS256']});
    if(d.role!=='admin')throw new Error('Not admin');
    if(d.jti){
      const sess=SEC.adminSessions.get(d.jti);
      if(!sess)throw new Error('Session expired');
      if(sess.ip!==SEC.getClientIp(req)){
        SEC.auditLog('ADMIN_IP_CHANGED',req,{username:d.username});
        throw new Error('IP changed');
      }
      SEC.adminSessions.touch(d.jti);
    }
    req.admin=d;
    next();
  }catch(e){res.status(401).json({success:false,error:'INVALID_TOKEN',message:'Invalid admin token'})}
}

app.post('/api/admin/login',(req,res)=>{
  const {username,password}=req.body||{};
  if(username!==config.admin.username){
    SEC.auditLog('LOGIN_FAILED',req,{username,reason:'bad_username'});
    return res.status(401).json({success:false,error:'INVALID_CREDENTIALS',message:'Sai thông tin đăng nhập'});
  }
  if(!bcrypt.compareSync(password||'',config.admin.passwordHash)){
    SEC.auditLog('LOGIN_FAILED',req,{username,reason:'bad_password'});
    return res.status(401).json({success:false,error:'INVALID_CREDENTIALS',message:'Sai thông tin đăng nhập'});
  }
  const jti=SEC.adminSessions.create(username,req,8*3600*1000);
  const token=jwt.sign({role:'admin',username,jti},ADMIN_SECRET,{expiresIn:'8h',algorithm:'HS256'});
  SEC.auditLog('LOGIN_SUCCESS',req,{username});
  res.json({success:true,token,expiresIn:8*3600});
});

app.post('/api/admin/logout',adminAuth,(req,res)=>{
  if(req.admin.jti)SEC.adminSessions.revoke(req.admin.jti);
  SEC.auditLog('LOGOUT',req,{username:req.admin.username});
  res.json({success:true});
});

app.get('/api/admin/sessions',adminAuth,(req,res)=>{
  res.json({success:true,sessions:SEC.adminSessions.list()});
});

app.get('/api/admin/audit-log',adminAuth,(req,res)=>{
  try{
    const f=path.join(DATA_DIR,'audit.log');
    const lines=fs.existsSync(f)?fs.readFileSync(f,'utf8').split('\n').filter(Boolean).slice(-300):[];
    const logs=lines.map(l=>{try{return JSON.parse(l)}catch(e){return null}}).filter(Boolean);
    res.json({success:true,logs});
  }catch(e){res.json({success:true,logs:[]})}
});

app.get('/api/debug/routes',adminAuth,(req,res)=>{
  const internalRoutes=[
    {method:'GET',  path:'/api/app/check',                auth:true},
    {method:'GET',  path:'/api/app/state',                auth:true},
    {method:'GET',  path:'/api/app/package/list',         auth:true},
    {method:'POST', path:'/api/app/package/buy',          auth:true},
    {method:'POST', path:'/api/app/bank/create',          auth:true},
    {method:'GET',  path:'/api/app/bank/check/:ref',      auth:true},
    {method:'POST', path:'/api/app/card/submit',          auth:true},
    {method:'GET',  path:'/api/app/card/check/:request_id', auth:true},
    {method:'GET',  path:'/api/app/history',              auth:true},
    {method:'POST', path:'/api/app/login',                auth:false},
    {method:'GET',  path:'/api/app/control',              auth:false},
    {method:'GET',  path:'/api/debug/version',            auth:false},
    {method:'GET',  path:'/api/debug/routes',             auth:true},
    {method:'GET',  path:'/api/debug/status',             auth:true},
    {method:'GET',  path:'/api/payment/rate',             auth:false},
    {method:'GET',  path:'/api/payment/banks',            auth:false},
    {method:'POST', path:'/api/payment/create',           auth:true},
    {method:'GET',  path:'/api/payment/check/:ref',       auth:false},
    {method:'GET',  path:'/api/payment/history',          auth:true},
    {method:'GET',  path:'/api/card/telcos',              auth:false},
    {method:'POST', path:'/api/card/charging',            auth:true},
    {method:'GET',  path:'/api/card/check/:request_id',   auth:false},
    {method:'GET',  path:'/api/card/history',             auth:true},
    {method:'POST', path:'/api/nappay/callback',          auth:false},
    {method:'POST', path:'/api/sepay/webhook',            auth:false},
    {method:'POST', path:'/api/admin/login',              auth:false},
    {method:'GET',  path:'/api/admin/app-control',        auth:true},
    {method:'PUT',  path:'/api/admin/app-control',        auth:true},
    {method:'GET',  path:'/api/admin/packages',           auth:true},
    {method:'PUT',  path:'/api/admin/packages',           auth:true},
    {method:'GET',  path:'/api/admin/banks/debug',        auth:true},
    {method:'ANY',  path:'/{api_path}',                   auth:true},
  ];
  const expressRoutes=[];
  try{
    app._router.stack.forEach(m=>{
      if(m.route){
        const methods=Object.keys(m.route.methods).map(x=>x.toUpperCase()).join(',');
        expressRoutes.push(`${methods} ${m.route.path}`);
      }
    });
  }catch(e){}
  res.json({
    success:true,
    routes_version:ROUTES_VERSION,
    routes:internalRoutes,
    express_routes_count:expressRoutes.length,
    express_routes:expressRoutes,
  });
});

app.get('/api/debug/status',adminAuth,(req,res)=>{
  res.json({
    success:true,
    version:SERVER_VERSION,
    commit:SERVER_COMMIT,
    database:{
      connected:true,
      data_dir:DATA_DIR,
      files_exist:{
        config:fs.existsSync(FILES.config),
        users:fs.existsSync(FILES.users),
        payments:fs.existsSync(FILES.payments),
        cards:fs.existsSync(FILES.cards),
      },
    },
    persistent_storage:{
      enabled:!!process.env.DATA_DIR||DATA_DIR!==path.join(__dirname,'data'),
      data_dir:DATA_DIR,
    },
    route_version:ROUTES_VERSION,
    control:{state:config.appControl?config.appControl.state:'unknown'},
    packages_count:(config.packages||[]).length,
    users_count:users.length,
    payments_count:payments.length,
    cards_count:cards.length,
    banks_count:config.banks.length,
    usable_banks_count:config.banks.filter(isBankUsable).length,
    apis_count:apis.length,
    nappay_enabled:config.nappay.enabled,
    defaultCoins:config.defaultCoins,
    apisTxtExists:fs.existsSync(path.join(__dirname,'api.txt')),
    adminHtmlExists:fs.existsSync(path.join(PUBLIC_DIR,'admin.html')),
    indexHtmlExists:fs.existsSync(path.join(PUBLIC_DIR,'index.html')),
    server_time:new Date().toISOString(),
  });
});

app.get('/api/admin/users',adminAuth,(req,res)=>{
  const {search,premium}=req.query;
  let list=users.slice();
  if(search){
    const q=search.toLowerCase();
    list=list.filter(u=>u.device_id.toLowerCase().includes(q)||(u.username||'').toLowerCase().includes(q)||u.id.toLowerCase().includes(q));
  }
  if(premium==='true')list=list.filter(u=>isPremiumActive(u));
  if(premium==='false')list=list.filter(u=>!isPremiumActive(u));
  list.sort((a,b)=>b.createdAt-a.createdAt);
  res.json({success:true,users:list.map(u=>({...u,premiumActive:isPremiumActive(u)})),total:users.length});
});

app.post('/api/admin/users',adminAuth,(req,res)=>{
  const {device_id,username,coins}=req.body||{};
  if(!device_id)return res.status(400).json({success:false,error:'DEVICE_ID_REQUIRED',message:'device_id required'});
  if(findUserByDevice(device_id))return res.status(409).json({success:false,error:'DEVICE_EXISTS',message:'Device đã tồn tại'});
  if(username){
    const q=normalizeUsername(username);
    if(q){
      const conflict=users.find(u=>u.username&&normalizeUsername(u.username)===q);
      if(conflict){
        return res.status(409).json({success:false,error:'USERNAME_TAKEN',message:'Username đã tồn tại trên user khác'});
      }
    }
  }
  const user={
    id:crypto.randomBytes(8).toString('hex'),
    device_id,username:username||`user_${device_id.slice(0,6)}`,
    premium:false,premiumExpiry:null,coins:typeof coins==='number'?coins:config.defaultCoins,
    note:'',createdAt:Date.now(),lastLogin:null,totalRequests:0,totalSpent:0,
    tokenVersion:0,revoked:false,
  };
  users.push(user);
  saveJSON(FILES.users,users);
  SEC.auditLog('USER_CREATED',req,{device_id});
  res.json({success:true,user:{...user,premiumActive:false}});
});

app.put('/api/admin/users/:id',adminAuth,(req,res)=>{
  const user=findUserById(req.params.id);
  if(!user)return res.status(404).json({success:false,error:'USER_NOT_FOUND',message:'User not found'});
  const {premium,premiumDays,coins,addCoins,username,note,revoked,bumpToken}=req.body||{};
  if(typeof premium==='boolean'){
    user.premium=premium;
    if(premium&&premiumDays)user.premiumExpiry=Date.now()+premiumDays*24*3600*1000;
    else if(premium)user.premiumExpiry=null;
    else user.premiumExpiry=null;
  }
  if(typeof coins==='number')user.coins=coins;
  if(typeof addCoins==='number')user.coins=(user.coins||0)+addCoins;
  if(username!==undefined){
    const q=normalizeUsername(username);
    if(q){
      const conflict=users.find(u=>u.id!==user.id&&u.username&&normalizeUsername(u.username)===q);
      if(conflict){
        return res.status(409).json({success:false,error:'USERNAME_TAKEN',message:'Username đã tồn tại trên user khác'});
      }
    }
    user.username=username;
  }
  if(note!==undefined)user.note=note;
  if(typeof revoked==='boolean')user.revoked=revoked;
  if(bumpToken)user.tokenVersion=(user.tokenVersion||0)+1;
  saveJSON(FILES.users,users);
  SEC.auditLog('USER_UPDATED',req,{uid:user.id,changes:Object.keys(req.body||{})});
  res.json({success:true,user:{...user,premiumActive:isPremiumActive(user)}});
});

app.delete('/api/admin/users/:id',adminAuth,(req,res)=>{
  const idx=users.findIndex(u=>u.id===req.params.id);
  if(idx===-1)return res.status(404).json({success:false,error:'USER_NOT_FOUND',message:'User not found'});
  const uid=users[idx].id;
  users.splice(idx,1);
  saveJSON(FILES.users,users);
  SEC.auditLog('USER_DELETED',req,{uid});
  res.json({success:true});
});

app.get('/api/admin/apis',adminAuth,(req,res)=>{res.json({success:true,apis,total:apis.length})});

app.post('/api/admin/apis',adminAuth,(req,res)=>{
  const {group,path:apiPath,originalUrl,enabled}=req.body||{};
  if(!apiPath||!originalUrl)return res.status(400).json({success:false,error:'INVALID_BODY',message:'path và originalUrl bắt buộc'});
  const api={id:crypto.randomBytes(6).toString('hex'),group:group||'Custom',path:apiPath.replace(/^\//,''),originalUrl,enabled:enabled!==false,createdAt:Date.now()};
  apis.push(api);
  saveJSON(FILES.apis,apis);
  SEC.auditLog('API_CREATED',req,{path:api.path});
  res.json({success:true,api});
});

app.put('/api/admin/apis/:id',adminAuth,(req,res)=>{
  const api=apis.find(a=>a.id===req.params.id);
  if(!api)return res.status(404).json({success:false,error:'API_NOT_FOUND',message:'API not found'});
  const body=req.body||{};
  ['group','path','originalUrl','enabled'].forEach(k=>{if(body[k]!==undefined)api[k]=(k==='path')?String(body[k]).replace(/^\//,''):body[k]});
  saveJSON(FILES.apis,apis);
  SEC.auditLog('API_UPDATED',req,{id:api.id});
  res.json({success:true,api});
});

app.delete('/api/admin/apis/:id',adminAuth,(req,res)=>{
  const idx=apis.findIndex(a=>a.id===req.params.id);
  if(idx===-1)return res.status(404).json({success:false,error:'API_NOT_FOUND',message:'Not found'});
  const id=apis[idx].id;
  apis.splice(idx,1);
  saveJSON(FILES.apis,apis);
  SEC.auditLog('API_DELETED',req,{id});
  res.json({success:true});
});

app.post('/api/admin/apis/reload',adminAuth,(req,res)=>{
  const parsed=parseApiTxt();
  if(parsed.length===0)return res.status(400).json({success:false,error:'API_TXT_EMPTY',message:'api.txt rỗng hoặc không tồn tại'});
  apis=parsed;
  saveJSON(FILES.apis,apis);
  SEC.auditLog('API_RELOADED',req,{count:apis.length});
  res.json({success:true,count:apis.length,apis});
});

app.get('/api/admin/stats',adminAuth,(req,res)=>{
  const monthStart=new Date(new Date().getFullYear(),new Date().getMonth(),1).getTime();
  const todayStart=new Date().setHours(0,0,0,0);
  const monthRev=revenue.filter(r=>r.timestamp>=monthStart);
  const todayRev=revenue.filter(r=>r.timestamp>=todayStart);
  const byDay={};
  for(const r of monthRev){
    const d=new Date(r.timestamp).toISOString().slice(0,10);
    if(!byDay[d])byDay[d]={requests:0,revenue:0,coins:0};
    byDay[d].requests++;
    byDay[d].revenue+=r.revenue||0;
    byDay[d].coins+=r.coins||0;
  }
  const byApi={};
  for(const r of monthRev){
    const key=r.apiGroup||'Unknown';
    if(!byApi[key])byApi[key]={requests:0,revenue:0};
    byApi[key].requests++;
    byApi[key].revenue+=r.revenue||0;
  }
  res.json({
    success:true,
    stats:{
      totalUsers:users.length,premiumUsers:users.filter(u=>isPremiumActive(u)).length,
      totalApis:apis.length,activeApis:apis.filter(a=>a.enabled).length,
      monthRevenue:monthRev.reduce((s,r)=>s+(r.revenue||0),0),
      monthRequests:monthRev.length,
      monthCoinsSpent:monthRev.reduce((s,r)=>s+(r.coins||0),0),
      todayRevenue:todayRev.reduce((s,r)=>s+(r.revenue||0),0),
      todayRequests:todayRev.length,
      byDay,byApi,
      coinPerRequest:config.coinPerRequest||0,coinValueVND:config.coinValueVND||1000,
    },
  });
});

app.get('/api/admin/payments',adminAuth,(req,res)=>{
  const {status,search}=req.query;
  let list=payments.slice();
  if(status&&status!=='all')list=list.filter(p=>p.status===status);
  if(search){const q=search.toLowerCase();list=list.filter(p=>p.ref.toLowerCase().includes(q)||p.device_id.toLowerCase().includes(q))}
  list.sort((a,b)=>b.createdAt-a.createdAt);
  const enriched=list.map(p=>{
    const u=users.find(x=>x.id===p.user_id);
    const b=config.banks.find(x=>x.id===p.bank_id);
    return{...p,username:u?u.username:null,bank_name:b?b.bankId:null};
  });
  const summary={
    total:payments.length,
    pending:payments.filter(p=>p.status==='pending').length,
    completed:payments.filter(p=>p.status==='completed').length,
    expired:payments.filter(p=>p.status==='expired').length,
    totalVND:payments.filter(p=>p.status==='completed').reduce((s,p)=>s+p.amount,0),
  };
  res.json({success:true,payments:enriched,summary});
});

app.post('/api/admin/payments/:id/confirm',adminAuth,(req,res)=>{
  const p=payments.find(x=>x.id===req.params.id);
  if(!p)return res.status(404).json({success:false,error:'PAYMENT_NOT_FOUND',message:'Payment not found'});
  if(p.status==='completed')return res.status(400).json({success:false,error:'ALREADY_CONFIRMED',message:'Đã xác nhận trước đó'});
  p.status='completed';
  p.completedAt=Date.now();
  p.manualConfirm=true;
  const user=users.find(u=>u.id===p.user_id);
  if(user)user.coins=(user.coins||0)+p.coins;
  saveJSON(FILES.users,users);
  saveJSON(FILES.payments,payments);
  SEC.auditLog('PAYMENT_MANUAL_CONFIRM',req,{ref:p.ref,amount:p.amount});
  res.json({success:true,payment:p});
});

app.post('/api/admin/payments/:id/cancel',adminAuth,(req,res)=>{
  const p=payments.find(x=>x.id===req.params.id);
  if(!p)return res.status(404).json({success:false,error:'PAYMENT_NOT_FOUND',message:'Payment not found'});
  p.status='expired';
  saveJSON(FILES.payments,payments);
  SEC.auditLog('PAYMENT_CANCEL',req,{ref:p.ref});
  res.json({success:true});
});

app.get('/api/admin/banks/debug',adminAuth,(req,res)=>{
  const banks=config.banks.map(b=>({
    id:b.id,
    bankId:b.bankId,
    accountNo:b.accountNo?(String(b.accountNo).slice(0,4)+'***'+String(b.accountNo).slice(-2)):'',
    accountName:b.accountName,
    enabled:b.enabled===true,
    hasToken:typeof b.token==='string'&&b.token.length>0,
    tokenLength:typeof b.token==='string'?b.token.length:0,
    tokenIsEncrypted:isEncryptedToken(b.token),
    tokenFailedDecrypt:!!b.tokenFailedDecrypt,
    isDefault:!!b.isDefault,
    qrTemplate:b.qrTemplate,
    usable:isBankUsable(b),
  }));
  const usableCount=banks.filter(b=>b.usable).length;
  res.json({
    success:true,
    banks,
    summary:{total:banks.length,usable:usableCount,failed:banks.length-usableCount},
    hint:usableCount===0
      ?'Không có bank usable. Vào Admin → Bank & Nạp xu → Sửa bank → nhập lại token SePay.'
      :'OK',
  });
});

app.get('/api/admin/banks',adminAuth,(req,res)=>{
  res.json({
    success:true,
    banks:config.banks.map(b=>({
      id:b.id,bankId:b.bankId,accountNo:b.accountNo,accountName:b.accountName,
      qrTemplate:b.qrTemplate,enabled:b.enabled,isDefault:b.isDefault,createdAt:b.createdAt,
      hasToken:!!b.token,tokenMasked:b.token?b.token.slice(0,8)+'...'+b.token.slice(-4):'',
      tokenIsEncrypted:isEncryptedToken(b.token),
      tokenFailedDecrypt:!!b.tokenFailedDecrypt,
      usable:isBankUsable(b),
    })),
  });
});

app.post('/api/admin/banks',adminAuth,(req,res)=>{
  const {bankId,accountNo,accountName,token,qrTemplate,enabled,isDefault}=req.body||{};
  if(!bankId||!accountNo||!token)return res.status(400).json({success:false,error:'INVALID_BODY',message:'Thiếu thông tin bắt buộc'});
  const bank={
    id:crypto.randomBytes(6).toString('hex'),
    bankId:bankId.trim(),accountNo:accountNo.replace(/\s/g,''),
    accountName:(accountName||'').trim(),token:token.trim(),
    qrTemplate:qrTemplate||'compact',enabled:enabled!==false,isDefault:!!isDefault,createdAt:Date.now(),
  };
  if(bank.isDefault)config.banks.forEach(b=>b.isDefault=false);
  config.banks.push(bank);
  saveConfig();
  SEC.auditLog('BANK_ADDED',req,{bankId:bank.bankId});
  res.json({
    success:true,
    bank:{id:bank.id,bankId:bank.bankId,accountNo:bank.accountNo,accountName:bank.accountName,qrTemplate:bank.qrTemplate,enabled:bank.enabled,isDefault:bank.isDefault,createdAt:bank.createdAt,hasToken:true,tokenMasked:bank.token.slice(0,8)+'...'+bank.token.slice(-4),usable:true},
  });
});

app.put('/api/admin/banks/:id',adminAuth,(req,res)=>{
  const bank=config.banks.find(b=>b.id===req.params.id);
  if(!bank)return res.status(404).json({success:false,error:'BANK_NOT_FOUND',message:'Bank not found'});
  const b=req.body||{};
  if(b.bankId!==undefined)bank.bankId=b.bankId.trim();
  if(b.accountNo!==undefined)bank.accountNo=b.accountNo.replace(/\s/g,'');
  if(b.accountName!==undefined)bank.accountName=b.accountName.trim();
  if(b.token&&b.token.length>10){
    bank.token=b.token.trim();
    delete bank.tokenFailedDecrypt;
  }
  if(b.qrTemplate!==undefined)bank.qrTemplate=b.qrTemplate;
  if(b.enabled!==undefined)bank.enabled=!!b.enabled;
  if(b.isDefault!==undefined){
    if(b.isDefault)config.banks.forEach(x=>x.isDefault=false);
    bank.isDefault=!!b.isDefault;
  }
  saveConfig();
  SEC.auditLog('BANK_UPDATED',req,{id:bank.id});
  res.json({success:true,usable:isBankUsable(bank)});
});

app.delete('/api/admin/banks/:id',adminAuth,(req,res)=>{
  const idx=config.banks.findIndex(b=>b.id===req.params.id);
  if(idx===-1)return res.status(404).json({success:false,error:'BANK_NOT_FOUND',message:'Bank not found'});
  const wasDefault=config.banks[idx].isDefault;
  const removed=config.banks[idx].bankId;
  config.banks.splice(idx,1);
  if(wasDefault&&config.banks.length>0)config.banks[0].isDefault=true;
  saveConfig();
  SEC.auditLog('BANK_DELETED',req,{bankId:removed});
  res.json({success:true});
});

app.post('/api/admin/banks/:id/test',adminAuth,async(req,res)=>{
  const bank=config.banks.find(b=>b.id===req.params.id);
  if(!bank)return res.status(404).json({success:false,error:'BANK_NOT_FOUND',message:'Bank not found'});
  if(!isBankUsable(bank)){
    return res.status(400).json({success:false,error:'BANK_NOT_USABLE',message:'Bank chưa usable (thiếu token/accountNo hoặc token decrypt fail). Sửa bank và nhập lại token.'});
  }
  try{
    const txs=await fetchSepayTransactions(5,bank);
    res.json({success:true,count:txs.length,sample:txs.slice(0,3).map(t=>({id:t.id,amount:txAmountIn(t),content:txContent(t).slice(0,100)}))});
  }catch(e){res.status(500).json({success:false,error:'TEST_FAILED',message:e.message})}
});

app.get('/api/admin/nappay/config',adminAuth,(req,res)=>{
  const n=config.nappay;
  res.json({
    success:true,
    config:{
      partnerId:n.partnerId||'',hasPartnerKey:!!n.partnerKey,
      partnerKeyMasked:n.partnerKey?n.partnerKey.slice(0,6)+'...'+n.partnerKey.slice(-4):'',
      partnerKeyFailedDecrypt:!!n.partnerKeyFailedDecrypt,
      enabled:!!n.enabled,feePercent:n.feePercent||0,telcos:n.telcos||[],
      callbackUrl:req.protocol+'://'+req.get('host')+'/api/nappay/callback',
    },
  });
});

app.put('/api/admin/nappay/config',adminAuth,(req,res)=>{
  const b=req.body||{};
  const n=config.nappay;
  if(b.partnerId!==undefined)n.partnerId=String(b.partnerId).trim();
  if(b.partnerKey&&String(b.partnerKey).length>10){
    n.partnerKey=String(b.partnerKey).trim();
    delete n.partnerKeyFailedDecrypt;
  }
  if(b.enabled!==undefined)n.enabled=!!b.enabled;
  if(b.feePercent!==undefined)n.feePercent=Math.max(0,Math.min(100,parseInt(b.feePercent,10)||0));
  if(b.telcos&&Array.isArray(b.telcos)){
    n.telcos=b.telcos.map(t=>({
      code:String(t.code||'').toUpperCase(),
      name:String(t.name||t.code||''),
      values:Array.isArray(t.values)?t.values.map(v=>parseInt(v,10)).filter(v=>v>0):[],
      enabled:!!t.enabled,
    })).filter(t=>t.code&&t.values.length);
  }
  saveConfig();
  SEC.auditLog('NAPPAY_CONFIG_UPDATED',req,{});
  res.json({success:true});
});

app.post('/api/admin/nappay/test',adminAuth,async(req,res)=>{
  const n=config.nappay;
  if(!n.partnerId||!n.partnerKey)return res.status(400).json({success:false,error:'NOT_CONFIGURED',message:'Chưa cấu hình partner_id/partner_key'});
  try{
    const feeUrl='https://nappay.vn/chargingws/v2/getfee?partner_id='+encodeURIComponent(n.partnerId);
    const r=await axios.get(feeUrl,{timeout:10000,validateStatus:()=>true});
    let d=r.data;
    if(typeof d==='string'){try{d=JSON.parse(d)}catch(e){}}
    res.json({success:true,httpStatus:r.status,data:d});
  }catch(e){res.status(500).json({success:false,error:'TEST_FAILED',message:e.message})}
});

app.get('/api/admin/cards',adminAuth,(req,res)=>{
  const {status,search}=req.query;
  let list=cards.slice();
  if(status&&status!=='all')list=list.filter(c=>c.status===status);
  if(search){
    const q=search.toLowerCase();
    list=list.filter(c=>c.request_id.toLowerCase().includes(q)||c.device_id.toLowerCase().includes(q)||(c.serial||'').toLowerCase().includes(q));
  }
  list.sort((a,b)=>b.createdAt-a.createdAt);
  const enriched=list.map(c=>{
    const u=users.find(x=>x.id===c.user_id);
    return{...c,username:u?u.username:null,code_masked:c.code?c.code.slice(0,4)+'***'+c.code.slice(-2):''};
  });
  const summary={
    total:cards.length,
    pending:cards.filter(c=>c.status==='pending').length,
    success:cards.filter(c=>c.status==='success').length,
    error:cards.filter(c=>c.status==='error').length,
    totalAmount:cards.filter(c=>c.status==='success').reduce((s,c)=>s+(c.amount_received||0),0),
    totalCoins:cards.filter(c=>c.status==='success').reduce((s,c)=>s+(c.coins_credited||0),0),
  };
  res.json({success:true,cards:enriched,summary});
});

app.post('/api/admin/cards/:id/confirm',adminAuth,(req,res)=>{
  const c=cards.find(x=>x.id===req.params.id);
  if(!c)return res.status(404).json({success:false,error:'CARD_NOT_FOUND',message:'Card not found'});
  if(c.status==='success')return res.status(400).json({success:false,error:'ALREADY_CONFIRMED',message:'Đã xác nhận trước đó'});
  const user=users.find(u=>u.id===c.user_id);
  if(!user)return res.status(404).json({success:false,error:'USER_NOT_FOUND',message:'User not found'});
  const received=parseInt(req.body?.amount,10)||c.amount;
  nappayCreditUser(user,c,received);
  c.manualConfirm=true;
  saveJSON(FILES.cards,cards);
  SEC.auditLog('CARD_MANUAL_CONFIRM',req,{request_id:c.request_id});
  res.json({success:true,card:c,user:publicUser(user)});
});

app.post('/api/admin/cards/:id/cancel',adminAuth,(req,res)=>{
  const c=cards.find(x=>x.id===req.params.id);
  if(!c)return res.status(404).json({success:false,error:'CARD_NOT_FOUND',message:'Card not found'});
  if(c.status==='success')return res.status(400).json({success:false,error:'CANNOT_CANCEL',message:'Không thể hủy thẻ đã thành công'});
  c.status='error';
  c.nappay_message=c.nappay_message||'CANCELLED_BY_ADMIN';
  saveJSON(FILES.cards,cards);
  SEC.auditLog('CARD_CANCEL',req,{request_id:c.request_id});
  res.json({success:true});
});

app.get('/api/admin/packages',adminAuth,(req,res)=>{
  res.json({success:true,packages:config.packages||[]});
});

app.put('/api/admin/packages',adminAuth,(req,res)=>{
  const {packages}=req.body||{};
  if(!Array.isArray(packages))return res.status(400).json({success:false,error:'INVALID_BODY',message:'Invalid packages'});
  config.packages=packages.map(p=>({
    id:String(p.id||'').trim(),
    name:String(p.name||'').trim(),
    duration_days:parseInt(p.duration_days,10)||1,
    price_coins:parseInt(p.price_coins,10)||0,
    badge:p.badge?String(p.badge).trim():null,
    enabled:!!p.enabled,
  })).filter(p=>p.id&&p.name&&p.duration_days>0&&p.price_coins>=0);
  saveConfig();
  SEC.auditLog('PACKAGES_UPDATED',req,{});
  res.json({success:true,packages:config.packages});
});

app.get('/api/admin/sepay/logs',adminAuth,(req,res)=>{res.json({success:true,logs:sepayLogs.slice(-200).reverse()})});

app.get('/api/admin/settings',adminAuth,(req,res)=>{
  res.json({
    success:true,
    settings:{
      coinPerRequest:config.coinPerRequest||0,coinValueVND:config.coinValueVND||1000,
      defaultCoins:config.defaultCoins,
      pollInterval:config.pollInterval||10,
      paymentExpiryMin:config.paymentExpiryMin||15,
      adminIpWhitelist:config.security.adminIpWhitelist||[],
    },
  });
});

app.put('/api/admin/settings',adminAuth,(req,res)=>{
  const b=req.body||{};
  if(b.coinPerRequest!==undefined)config.coinPerRequest=parseInt(b.coinPerRequest,10);
  if(b.coinValueVND!==undefined)config.coinValueVND=parseInt(b.coinValueVND,10);
  if(b.defaultCoins!==undefined){
    console.warn('[ADMIN] Ignored change to defaultCoins — hard-coded. Set env DEFAULT_COINS to override.');
  }
  if(b.pollInterval!==undefined)config.pollInterval=parseInt(b.pollInterval,10);
  if(b.paymentExpiryMin!==undefined)config.paymentExpiryMin=parseInt(b.paymentExpiryMin,10);
  if(Array.isArray(b.adminIpWhitelist)){
    config.security.adminIpWhitelist=b.adminIpWhitelist.map(x=>String(x).trim()).filter(Boolean);
  }
  saveConfig();
  SEC.auditLog('SETTINGS_UPDATED',req,{});
  res.json({success:true});
});

app.post('/api/admin/change-password',adminAuth,(req,res)=>{
  const {oldPassword,newPassword}=req.body||{};
  if(!bcrypt.compareSync(oldPassword||'',config.admin.passwordHash)){
    return res.status(401).json({success:false,error:'INVALID_PASSWORD',message:'Mật khẩu cũ không đúng'});
  }
  if(!newPassword||newPassword.length<8){
    return res.status(400).json({success:false,error:'WEAK_PASSWORD',message:'Mật khẩu mới phải từ 8 ký tự'});
  }
  config.admin.passwordHash=bcrypt.hashSync(newPassword,10);
  saveConfig();
  SEC.auditLog('PASSWORD_CHANGED',req,{username:req.admin.username});
  res.json({success:true});
});

setupAppApi(app,{
  users,payments,cards,revenue,config,FILES,saveJSON,saveConfig,JWT_SECRET,
  findUserByDevice,findUserById,isPremiumActive,publicUser,crypto,jwt,
  pickBank,buildQrUrl,fetchSepayTransactions,txAmountIn,txContent,
  parseRef,processTx,seenTxIds,
  nappayPost,nappayCheckSign,nappayCreditUser,nappayChargingSign,nappayTelcoName,
});

setupAppControl(app,{config,saveJSON:saveConfig,FILES,ADMIN_SECRET,jwt});

app.use(async(req,res,next)=>{
  if(
    req.path.startsWith('/api/admin')||
    req.path.startsWith('/api/auth')||
    req.path.startsWith('/api/payment')||
    req.path.startsWith('/api/sepay')||
    req.path.startsWith('/api/card')||
    req.path.startsWith('/api/nappay')||
    req.path.startsWith('/api/app')||
    req.path.startsWith('/api/debug')||
    req.path==='/'||
    req.path==='/phunghuyxzundar'||
    req.path.endsWith('.html')||
    req.path.endsWith('.css')||
    req.path.endsWith('.js')||
    req.path.endsWith('.ico')||
    req.path.endsWith('.png')||
    req.path.endsWith('.jpg')||
    req.path.endsWith('.svg')||
    req.path==='/favicon.ico'
  )return next();

  const apiPath=req.path.replace(/^\//,'');
  let matchedApi=null,extraPath='';
  for(const a of apis){
    if(!a.enabled)continue;
    if(apiPath===a.path){matchedApi=a;extraPath='';break}
    if(apiPath.startsWith(a.path+'/')){
      if(!matchedApi||a.path.length>matchedApi.path.length){
        matchedApi=a;
        extraPath=apiPath.substring(a.path.length);
      }
    }
  }
  if(!matchedApi)return next();

  const token=(req.headers.authorization||'').replace(/^Bearer\\s+/i,'')||req.query.token||req.headers['x-token']||(req.body&&req.body.token);
  const deviceId=req.headers['x-device-id']||req.headers['x-device']||req.query.device_id||(req.body&&req.body.device_id);

  // Fail closed: never disguise auth/permission/upstream errors as successful game data.
  if(!token||!deviceId){console.warn('[AUTH_FAILED] MISSING_AUTH',req.path);return res.status(401).json({success:false,error:'MISSING_AUTH',message:'Thiếu token hoặc device_id'});}
  let decoded;
  try{decoded=jwt.verify(token,JWT_SECRET,{algorithms:['HS256']})}
  catch(e){console.warn('[AUTH_FAILED] INVALID_TOKEN',req.path);return res.status(401).json({success:false,error:'INVALID_TOKEN',message:'Token không hợp lệ hoặc đã hết hạn'});}
  if(decoded.device_id!==deviceId){console.warn('[AUTH_FAILED] DEVICE_MISMATCH',req.path);return res.status(403).json({success:false,error:'DEVICE_MISMATCH',message:'Token không khớp thiết bị'});}

  const user=findUserByDevice(deviceId);
  if(!user){console.warn('[AUTH_FAILED] USER_NOT_FOUND',req.path);return res.status(404).json({success:false,error:'USER_NOT_FOUND',message:'Không tìm thấy tài khoản'});}
  if(decoded.uid!==user.id){console.warn('[AUTH_FAILED] USER_ID_MISMATCH',req.path);return res.status(403).json({success:false,error:'IDENTITY_MISMATCH',message:'Token không khớp ID tài khoản'});}
  if(user.revoked){console.warn('[AUTH_FAILED] ACCOUNT_REVOKED',req.path,'uid='+user.id);return res.status(403).json({success:false,error:'ACCOUNT_REVOKED',message:'Tài khoản đã bị khóa'});}
  if((decoded.tv||0)!==(user.tokenVersion||0)){console.warn('[AUTH_FAILED] TOKEN_REVOKED',req.path,'uid='+user.id);return res.status(401).json({success:false,error:'TOKEN_REVOKED',message:'Phiên đăng nhập đã bị thu hồi'});}
  if(!isPremiumActive(user)){console.warn('[AUTH_FAILED] PREMIUM_REQUIRED',req.path,'uid='+user.id);return res.status(403).json({success:false,error:'PREMIUM_REQUIRED',message:'Cần VIP/Premium còn hạn'});}

  const coinCost=config.coinPerRequest||0;
  if(coinCost>0&&(user.coins||0)<coinCost)return res.status(402).json({success:false,error:'INSUFFICIENT_COINS',message:'Không đủ xu để sử dụng API',coins_need:coinCost,coins_balance:user.coins||0});

  try{
    const targetUrl=matchedApi.originalUrl+extraPath;
    const params={...req.query};
    delete params.token;delete params.device_id;
    const forwardHeaders={'User-Agent':req.headers['user-agent']||'Mozilla/5.0','Accept':req.headers['accept']||'*/*'};
    if(req.headers['content-type'])forwardHeaders['Content-Type']=req.headers['content-type'];

    const response=await axios({
      method:req.method,url:targetUrl,
      params:Object.keys(params).length?params:undefined,
      data:['POST','PUT','PATCH','DELETE'].includes(req.method)?req.body:undefined,
      headers:forwardHeaders,timeout:config.proxyTimeout||30000,
      validateStatus:()=>true,responseType:'arraybuffer',
    });

    if(coinCost>0){
      user.coins-=coinCost;
      user.totalRequests=(user.totalRequests||0)+1;
      user.totalSpent=(user.totalSpent||0)+coinCost;
      saveJSON(FILES.users,users);
      revenue.push({
        timestamp:Date.now(),userId:user.id,device_id:deviceId,
        apiGroup:matchedApi.group,apiPath:matchedApi.path,
        coins:coinCost,revenue:coinCost*(config.coinValueVND||1000),
      });
      saveJSON(FILES.revenue,revenue);
    }

    const ct=response.headers['content-type'];
    if(ct)res.setHeader('Content-Type',ct);
    res.status(response.status).send(Buffer.from(response.data));
  }catch(e){
    console.error('[proxy] upstream error:',e.message||e);
    return res.status(502).json({success:false,error:'UPSTREAM_UNAVAILABLE',message:'API gốc tạm thời không phản hồi'});
  }
});

app.get('/',(req,res)=>{
  const p=path.join(PUBLIC_DIR,'index.html');
  if(!fs.existsSync(p))return res.status(500).send('index.html not found');
  res.sendFile(p);
});
app.get('/phunghuyxzundar',(req,res)=>{
  const p=path.join(PUBLIC_DIR,'admin.html');
  if(!fs.existsSync(p))return res.status(500).send('admin.html not found');
  res.sendFile(p);
});
app.use(express.static(PUBLIC_DIR));

app.use((req,res)=>{
  if(req.path.startsWith('/api/')){
    return res.status(404).json({
      success:false,
      error:'ENDPOINT_NOT_FOUND',
      message:`Endpoint ${req.method} ${req.path} không tồn tại`,
      path:req.path,
      method:req.method,
      hint:'Check GET /api/debug/version để verify server version',
    });
  }
  res.status(404).send('Not found');
});

app.use((err,req,res,next)=>{
  console.error('[ERROR]',err&&err.stack||err);
  if(res.headersSent)return next(err);
  if(req.path.startsWith('/api/')){
    return res.status(500).json({
      success:false,
      error:'INTERNAL_ERROR',
      message:'Server gặp lỗi. Vui lòng thử lại.',
    });
  }
  res.status(500).send('Internal error');
});

const PORT=process.env.PORT||3000;
app.listen(PORT,()=>{
  console.log(`\n✅ Server chay tai cong ${PORT}`);
  console.log(`   Landing: http://localhost:${PORT}/`);
  console.log(`   Admin:   http://localhost:${PORT}/phunghuyxzundar`);
  console.log(`   Version: http://localhost:${PORT}/api/debug/version`);
  console.log(`   Env:     NODE_ENV=${process.env.NODE_ENV||'development'}\n`);
  setTimeout(()=>startSepayPolling(),2000);
});
