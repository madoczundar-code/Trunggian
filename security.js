const crypto=require('crypto');
const fs=require('fs');
const path=require('path');

function loadOrCreateSecrets(dataDir){
  const f=path.join(dataDir,'secrets.json');
  let secrets=null;
  try{if(fs.existsSync(f))secrets=JSON.parse(fs.readFileSync(f,'utf8'))}catch(e){}
  if(!secrets){
    secrets={
      jwtSecret:crypto.randomBytes(48).toString('hex'),
      adminSecret:crypto.randomBytes(48).toString('hex'),
      encryptionKey:crypto.randomBytes(32).toString('hex'),
      createdAt:Date.now(),
    };
    fs.writeFileSync(f,JSON.stringify(secrets,null,2),{mode:0o600});
    console.log('[Security] Generated new secrets ->',f);
  }
  if(process.env.JWT_SECRET)secrets.jwtSecret=process.env.JWT_SECRET;
  if(process.env.ADMIN_SECRET)secrets.adminSecret=process.env.ADMIN_SECRET;
  if(process.env.ENCRYPTION_KEY)secrets.encryptionKey=process.env.ENCRYPTION_KEY;
  return secrets;
}

function encryptValue(plaintext,keyHex){
  const key=Buffer.from(keyHex,'hex');
  const iv=crypto.randomBytes(12);
  const cipher=crypto.createCipheriv('aes-256-gcm',key,iv);
  const enc=Buffer.concat([cipher.update(String(plaintext),'utf8'),cipher.final()]);
  const tag=cipher.getAuthTag();
  return `enc:${iv.toString('hex')}:${tag.toString('hex')}:${enc.toString('hex')}`;
}

function decryptValue(encStr,keyHex){
  if(!encStr||!String(encStr).startsWith('enc:'))return encStr;
  const parts=String(encStr).split(':');
  if(parts.length!==4)return encStr;
  try{
    const key=Buffer.from(keyHex,'hex');
    const iv=Buffer.from(parts[1],'hex');
    const tag=Buffer.from(parts[2],'hex');
    const enc=Buffer.from(parts[3],'hex');
    const d=crypto.createDecipheriv('aes-256-gcm',key,iv);
    d.setAuthTag(tag);
    return Buffer.concat([d.update(enc),d.final()]).toString('utf8');
  }catch(e){return encStr}
}

function getClientIp(req){
  return String(
    req.headers['cf-connecting-ip']||
    (req.headers['x-forwarded-for']||'').split(',')[0].trim()||
    req.headers['x-real-ip']||
    (req.socket&&req.socket.remoteAddress)||
    ''
  ).replace(/^::ffff:/,'');
}

class RateLimiter{
  constructor(o={}){
    this.windowMs=o.windowMs||60000;
    this.max=o.max||60;
    this.hits=new Map();
  }
  check(key){
    const now=Date.now();
    const cutoff=now-this.windowMs;
    let arr=(this.hits.get(key)||[]).filter(t=>t>cutoff);
    if(arr.length>=this.max){
      this.hits.set(key,arr);
      return{allowed:false,remaining:0,resetIn:Math.ceil((arr[0]+this.windowMs-now)/1000)};
    }
    arr.push(now);
    this.hits.set(key,arr);
    if(this.hits.size>5000){
      for(const[k,v]of this.hits.entries()){
        const nv=v.filter(t=>t>cutoff);
        if(nv.length===0)this.hits.delete(k);else this.hits.set(k,nv);
      }
    }
    return{allowed:true,remaining:this.max-arr.length,resetIn:Math.ceil(this.windowMs/1000)};
  }
}

class AdminSessionStore{
  constructor(){this.sessions=new Map()}
  create(username,req,ttlMs){
    const jti=crypto.randomBytes(16).toString('hex');
    this.sessions.set(jti,{
      username,
      ip:getClientIp(req),
      ua:(req.headers['user-agent']||'').slice(0,200),
      createdAt:Date.now(),
      lastSeen:Date.now(),
      expiresAt:Date.now()+(ttlMs||8*3600*1000),
    });
    return jti;
  }
  get(jti){
    const s=this.sessions.get(jti);
    if(!s)return null;
    if(s.expiresAt<Date.now()){this.sessions.delete(jti);return null}
    return s;
  }
  touch(jti){const s=this.sessions.get(jti);if(s)s.lastSeen=Date.now()}
  revoke(jti){this.sessions.delete(jti)}
  revokeAll(){this.sessions.clear()}
  list(){return Array.from(this.sessions.entries()).map(([jti,s])=>({jti,...s}))}
}

function appendAuditLog(dataDir,action,req,meta={}){
  const f=path.join(dataDir,'audit.log');
  const line=JSON.stringify({
    ts:new Date().toISOString(),
    action,
    ip:getClientIp(req),
    ua:(req.headers['user-agent']||'').slice(0,200),
    path:req.path,method:req.method,
    ...meta,
  });
  try{fs.appendFileSync(f,line+'\n',{mode:0o600})}catch(e){}
}

function securityHeaders(req,res,next){
  res.setHeader('X-Content-Type-Options','nosniff');
  res.setHeader('X-Frame-Options','DENY');
  res.setHeader('X-XSS-Protection','1; mode=block');
  res.setHeader('Referrer-Policy','no-referrer');
  res.setHeader('Permissions-Policy','geolocation=(), microphone=(), camera=(), payment=()');
  if(req.secure||req.headers['x-forwarded-proto']==='https'){
    res.setHeader('Strict-Transport-Security','max-age=31536000; includeSubDomains');
  }
  res.setHeader('Content-Security-Policy',
    "default-src 'self'; "+
    "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com https://cdn.jsdelivr.net; "+
    "style-src 'self' 'unsafe-inline'; "+
    "img-src 'self' data: https:; "+
    "font-src 'self' data:; "+
    "connect-src 'self'; "+
    "frame-ancestors 'none'; "+
    "base-uri 'self'; "+
    "form-action 'self';"
  );
  res.removeHeader('X-Powered-By');
  next();
}

function setupSecurity(app,opts){
  const{dataDir,getConfig}=opts;
  const adminSessions=new AdminSessionStore();
  const loginLimiter=new RateLimiter({windowMs:15*60*1000,max:5});
  const payLimiter=new RateLimiter({windowMs:60*1000,max:15});
  const adminLimiter=new RateLimiter({windowMs:60*1000,max:300});
  const apiLimiter=new RateLimiter({windowMs:60*1000,max:120});

  setInterval(()=>{
    const now=Date.now();
    for(const[jti,s]of adminSessions.sessions.entries()){
      if(s.expiresAt<now)adminSessions.sessions.delete(jti);
    }
  },300000);

  app.use(securityHeaders);

  app.use((req,res,next)=>{
    if(process.env.NODE_ENV==='production'&&
       !req.secure&&
       req.headers['x-forwarded-proto']!=='https'&&
       req.headers.host&&!req.headers.host.startsWith('localhost')&&
       !req.headers.host.startsWith('127.')){
      return res.redirect(301,'https://'+req.headers.host+req.url);
    }
    next();
  });

  app.use((req,res,next)=>{
    if(req.method==='OPTIONS')return next();
    const ip=getClientIp(req);

    if(req.path==='/api/admin/login'&&req.method==='POST'){
      const r=loginLimiter.check('login:'+ip);
      if(!r.allowed){
        appendAuditLog(dataDir,'LOGIN_RATE_LIMITED',req);
        return res.status(429).json({error:'Quá nhiều lần đăng nhập. Thử lại sau '+r.resetIn+'s'});
      }
    }

    if(req.path.startsWith('/api/payment')||
       req.path.startsWith('/api/card')||
       req.path.startsWith('/api/app/bank')||
       req.path.startsWith('/api/app/card')){
      const r=payLimiter.check('pay:'+ip);
      if(!r.allowed)return res.status(429).json({error:'Rate limit. Retry in '+r.resetIn+'s'});
    }

    if(req.path.startsWith('/api/admin')){
      const r=adminLimiter.check('admin:'+ip);
      if(!r.allowed)return res.status(429).json({error:'Rate limit. Retry in '+r.resetIn+'s'});
    }

    if(req.path.startsWith('/api/')){
      const r=apiLimiter.check('api:'+ip);
      if(!r.allowed)return res.status(429).json({error:'Rate limit. Retry in '+r.resetIn+'s'});
    }

    next();
  });

  app.use((req,res,next)=>{
    const cfg=getConfig?getConfig():{};
    const adminPath=app.locals.adminPath||'/phunghuyxzundar';
    if(req.path===adminPath&&cfg.security&&Array.isArray(cfg.security.adminIpWhitelist)&&cfg.security.adminIpWhitelist.length>0){
      const ip=getClientIp(req);
      if(!cfg.security.adminIpWhitelist.includes(ip)){
        appendAuditLog(dataDir,'ADMIN_PATH_BLOCKED',req);
        return res.status(404).json({error:'Not found'});
      }
    }
    next();
  });

  app.use((req,res,next)=>{
    if((req.method==='GET'||req.method==='HEAD')&&
        req.headers['content-length']&&parseInt(req.headers['content-length'])>1024){
      return res.status(413).json({error:'Payload too large'});
    }
    next();
  });

  return{
    adminSessions,
    auditLog:(action,req,meta)=>appendAuditLog(dataDir,action,req,meta),
    getClientIp,
  };
}

module.exports={
  loadOrCreateSecrets,
  setupSecurity,
  encryptValue,
  decryptValue,
  getClientIp,
  RateLimiter,
  AdminSessionStore,
  appendAuditLog,
  securityHeaders,
};
