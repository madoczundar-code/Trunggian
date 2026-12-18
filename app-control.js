module.exports=function setupAppControl(app,ctx){
  const {config,saveJSON,FILES,ADMIN_SECRET,jwt}=ctx;

  if(!config.appControl){
    config.appControl={
      state:'on',
      banner:{enabled:false,title:'',message:'',image:'',buttonText:'',buttonUrl:''},
      shutdown:{title:'Ứng dụng đang được cập nhật',message:'Vui lòng quay lại sau ít phút. Xin cảm ơn!',image:'',buttonText:'',buttonUrl:''},
      updatedAt:Date.now(),
    };
    saveJSON(FILES.config,config);
  }

  function adminAuth(req,res,next){
    const token=(req.headers.authorization||'').replace(/^Bearer\s+/i,'')||req.query.admin_token;
    if(!token)return res.status(401).json({success:false,error:'MISSING_AUTH',message:'Admin token required'});
    try{
      const d=jwt.verify(token,ADMIN_SECRET,{algorithms:['HS256']});
      if(d.role!=='admin')throw new Error('Not admin');
      req.admin=d;
      next();
    }catch(e){res.status(401).json({success:false,error:'INVALID_TOKEN',message:'Invalid admin token'})}
  }

  app.get('/api/app/control',(req,res)=>{
    try{
      const c=config.appControl;
      const isOff=c.state==='off';
      const shutdownInfo=c.shutdown||{};
      res.json({
        success:true,
        state:c.state,
        enabled:!isOff,
        locked:isOff,
        shutdown:isOff,
        shutdown_active:isOff,
        shutdown_info:shutdownInfo,
        banner:c.banner,
        message:isOff?(shutdownInfo.title||'Ứng dụng đang tạm khóa'):'',
        updated_at:c.updatedAt,
        server_time:Date.now(),
      });
    }catch(e){
      console.error('[app-control] error:',e);
      res.status(500).json({success:false,error:'INTERNAL_ERROR',message:'Lỗi server'});
    }
  });

  app.get('/api/admin/app-control',adminAuth,(req,res)=>{
    res.json({success:true,control:config.appControl});
  });

  app.put('/api/admin/app-control',adminAuth,(req,res)=>{
    try{
      const b=req.body||{};
      const c=config.appControl;

      if(b.state&&['on','off'].includes(b.state))c.state=b.state;

      if(b.banner&&typeof b.banner==='object'){
        const im=b.banner.image||'';
        if(im&&im.length>6*1024*1024)return res.status(400).json({success:false,error:'IMAGE_TOO_LARGE',message:'Ảnh banner quá lớn (max 6MB)'});
        c.banner={
          enabled:!!b.banner.enabled,
          title:String(b.banner.title||''),
          message:String(b.banner.message||''),
          image:im,
          buttonText:String(b.banner.buttonText||''),
          buttonUrl:String(b.banner.buttonUrl||''),
        };
      }

      if(b.shutdown&&typeof b.shutdown==='object'){
        const im=b.shutdown.image||'';
        if(im&&im.length>6*1024*1024)return res.status(400).json({success:false,error:'IMAGE_TOO_LARGE',message:'Ảnh shutdown quá lớn (max 6MB)'});
        c.shutdown={
          title:String(b.shutdown.title||''),
          message:String(b.shutdown.message||''),
          image:im,
          buttonText:String(b.shutdown.buttonText||''),
          buttonUrl:String(b.shutdown.buttonUrl||''),
        };
      }

      c.updatedAt=Date.now();
      saveJSON(FILES.config,config);
      res.json({success:true,control:c});
    }catch(e){
      console.error('[admin:app-control] error:',e);
      res.status(500).json({success:false,error:'INTERNAL_ERROR',message:'Lỗi server'});
    }
  });

  console.log('[AppControl] Mounted: /api/app/control, /api/admin/app-control');
};
