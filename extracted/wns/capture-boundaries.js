
function log(kind,data){console.log(JSON.stringify({tag:'KaraokeWns',kind:kind,pid:Process.id,time:Date.now(),data:data}));}
Java.perform(function(){
 const B64=Java.use('android.util.Base64');
 function b64(x){return x===null?null:String(B64.encodeToString(x,2));}
 function arg(a,t){if(a===null)return null;if(t==='[B')return {base64:b64(a),length:a.length};return String(a);}
 try{
 const W=Java.use('com.tencent.wns.service.WnsNative');
 for(const name of ['nativeSetAppInfo','nativeUpdateAppInfo','nativeLoginQQ','nativeLoginWX','nativeSwitchAccount','nativeRegisterToken','nativeLoginAnonymous']){
  for(const m of W[name].overloads){const types=m.argumentTypes.map(t=>t.className);
   m.implementation=function(){const a=Array.from(arguments);log('native-call',{method:name,types:types,args:a.map((x,i)=>arg(x,types[i]))});const r=m.apply(this,a);log('native-return',{method:name,result:String(r)});return r;};
  }
 }
 const send=W.nativeSendBizData.overloads[0],types=send.argumentTypes.map(t=>t.className);
 send.implementation=function(){const a=Array.from(arguments);const cmd=String(a[0]);if(/express.get|ksonginfo.get/.test(cmd))log('business-send',{types:types,args:a.map((x,i)=>arg(x,types[i]))});return send.apply(this,a);};
 log('installed','native-boundary');
 }catch(e){log('error','native-boundary '+e.stack);}
 try{
 const C=Java.use('com.tencent.wns.service.WnsNativeCallback');
 for(const name of ['onUp','onDown']){
  const m=C[name].overload('[B');m.implementation=function(raw){
   if(raw&&raw.length){let cmd='';try{const cn=name==='onUp'?'com.tencent.wns.jce.QMF_PROTOCAL.QmfUpstream':'com.tencent.wns.jce.QMF_PROTOCAL.QmfDownstream';const o=Java.use('y73.b').b(Java.use(cn).class,raw);cmd=String(o.getClass().getField('ServiceCmd').get(o));}catch(e){}
    if(!cmd||/express.get|ksonginfo.get|wns\./.test(cmd))log(name,{command:cmd,base64:b64(raw),length:raw.length});
   }
   const r=m.call(this,raw);if(r&&r.length)log(name+'-modified',{base64:b64(r),length:r.length});return r;
  };
 }
 log('installed','wire-callback');
 }catch(e){log('error','wire-callback '+e.stack);}
 log('ready',{});
});

