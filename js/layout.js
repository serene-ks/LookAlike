// Login-screenshot layout analyzer: finds fields / button / header by position and scores how "normal" the layout is
async function analyzeLayout(src,name){
 let im;try{im=await lgImg(src)}catch(e){return toast('Could not read that image.')}
 const W=Math.min(600,im.naturalWidth),H=Math.round(im.naturalHeight*W/im.naturalWidth),c=document.createElement('canvas');c.width=W;c.height=H;const x=c.getContext('2d');x.drawImage(im,0,0,W,H);
 const D=x.getImageData(0,0,W,H).data,g=new Float32Array(W*H);for(let i=0;i<W*H;i++)g[i]=D[i*4]*.3+D[i*4+1]*.59+D[i*4+2]*.11;
 const minL=Math.round(W*.1);let segs=[];
 for(let y=1;y<H-1;y++){let s=-1,gap=0;for(let k=0;k<=W;k++){const e=k<W&&Math.abs(g[(y+1)*W+k]-g[(y-1)*W+k])>22;if(e){if(s<0)s=k;gap=0}else if(s>=0&&(++gap>2||k==W)){const e1=k-gap;if(e1-s>=minL&&!segs.some(p=>y-p.y<=3&&Math.abs(p.x0-s)<=4&&Math.abs(p.x1-e1)<=4))segs.push({y,x0:s,x1:e1});s=-1;gap=0}}}
 segs=segs.slice(0,400);let fl=[];const maxH=Math.max(60,Math.round(W*.12));
 segs.forEach(a=>{const b=segs.filter(s=>s.y-a.y>=8&&s.y-a.y<=maxH&&Math.abs(s.x0-a.x0)<=5&&Math.abs(s.x1-a.x1)<=5).sort((p,q)=>p.y-q.y)[0];if(b)fl.push({x0:a.x0,x1:a.x1,y0:a.y,y1:b.y})});
 fl.sort((a,b)=>a.y0-b.y0||a.y1-b.y1);
 let bt=null;{const m=new Uint8Array(W*H),vis=new Uint8Array(W*H);for(let i=0;i<W*H;i++){const r=D[i*4],gg=D[i*4+1],b=D[i*4+2],mx=Math.max(r,gg,b),mn=Math.min(r,gg,b);m[i]=mx>90&&(mx-mn)/mx>.4?1:0}
  for(let i=0;i<W*H;i++){if(!m[i]||vis[i])continue;const st=[i];let x0=W,x1=0,y0=H,y1=0,n=0;vis[i]=1;while(st.length){const p=st.pop(),px=p%W,py=(p/W)|0;n++;px<x0&&(x0=px);px>x1&&(x1=px);py<y0&&(y0=py);py>y1&&(y1=py);for(const q of[p-1,p+1,p-W,p+W]){if(q<0||q>=W*H||vis[q]||!m[q])continue;if((q==p-1&&px==0)||(q==p+1&&px==W-1))continue;vis[q]=1;st.push(q)}}
   const w=x1-x0+1,h=y1-y0+1;if(w>=W*.1&&h>=8&&w/h>=2&&w/h<=16&&n/(w*h)>.6&&(!bt||n>bt.n))bt={x0,x1,y0,y1,n}}}
 fl=fl.filter(f=>!bt||!(f.x0<=bt.x1+4&&f.x1>=bt.x0-4&&f.y0<=bt.y1+4&&f.y1>=bt.y0-4));{const o=[];fl.forEach(f=>{const l=o[o.length-1];if(!l||f.y0>=l.y1-2)o.push(f)});fl=o.filter((f,i)=>!(i>0&&i<o.length-1&&Math.abs(o[i-1].y1-f.y0)<=3&&Math.abs(o[i+1].y0-f.y1)<=3))}
 let hb=null;const f0=fl[0];if(f0){const cnt={},first={};for(let i=0;i<W*H;i+=3){const k=(D[i*4]>>5)*64+(D[i*4+1]>>5)*8+(D[i*4+2]>>5);cnt[k]=(cnt[k]||0)+1;first[k]=first[k]||[D[i*4],D[i*4+1],D[i*4+2]]}
  const bk=Object.keys(cnt).sort((a,b)=>cnt[b]-cnt[a])[0],bg=first[bk],xa=Math.max(0,Math.round(f0.x0-W*.15)),xb=Math.min(W,Math.round(f0.x1+W*.15));let a0=W,a1=0,b0=H,b1=0;
  for(let yy=0;yy<f0.y0-3;yy++)for(let xx=xa;xx<xb;xx++){const i=(yy*W+xx)*4,d=(D[i]-bg[0])**2+(D[i+1]-bg[1])**2+(D[i+2]-bg[2])**2;if(d>4900){xx<a0&&(a0=xx);xx>a1&&(a1=xx);yy<b0&&(b0=yy);yy>b1&&(b1=yy)}}
  if(a1>a0&&b1>b0)hb={x0:a0,x1:a1,y0:b0,y1:b1}}
 const ck=[],cx=b=>(b.x0+b.x1)/2,nf=fl.length;
 ck.push(['Input fields found',nf>=2?1:nf==1?.5:0,nf+' field(s) detected (login forms usually have 2)']);
 const lf=fl[nf-1],bOk=bt&&lf&&bt.y0>=lf.y1-2;
 ck.push(['Button below fields',bOk?1:bt?.3:0,bt?(bOk?'Colored button sits under the last field':'Button found but not below the fields'):'No filled button detected']);
 const fcx=nf?fl.reduce((s,f)=>s+cx(f),0)/nf:W/2;
 ck.push(['Header / logo above form',hb&&hb.y1<f0.y0?(Math.abs(cx(hb)-fcx)<W*.12?1:.6):.3,hb?'Header block at x-center '+Math.round(cx(hb))+'px vs form '+Math.round(fcx)+'px':'Nothing found above the first field']);
 ck.push(['Form horizontally centered',nf?(Math.abs(fcx-W/2)<W*.12?1:Math.abs(fcx-W/2)<W*.25?.6:.3):0,'Form center '+Math.round(fcx)+'px, page center '+Math.round(W/2)+'px (split layouts are legitimate)']);
 const bx2=fl.concat(bt?[bt]:[]);let al=0,eq=0,sp=1;
 if(nf){const wd=bx2.map(b=>b.x1-b.x0),mw=Math.max(...wd);al=Math.max(...bx2.map(b=>Math.abs(b.x0-fl[0].x0)))/mw;eq=(mw-Math.min(...wd))/mw;
  const gaps=[];for(let i=1;i<nf;i++)gaps.push(fl[i].y0-fl[i-1].y1);if(bt)gaps.push(bt.y0-lf.y1);const pos=gaps.filter(v=>v>0);sp=pos.length>1?Math.max(...pos)/Math.max(1,Math.min(...pos)):1}
 ck.push(['Left edges aligned',nf?(al<.04?1:al<.1?.6:.2):0,'Max offset '+(al*100).toFixed(1)+'% of width']);
 ck.push(['Equal widths (fields + button)',nf?(eq<.06?1:eq<.15?.6:.2):0,'Width spread '+(eq*100).toFixed(1)+'%']);
 ck.push(['Even vertical spacing',nf>1||bt?(sp<1.5?1:sp<2.5?.6:.2):0,'Largest/smallest gap ratio '+sp.toFixed(2)]);
 const wt=[1,1,1,1,1.5,1.5,1.5],au=Math.round(ck.reduce((s,k,i)=>s+k[1]*wt[i],0)/wt.reduce((a,b)=>a+b)*100),vd=!nf?['NO FORM FOUND','w']:au>=80?['LAYOUT LOOKS GENUINE','s']:au>=55?['SOME IRREGULARITIES','w']:['IRREGULAR — LIKELY FAKE','c'];
 const oc=document.createElement('canvas');oc.width=W;oc.height=H;const o=oc.getContext('2d');o.drawImage(im,0,0,W,H);o.lineWidth=2;o.font='11px monospace';
 const bxd=(b,col,t)=>{o.strokeStyle=col;o.fillStyle=col;o.strokeRect(b.x0,b.y0,b.x1-b.x0,b.y1-b.y0);o.fillText(t,b.x0+2,Math.max(10,b.y0-3))};
 fl.forEach((f,i)=>bxd(f,'#059669','field '+(i+1)));bt&&bxd(bt,'#2563EB','button');hb&&bxd(hb,'#7C3AED','header/logo');
 const t=hist[0];let note='';
 if(nf&&au<55&&t&&!t._lay){t._lay=1;t.sig.push({n:'Irregular Login Layout',t:'VISION',d:'Screenshot layout scored '+au+'/100 on alignment, spacing and ordering.',p:20,k:'w'});t.score=Math.min(100,t.score+20);t.v=t.score>=70?['CRITICAL','Targeted Credential Harvesting / Brand Impersonation','c']:t.score>=40?['SUSPICIOUS','Likely Phishing — Manual Review','w']:t.v;const l=$('#live-result');l&&l.firstElementChild&&(l.firstElementChild.outerHTML=card(t));note='<p class="text-xs text-slate-600 mt-2">Latest scan risk raised by 20.</p>'}
 const m=modal('Login layout analysis: '+esc(name),'<div class="flex items-center gap-3 mb-3"><b class="font-headline-lg text-4xl">'+au+'<span class="text-base text-slate-500">/100</span></b>'+bdg(vd[0],vd[1])+'</div><img src="'+oc.toDataURL()+'" class="max-h-72 mx-auto border border-[#E6E0D6] rounded mb-3">'+ck.map(k=>{const s=k[1]>=.8?['✓','#059669']:k[1]>=.5?['!','#D97706']:['✕','#DC2626'];return '<div class="flex gap-2 text-sm py-1 border-t border-[#E6E0D6]"><b style="color:'+s[1]+';width:14px">'+s[0]+'</b><div><b>'+k[0]+'</b> <span class="text-xs text-slate-500">'+k[2]+'</span></div></div>'}).join('')+note+'<p class="text-[11px] text-slate-400 mt-3">Heuristic: judges element positions only. A pixel-perfect clone can still pass, so combine this with the URL scan and logo check.</p><div class="mt-3">'+btn('lay-logo','Run logo check on this image','border border-[#E6E0D6] text-slate-700')+'</div>');
 m.querySelector('#lay-logo').onclick=()=>{m.remove();detectLogo(src,name)}}
function pickLayout(){const f=document.createElement('input');f.type='file';f.accept='image/*';f.onchange=()=>{const file=f.files[0];if(!file)return;const r=new FileReader();r.onload=()=>analyzeLayout(r.result,file.name);r.readAsDataURL(file)};f.click()}
const vcd=V['credential-detection'];V['credential-detection']=()=>vcd()+bx('Login Screenshot Layout Analysis','<p class="text-sm text-slate-600 mb-3">Upload a screenshot of a login form. Fields, button and header are located by position and scored for alignment, spacing and ordering.</p>'+btn('lay-open','Upload Login Screenshot'));
const bcd=BIND['credential-detection'];BIND['credential-detection']=()=>{bcd();$('#lay-open').onclick=pickLayout};
